// SPDX-License-Identifier: MPL-2.0
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"

	"terraform-provider-nd/internal/registry"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	nd "github.com/netascode/go-nd"
)

const clusterConfigPath = "/infra/cluster/config"

// Cisco exposes the entire cluster config as one GET/PUT object. Serialize writes
// even from different rule instances within this provider process.
var clusterConfigWrite sync.Mutex

const dnsLabel = `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`

var dnsZone = regexp.MustCompile(`^` + dnsLabel + `(?:\.` + dnsLabel + `)*$`)

type dnsForwardingRule struct{ client *nd.Client }
type dnsRuleState struct {
	Domain  types.String `tfsdk:"domain"`
	Servers types.List   `tfsdk:"servers"`
	Policy  types.String `tfsdk:"policy"`
}
type forward struct {
	Domain  string   `json:"from"`
	Servers []string `json:"toList"`
	Policy  string   `json:"policy"`
}

func init() {
	registry.RegisterResource("infra", func() resource.Resource { return &dnsForwardingRule{} })
}

func (*dnsForwardingRule) Metadata(_ context.Context, q resource.MetadataRequest, r *resource.MetadataResponse) {
	r.TypeName = q.ProviderTypeName + "_dns_forwarding_rule"
}

func (*dnsForwardingRule) Schema(_ context.Context, _ resource.SchemaRequest, r *resource.SchemaResponse) {
	r.Schema = schema.Schema{Description: "One domain-specific cluster DNS forwarding rule; does not own the default upstreams.", Attributes: map[string]schema.Attribute{
		"domain":  schema.StringAttribute{Required: true, Description: "Canonical lowercase DNS suffix, without a trailing dot. Cannot be the root zone.", Validators: []validator.String{stringvalidator.LengthBetween(1, 253), stringvalidator.RegexMatches(dnsZone, "Use a lowercase DNS suffix without a trailing dot.")}, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
		"servers": schema.ListAttribute{Required: true, ElementType: types.StringType, Description: "Ordered list of DNS resolver IP addresses.", Validators: []validator.List{listvalidator.SizeBetween(1, 15), listvalidator.UniqueValues()}},
		"policy":  schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("random"), Validators: []validator.String{stringvalidator.OneOf("random", "round_robin", "sequential")}}}}
}

func (r *dnsForwardingRule) Configure(ctx context.Context, q resource.ConfigureRequest, p *resource.ConfigureResponse) {
	configureInfraClient(ctx, q, p, &r.client)
}

func (*dnsForwardingRule) ImportState(ctx context.Context, q resource.ImportStateRequest, p *resource.ImportStateResponse) {
	if !dnsZone.MatchString(q.ID) || len(q.ID) > 253 {
		p.Diagnostics.AddError("Invalid import ID", "Use the canonical domain suffix.")
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("domain"), q, p)
}

func (*dnsForwardingRule) ValidateConfig(ctx context.Context, q resource.ValidateConfigRequest, p *resource.ValidateConfigResponse) {
	var servers types.List
	p.Diagnostics.Append(q.Config.GetAttribute(ctx, path.Root("servers"), &servers)...)
	if p.Diagnostics.HasError() {
		return
	}
	for i, v := range servers.Elements() {
		s := v.(types.String)
		if s.IsUnknown() {
			continue
		}
		ip, err := netip.ParseAddr(s.ValueString())
		if err != nil || ip.Zone() != "" {
			p.Diagnostics.AddAttributeError(path.Root("servers").AtListIndex(i), "Invalid DNS server", "Expected an IPv4 or IPv6 address without a zone or port.")
		}
	}
}

type jsonFields map[string]json.RawMessage
type clusterDNS struct {
	config, dns jsonFields
	rules       []jsonFields
}

func (r *dnsForwardingRule) snapshot(ctx context.Context) (*clusterDNS, error) {
	c := &clusterDNS{}
	_, err := infraJSON(ctx, r.client, "GET", clusterConfigPath, nil, &c.config)
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(c.config["coredns"], &c.dns) != nil || c.dns == nil {
		return nil, errors.New("cluster did not return a CoreDNS configuration")
	}
	if raw, ok := c.dns["forwardList"]; ok {
		if err = json.Unmarshal(raw, &c.rules); err != nil {
			return nil, errors.New("invalid cluster DNS forwarding list")
		}
	}
	return c, nil
}

func canonical(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }

func (c *clusterDNS) locate(domain string) (index, insert int, err error) {
	index = -1
	insert = len(c.rules)
	for i, e := range c.rules {
		// ND 4.3.1 can omit "from" on its default provider list. Preserve
		// that entry verbatim and insert suffix-specific rules before it.
		name := "."
		if raw, ok := e["from"]; ok {
			if string(raw) == "null" || json.Unmarshal(raw, &name) != nil || name == "" {
				return 0, 0, errors.New("invalid forwarding rule in cluster response")
			}
		} else {
			var servers []string
			if json.Unmarshal(e["toList"], &servers) != nil || len(servers) == 0 {
				return 0, 0, errors.New("missing default DNS upstreams in cluster response")
			}
		}
		k := canonical(name)
		if k == domain {
			if index >= 0 {
				return 0, 0, errors.New("duplicate domain in cluster response")
			}
			index = i
		} else if insert == len(c.rules) && (k == "" || strings.HasSuffix(domain, "."+k)) {
			insert = i
		}
	}
	return
}

func (c *clusterDNS) get(domain string) (*forward, error) {
	i, _, err := c.locate(domain)
	if err != nil || i < 0 {
		return nil, err
	}
	f := forward{Domain: domain, Policy: "random"}
	e := c.rules[i]
	if err = json.Unmarshal(e["toList"], &f.Servers); err != nil || len(f.Servers) == 0 {
		return nil, errors.New("invalid upstreams in cluster response")
	}
	if p, ok := e["policy"]; ok {
		if err = json.Unmarshal(p, &f.Policy); err != nil {
			return nil, err
		}
	}
	return &f, nil
}

// Only resubmit documented writable sections; refuse unknown fields or secrets
// that may be redacted on GET rather than resetting another cluster setting.

func (c *clusterDNS) payload() (jsonFields, error) {
	out := jsonFields{}
	for k, v := range c.config {
		switch k {
		case "name", "clusterNetwork", "nodeList", "persona", "personaVendor", "externalServiceStatusList", "networkingMode":
			continue
		case "ntp", "httpProxy", "httpsProxy":
			var block jsonFields
			if json.Unmarshal(v, &block) != nil {
				return nil, fmt.Errorf("unrecognized %s configuration", k)
			}
			if a := block["authentication"]; len(a) > 0 && string(a) != "null" && string(a) != "{}" {
				return nil, errors.New("cannot safely round-trip authenticated proxy configuration")
			}
			if a := block["keyList"]; len(a) > 0 {
				var keys []json.RawMessage
				if json.Unmarshal(a, &keys) != nil || len(keys) > 0 {
					return nil, errors.New("cannot safely round-trip NTP keys")
				}
			}
			out[k] = v
		case "clusterRouteList", "virtualIpList", "externalServiceList":
			out[k] = v
		case "coredns":
			rules, err := json.Marshal(c.rules)
			if err != nil {
				return nil, err
			}
			c.dns["forwardList"] = rules
			out[k], err = json.Marshal(c.dns)
			if err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unknown cluster configuration field %q; refusing update", k)
		}
	}
	return out, nil
}

func (r *dnsForwardingRule) change(ctx context.Context, op string, f forward) error {
	clusterConfigWrite.Lock()
	defer clusterConfigWrite.Unlock()
	c, err := r.snapshot(ctx)
	if err != nil {
		return err
	}
	i, pos, err := c.locate(f.Domain)
	if err != nil {
		return err
	}
	switch op {
	case "create":
		if i >= 0 {
			return errors.New("rule exists; import it before managing it")
		}
		c.rules = slices.Insert(c.rules, pos, jsonFields{})
		i = pos
	case "update":
		if i < 0 {
			return errors.New("rule disappeared; refresh Terraform state")
		}
	case "delete":
		if i < 0 {
			return nil
		}
		c.rules = slices.Delete(c.rules, i, i+1)
	default:
		return fmt.Errorf("unsupported DNS forwarding operation %q", op)
	}
	if op != "delete" {
		e := c.rules[i]
		e["from"], _ = json.Marshal(f.Domain)
		e["toList"], _ = json.Marshal(f.Servers)
		e["policy"], _ = json.Marshal(f.Policy)
	}
	body, err := c.payload()
	if err != nil {
		return err
	}
	if _, err = infraJSON(ctx, r.client, "PUT", clusterConfigPath, body, nil); err != nil {
		return err
	}
	after, err := r.snapshot(ctx)
	if err != nil {
		return err
	}
	got, err := after.get(f.Domain)
	if err != nil {
		return err
	}
	if op == "delete" && got == nil || op != "delete" && got != nil && got.Policy == f.Policy && slices.Equal(got.Servers, f.Servers) {
		return nil
	}
	return errors.New("cluster has not confirmed the requested forwarding rule; refresh before retrying")
}

func (r *dnsForwardingRule) write(ctx context.Context, op string, m dnsRuleState, d *diag.Diagnostics) {
	if d.HasError() {
		return
	}
	f := forward{Domain: m.Domain.ValueString(), Policy: m.Policy.ValueString()}
	if op != "delete" {
		d.Append(m.Servers.ElementsAs(ctx, &f.Servers, false)...)
	}
	if !d.HasError() {
		if err := r.change(ctx, op, f); err != nil {
			d.AddError("Cannot "+op+" DNS forwarding rule", err.Error())
		}
	}
}

func (r *dnsForwardingRule) Create(ctx context.Context, q resource.CreateRequest, p *resource.CreateResponse) {
	var m dnsRuleState
	p.Diagnostics.Append(q.Plan.Get(ctx, &m)...)
	r.write(ctx, "create", m, &p.Diagnostics)
	if !p.Diagnostics.HasError() {
		p.Diagnostics.Append(p.State.Set(ctx, m)...)
	}
}

func (r *dnsForwardingRule) Update(ctx context.Context, q resource.UpdateRequest, p *resource.UpdateResponse) {
	var m dnsRuleState
	p.Diagnostics.Append(q.Plan.Get(ctx, &m)...)
	r.write(ctx, "update", m, &p.Diagnostics)
	if !p.Diagnostics.HasError() {
		p.Diagnostics.Append(p.State.Set(ctx, m)...)
	}
}

func (r *dnsForwardingRule) Delete(ctx context.Context, q resource.DeleteRequest, p *resource.DeleteResponse) {
	var m dnsRuleState
	p.Diagnostics.Append(q.State.Get(ctx, &m)...)
	r.write(ctx, "delete", m, &p.Diagnostics)
}

func (r *dnsForwardingRule) Read(ctx context.Context, q resource.ReadRequest, p *resource.ReadResponse) {
	var m dnsRuleState
	p.Diagnostics.Append(q.State.Get(ctx, &m)...)
	if p.Diagnostics.HasError() {
		return
	}
	cfg, err := r.snapshot(ctx)
	if err != nil {
		p.Diagnostics.AddError("Cannot read cluster DNS", err.Error())
		return
	}
	f, err := cfg.get(m.Domain.ValueString())
	if err != nil {
		p.Diagnostics.AddError("Cannot read forwarding rule", err.Error())
		return
	}
	if f == nil {
		p.State.RemoveResource(ctx)
		return
	}
	servers, d := types.ListValueFrom(ctx, types.StringType, f.Servers)
	p.Diagnostics.Append(d...)
	m.Servers = servers
	m.Policy = types.StringValue(f.Policy)
	p.Diagnostics.Append(p.State.Set(ctx, m)...)
}
