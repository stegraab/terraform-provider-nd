// SPDX-License-Identifier: MPL-2.0
package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"terraform-provider-nd/internal/registry"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	nd "github.com/netascode/go-nd"
)

func init() {
	registry.RegisterResource("infra", func() resource.Resource { return &oidcLoginDomain{} })
}

type oidcLoginDomain struct{ client *nd.Client }
type oidcModel struct {
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Issuer      types.String `tfsdk:"issuer"`
	ClientID    types.String `tfsdk:"client_id"`
	Secret      types.String `tfsdk:"client_secret_wo"`
	Version     types.Int64  `tfsdk:"client_secret_version"`
	Scopes      types.Set    `tfsdk:"scopes"`
	AuthType    types.String `tfsdk:"auth_type"`
	Username    types.String `tfsdk:"username_attribute"`
	Proxy       types.Bool   `tfsdk:"use_proxy"`
}
type identityProvider struct {
	Banner   string   `json:"guiBannerMessage,omitempty"`
	Issuer   string   `json:"issuer"`
	ClientID string   `json:"clientID"`
	Secret   string   `json:"clientSecret,omitempty"`
	Scopes   []string `json:"scopes"`
	AuthType string   `json:"authType"`
	Username string   `json:"usernameAttribute"`
	Proxy    bool     `json:"useProxy"`
}
type domainDocument struct {
	Name        string `json:"domain"`
	Description string `json:"description"`
	Realm       string `json:"realm"`
	Servers     struct {
		OIDC struct {
			IDP *identityProvider `json:"identityProvider"`
		} `json:"oidc"`
	} `json:"servers"`
}

const domainCollection = "/infra/aaa/loginDomains"

func domainPath(name string) string { return "/infra/aaa/logindomains/" + url.PathEscape(name) }

var domainNameRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]*$`)

func validDomain(name string) bool {
	return domainNameRE.MatchString(name) && !strings.EqualFold(name, "local") && !strings.EqualFold(name, "DefaultAuth")
}
func (*oidcLoginDomain) Metadata(_ context.Context, q resource.MetadataRequest, p *resource.MetadataResponse) {
	p.TypeName = q.ProviderTypeName + "_oidc_login_domain"
}
func (*oidcLoginDomain) Schema(_ context.Context, _ resource.SchemaRequest, p *resource.SchemaResponse) {
	p.Schema = schema.Schema{Description: "An additional OIDC login domain. Does not select the default login method or manage authorization mappings.", Attributes: map[string]schema.Attribute{
		"name":                  schema.StringAttribute{Required: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}, Validators: []validator.String{stringvalidator.RegexMatches(domainNameRE, "Use a letter followed by letters, digits, underscores or hyphens.")}},
		"description":           schema.StringAttribute{Required: true},
		"issuer":                schema.StringAttribute{Required: true},
		"client_id":             schema.StringAttribute{Required: true, Validators: []validator.String{stringvalidator.LengthAtLeast(1)}},
		"client_secret_wo":      schema.StringAttribute{Required: true, Sensitive: true, WriteOnly: true, Description: "Raw OIDC client secret, encoded for the API by the provider. Never retained in state."},
		"client_secret_version": schema.Int64Attribute{Required: true, Validators: []validator.Int64{int64validator.AtLeast(1)}, Description: "Increment when changing the write-only secret."},
		"scopes":                schema.SetAttribute{Required: true, ElementType: types.StringType},
		"auth_type":             schema.StringAttribute{Required: true, Validators: []validator.String{stringvalidator.OneOf("Localuser", "Groups", "CiscoAVPair")}},
		"username_attribute":    schema.StringAttribute{Required: true, Validators: []validator.String{stringvalidator.LengthAtLeast(1)}},
		"use_proxy":             schema.BoolAttribute{Required: true}}}
}
func (r *oidcLoginDomain) Configure(_ context.Context, q resource.ConfigureRequest, p *resource.ConfigureResponse) {
	if q.ProviderData == nil {
		return
	}
	n, ok := q.ProviderData.(*NDClient)
	if !ok || n.ApiClient == nil {
		p.Diagnostics.AddError("Unexpected provider client", "Expected a dashboard client.")
		return
	}
	src := n.ApiClient
	u, err := url.Parse(src.Url)
	if err != nil || u.Scheme != "https" || u.Host == "" || src.Insecure {
		p.Diagnostics.AddError("Verified HTTPS required", "Use a trusted HTTPS connection for OIDC client credentials.")
		return
	}
	c, err := nd.NewClient(src.Url, src.BasePath, src.Usr, src.Pwd, src.Domain, false, nd.MaxRetries(0))
	if err != nil {
		p.Diagnostics.AddError("Cannot configure OIDC client", err.Error())
		return
	}
	c.HttpClient.Transport = src.HttpClient.Transport
	c.HttpClient.Timeout = src.HttpClient.Timeout
	c.HttpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r.client = &c
}

// Use status codes (not text matching) for 404, and never log request/response bodies:
// some dashboards return the client secret in a successful GET or an error response.
func (r *oidcLoginDomain) call(ctx context.Context, method, endpoint string, body, out any) (int, error) {
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return 0, err
		}
	}
	if err := r.client.Authenticate(); err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, method, r.client.Url+r.client.BasePath+endpoint, &buf)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+r.client.Token)
	req.Header.Set("Content-Type", "application/json")
	res, err := r.client.HttpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return res.StatusCode, fmt.Errorf("%s %s returned HTTP %d", method, endpoint, res.StatusCode)
	}
	if out != nil {
		if err := json.NewDecoder(res.Body).Decode(out); err != nil {
			return res.StatusCode, errors.New("invalid dashboard response")
		}
	}
	return res.StatusCode, nil
}
func (r *oidcLoginDomain) get(ctx context.Context, name string) (*domainDocument, error) {
	if !validDomain(name) {
		return nil, errors.New("invalid or reserved login domain name")
	}
	var v domainDocument
	code, err := r.call(ctx, "GET", domainPath(name), nil, &v)
	if code == 404 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if v.Name != name || v.Realm != "OIDC" || v.Servers.OIDC.IDP == nil {
		return nil, errors.New("unexpected or non-OIDC domain; refusing to manage it")
	}
	v.Servers.OIDC.IDP.Secret = ""
	return &v, nil
}
func validateIssuer(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}
func (*oidcLoginDomain) ValidateConfig(ctx context.Context, q resource.ValidateConfigRequest, p *resource.ValidateConfigResponse) {
	var m oidcModel
	p.Diagnostics.Append(q.Config.Get(ctx, &m)...)
	if p.Diagnostics.HasError() {
		return
	}
	if !m.Name.IsUnknown() && !m.Name.IsNull() && !validDomain(m.Name.ValueString()) {
		p.Diagnostics.AddAttributeError(path.Root("name"), "Invalid login domain", "Use a non-reserved domain name.")
	}
	if !m.Issuer.IsUnknown() && !m.Issuer.IsNull() && !validateIssuer(m.Issuer.ValueString()) {
		p.Diagnostics.AddAttributeError(path.Root("issuer"), "Invalid issuer", "Use an absolute HTTPS issuer URL without credentials, query, or fragment.")
	}
	if !m.Scopes.IsNull() && !m.Scopes.IsUnknown() {
		unknown := false
		for _, scope := range m.Scopes.Elements() {
			unknown = unknown || scope.IsUnknown()
		}
		if !unknown {
			var scopes []string
			p.Diagnostics.Append(m.Scopes.ElementsAs(ctx, &scopes, false)...)
			if !slices.Contains(scopes, "openid") {
				p.Diagnostics.AddAttributeError(path.Root("scopes"), "Missing openid scope", "OIDC requires openid.")
			}
		}
	}
}
func (r *oidcLoginDomain) write(ctx context.Context, plan tfsdk.Plan, config tfsdk.Config, state *tfsdk.State, ds *diag.Diagnostics, create bool) {
	var m oidcModel
	var secret types.String
	ds.Append(plan.Get(ctx, &m)...)
	ds.Append(config.GetAttribute(ctx, path.Root("client_secret_wo"), &secret)...)
	if ds.HasError() {
		return
	}
	var scopes []string
	ds.Append(m.Scopes.ElementsAs(ctx, &scopes, false)...)
	if ds.HasError() {
		return
	}
	if secret.ValueString() == "" || !validateIssuer(m.Issuer.ValueString()) || !slices.Contains(scopes, "openid") {
		ds.AddError("Invalid OIDC configuration", "A nonempty secret, HTTPS issuer and openid scope are required.")
		return
	}
	name := m.Name.ValueString()
	old, err := r.get(ctx, name)
	if err != nil {
		ds.AddError("Cannot check login domain", err.Error())
		return
	}
	if create != (old == nil) {
		ds.AddError("Login domain ownership changed", "Refresh state; import existing OIDC domains explicitly.")
		return
	}
	v := domainDocument{Name: name, Realm: "OIDC", Description: m.Description.ValueString()}
	v.Servers.OIDC.IDP = &identityProvider{Issuer: m.Issuer.ValueString(), ClientID: m.ClientID.ValueString(), Secret: base64.StdEncoding.EncodeToString([]byte(secret.ValueString())), Scopes: scopes, AuthType: m.AuthType.ValueString(), Username: m.Username.ValueString(), Proxy: m.Proxy.ValueBool()}
	// The resource does not own the optional GUI banner; retain it on a full PUT.
	if old != nil {
		v.Servers.OIDC.IDP.Banner = old.Servers.OIDC.IDP.Banner
	}
	method, endpoint := "PUT", domainPath(name)
	if create {
		method, endpoint = "POST", domainCollection
	}
	if _, err = r.call(ctx, method, endpoint, v, nil); err != nil {
		ds.AddError("Cannot configure OIDC login domain", err.Error())
		return
	}
	m.Secret = types.StringNull()
	ds.Append(state.Set(ctx, m)...)
}
func (r *oidcLoginDomain) Create(ctx context.Context, q resource.CreateRequest, p *resource.CreateResponse) {
	r.write(ctx, q.Plan, q.Config, &p.State, &p.Diagnostics, true)
}
func (r *oidcLoginDomain) Update(ctx context.Context, q resource.UpdateRequest, p *resource.UpdateResponse) {
	r.write(ctx, q.Plan, q.Config, &p.State, &p.Diagnostics, false)
}
func (r *oidcLoginDomain) Read(ctx context.Context, q resource.ReadRequest, p *resource.ReadResponse) {
	var m oidcModel
	p.Diagnostics.Append(q.State.Get(ctx, &m)...)
	if p.Diagnostics.HasError() {
		return
	}
	v, err := r.get(ctx, m.Name.ValueString())
	if err != nil {
		p.Diagnostics.AddError("Cannot read OIDC login domain", err.Error())
		return
	}
	if v == nil {
		p.State.RemoveResource(ctx)
		return
	}
	idp := v.Servers.OIDC.IDP
	m.Description = types.StringValue(v.Description)
	m.Issuer = types.StringValue(idp.Issuer)
	m.ClientID = types.StringValue(idp.ClientID)
	m.Username = types.StringValue(idp.Username)
	m.AuthType = types.StringValue(idp.AuthType)
	m.Proxy = types.BoolValue(idp.Proxy)
	scopes, diags := types.SetValueFrom(ctx, types.StringType, idp.Scopes)
	p.Diagnostics.Append(diags...)
	m.Scopes = scopes
	m.Secret = types.StringNull()
	p.Diagnostics.Append(p.State.Set(ctx, m)...)
}
func (r *oidcLoginDomain) Delete(ctx context.Context, q resource.DeleteRequest, p *resource.DeleteResponse) {
	var m oidcModel
	p.Diagnostics.Append(q.State.Get(ctx, &m)...)
	if p.Diagnostics.HasError() {
		return
	}
	name := m.Name.ValueString()
	v, err := r.get(ctx, name)
	if err != nil {
		p.Diagnostics.AddError("Cannot verify OIDC login domain", err.Error())
		return
	}
	if v == nil {
		return
	}
	var defaults struct {
		DomainName string `json:"domainName"`
	}
	if _, err = r.call(ctx, "GET", "/infra/aaa/defaultAuth", nil, &defaults); err != nil || defaults.DomainName == "" || strings.EqualFold(defaults.DomainName, name) {
		p.Diagnostics.AddError("Cannot safely remove OIDC login domain", "Confirm a different working default login domain before removing this domain.")
		return
	}
	if code, err := r.call(ctx, "DELETE", domainPath(name), nil, nil); err != nil && code != 404 {
		p.Diagnostics.AddError("Cannot delete OIDC login domain", err.Error())
	}
}
func (*oidcLoginDomain) ImportState(ctx context.Context, q resource.ImportStateRequest, p *resource.ImportStateResponse) {
	if !validDomain(q.ID) {
		p.Diagnostics.AddError("Invalid import ID", "Use a non-reserved OIDC login domain name.")
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("name"), q, p)
}
