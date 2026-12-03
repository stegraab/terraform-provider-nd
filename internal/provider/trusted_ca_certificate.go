// SPDX-License-Identifier: MPL-2.0
package provider

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	nd "github.com/netascode/go-nd"
	"terraform-provider-nd/internal/registry"
)

func init() { registry.RegisterResource("infra", func() resource.Resource { return &trustedCA{} }) }

type trustedCA struct{ client *nd.Client }
type caModel struct {
	Name     types.String `tfsdk:"name"`
	PEM      types.String `tfsdk:"certificate_pem"`
	Digest   types.String `tfsdk:"sha256"`
	Expected types.String `tfsdk:"expected_sha256"`
	Version  types.Int64  `tfsdk:"inventory_version"`
}

var caName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\.pem$`)
var caHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (*trustedCA) Metadata(_ context.Context, q resource.MetadataRequest, p *resource.MetadataResponse) {
	p.TypeName = q.ProviderTypeName + "_trusted_ca_certificate"
}
func (*trustedCA) Schema(_ context.Context, _ resource.SchemaRequest, p *resource.SchemaResponse) {
	p.Schema = schema.Schema{Description: "A public CA with an optional fingerprint pin in the cluster-wide trust store. Destroy retains the certificate.", Attributes: map[string]schema.Attribute{
		"name":              schema.StringAttribute{Required: true, Description: "Unique .pem inventory filename. Use a new filename when rotating a CA."},
		"certificate_pem":   schema.StringAttribute{Required: true, Description: "A single public X.509 CA certificate, not a bundle or key."},
		"sha256":            schema.StringAttribute{Optional: true, Computed: true, Description: "SHA-256 of the DER certificate. Legacy configurations setting this attribute continue to enforce it as a pin; use expected_sha256 for new pins."},
		"expected_sha256":   schema.StringAttribute{Optional: true, Description: "Optional independently verified lowercase DER SHA-256 fingerprint, without separators."},
		"inventory_version": schema.Int64Attribute{Computed: true, Description: "Dashboard certificate metadata version when available."},
	}}
}
func (r *trustedCA) Configure(_ context.Context, q resource.ConfigureRequest, p *resource.ConfigureResponse) {
	if q.ProviderData == nil {
		return
	}
	provider, ok := q.ProviderData.(*NDClient)
	if !ok {
		p.Diagnostics.AddError("Unexpected provider client", "Expected a Nexus Dashboard client.")
		return
	}
	src := provider.ApiClient
	u, err := url.Parse(src.Url)
	if err != nil || u.Scheme != "https" || u.Host == "" || src.Insecure {
		p.Diagnostics.AddError("Trusted HTTPS required", "Use a trusted HTTPS dashboard endpoint with insecure=false.")
		return
	}
	c, err := nd.NewClient(src.Url, src.BasePath, src.Usr, src.Pwd, src.Domain, false, nd.MaxRetries(0))
	if err != nil {
		p.Diagnostics.AddError("Cannot configure dashboard client", err.Error())
		return
	}
	c.HttpClient.Transport = src.HttpClient.Transport
	c.HttpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r.client = &c
}
func caFingerprint(pemValue string) (string, error) {
	s := strings.TrimSpace(pemValue)
	b, rest := pem.Decode([]byte(s))
	if !strings.HasPrefix(s, "-----BEGIN CERTIFICATE-----") || strings.Count(s, "-----BEGIN ") != 1 || b == nil || b.Type != "CERTIFICATE" || len(rest) != 0 {
		return "", errors.New("expected exactly one PEM certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil || !c.BasicConstraintsValid || !c.IsCA || (c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0) {
		return "", errors.New("certificate must be an X.509 CA permitted to sign certificates")
	}
	now := time.Now()
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return "", errors.New("CA certificate is not currently valid")
	}
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:]), nil
}

func validateCAPins(actual string, pins ...types.String) error {
	for _, p := range pins {
		if p.IsNull() || p.IsUnknown() {
			continue
		}
		if !caHash.MatchString(p.ValueString()) || p.ValueString() != actual {
			return errors.New("CA certificate does not match the pinned SHA-256 fingerprint")
		}
	}
	return nil
}
func validatedCADigest(m caModel) (string, error) {
	if !caName.MatchString(m.Name.ValueString()) {
		return "", errors.New("expected a .pem filename")
	}
	actual, err := caFingerprint(m.PEM.ValueString())
	if err != nil {
		return "", err
	}
	return actual, validateCAPins(actual, m.Digest, m.Expected)
}
func (*trustedCA) ValidateConfig(ctx context.Context, q resource.ValidateConfigRequest, p *resource.ValidateConfigResponse) {
	var m caModel
	p.Diagnostics.Append(q.Config.Get(ctx, &m)...)
	if p.Diagnostics.HasError() || m.Name.IsUnknown() || m.PEM.IsUnknown() || m.Name.IsNull() || m.PEM.IsNull() {
		return
	}
	if _, err := validatedCADigest(m); err != nil {
		p.Diagnostics.AddError("Invalid trusted CA", err.Error())
	}
}

// Plan from configuration, not a prior computed value. In particular, when the
// issuer PEM is unknown during renewal we must not reuse the old digest.
func (*trustedCA) ModifyPlan(ctx context.Context, q resource.ModifyPlanRequest, p *resource.ModifyPlanResponse) {
	if q.Plan.Raw.IsNull() {
		return
	}
	var config caModel
	p.Diagnostics.Append(q.Config.Get(ctx, &config)...)
	if p.Diagnostics.HasError() {
		return
	}
	if config.PEM.IsUnknown() || config.PEM.IsNull() {
		if config.Digest.IsNull() {
			p.Diagnostics.Append(p.Plan.SetAttribute(ctx, path.Root("sha256"), types.StringUnknown())...)
		}
		return
	}
	fp, err := caFingerprint(config.PEM.ValueString())
	if err == nil {
		err = validateCAPins(fp, config.Digest, config.Expected)
	}
	if err != nil {
		p.Diagnostics.AddError("Invalid trusted CA", err.Error())
		return
	}
	if !q.State.Raw.IsNull() {
		var old caModel
		p.Diagnostics.Append(q.State.Get(ctx, &old)...)
		if p.Diagnostics.HasError() {
			return
		}
		if old.Name.Equal(config.Name) && old.Digest.ValueString() != fp {
			p.Diagnostics.AddError("Refusing to overwrite shared CA", "Rotate using a new inventory filename; retire the old trust anchor separately.")
			return
		}
	}
	if config.Digest.IsNull() {
		p.Diagnostics.Append(p.Plan.SetAttribute(ctx, path.Root("sha256"), types.StringValue(fp))...)
	}
}
func caContext(ctx context.Context) func(*nd.Req) {
	return func(q *nd.Req) { q.HttpReq = q.HttpReq.WithContext(ctx) }
}
func caInventory(res nd.Res, name string) (bool, types.Int64, error) {
	rows := res.Get("certificateMetadata")
	v := types.Int64Null()
	if !rows.IsArray() {
		return false, v, errors.New("invalid certificate inventory response")
	}
	found := false
	for _, row := range rows.Array() {
		if row.Get("certificateName").String() != name {
			continue
		}
		if found || row.Get("certificateType").String() != "ca" || row.Get("status").String() == "failed" {
			return false, v, errors.New("conflicting or failed certificate inventory entry")
		}
		found = true
		if x := row.Get("version"); x.Exists() {
			v = types.Int64Value(x.Int())
		}
	}
	return found, v, nil
}
func (r *trustedCA) lookup(ctx context.Context, name string) (bool, types.Int64, error) {
	res, err := r.client.Get(certPath, nd.NoLogPayload, caContext(ctx))
	if err != nil {
		return false, types.Int64Null(), err
	}
	return caInventory(res, name)
}
func (r *trustedCA) write(ctx context.Context, plan tfsdk.Plan, previous *caModel, state *tfsdk.State, d *diag.Diagnostics) {
	var m caModel
	d.Append(plan.Get(ctx, &m)...)
	if d.HasError() {
		return
	}
	actual, err := validatedCADigest(m)
	if err != nil {
		d.AddError("Invalid trusted CA", err.Error())
		return
	}
	m.Digest = types.StringValue(actual)
	name := m.Name.ValueString()
	known := previous != nil && previous.Name.Equal(m.Name)
	if known && !previous.Digest.Equal(m.Digest) {
		d.AddError("Refusing to overwrite shared CA", "Rotate using a new inventory filename; retire the old trust anchor separately.")
		return
	}
	found, v, err := r.lookup(ctx, name)
	if err != nil {
		d.AddError("Cannot read trust inventory", err.Error())
		return
	}
	if found && !known {
		d.AddError("Certificate name already exists", "Verify its fingerprint independently and import it explicitly; existing entries are not overwritten or adopted by name.")
		return
	}
	if found && known && !previous.Version.IsNull() && !previous.Version.Equal(v) {
		d.AddError("Certificate inventory version changed", "Verify the remote certificate before reimporting.")
		return
	}
	if !found {
		payload, err := json.Marshal(map[string]any{"certificate": []uploadFile{{Name: name, Kind: "ca", Cert: []byte(m.PEM.ValueString())}}})
		if err != nil {
			d.AddError("Cannot prepare CA upload", err.Error())
			return
		}
		res, err := r.client.Post(certPath, string(payload), nd.NoLogPayload, caContext(ctx))
		if err != nil {
			d.AddError("Cannot upload trusted CA", err.Error())
			return
		}
		if !successfulUpload(res, strings.TrimSuffix(name, ".pem")) {
			d.AddError("CA upload was not confirmed", "Expected a successful per-certificate result for the requested filename.")
			return
		}
		found, v, err = r.lookup(ctx, name)
		if err != nil || !found {
			d.AddError("Cannot confirm CA inventory after upload", fmt.Sprintf("Check CA %s before retrying; import it if present.", name))
			return
		}
	}
	m.Version = v
	d.Append(state.Set(ctx, m)...)
}
func (r *trustedCA) Create(ctx context.Context, q resource.CreateRequest, p *resource.CreateResponse) {
	r.write(ctx, q.Plan, nil, &p.State, &p.Diagnostics)
}
func (r *trustedCA) Update(ctx context.Context, q resource.UpdateRequest, p *resource.UpdateResponse) {
	var old caModel
	p.Diagnostics.Append(q.State.Get(ctx, &old)...)
	if !p.Diagnostics.HasError() {
		r.write(ctx, q.Plan, &old, &p.State, &p.Diagnostics)
	}
}
func (r *trustedCA) Read(ctx context.Context, q resource.ReadRequest, p *resource.ReadResponse) {
	var m caModel
	p.Diagnostics.Append(q.State.Get(ctx, &m)...)
	if p.Diagnostics.HasError() {
		return
	}
	found, v, err := r.lookup(ctx, m.Name.ValueString())
	if err != nil {
		p.Diagnostics.AddError("Cannot read trusted CA inventory", err.Error())
		return
	}
	if !found {
		p.State.RemoveResource(ctx)
		return
	}
	if !m.Version.IsNull() && !m.Version.Equal(v) {
		p.Diagnostics.AddError("Trusted CA inventory version changed", "The API does not return the remote PEM. Independently verify its fingerprint before reimporting.")
		return
	}
	m.Version = v
	p.Diagnostics.Append(p.State.Set(ctx, m)...)
}
func (*trustedCA) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {} // Retain shared trust on destroy.
func (*trustedCA) ImportState(ctx context.Context, q resource.ImportStateRequest, p *resource.ImportStateResponse) {
	name, digest, ok := strings.Cut(q.ID, "@")
	if !ok || !caName.MatchString(name) || !caHash.MatchString(digest) {
		p.Diagnostics.AddError("Invalid trusted CA import ID", "Use filename.pem@<independently verified lowercase SHA-256 fingerprint>.")
		return
	}
	p.Diagnostics.Append(p.State.Set(ctx, caModel{Name: types.StringValue(name), Digest: types.StringValue(digest)})...)
}
