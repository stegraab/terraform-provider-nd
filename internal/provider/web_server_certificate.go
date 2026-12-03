// SPDX-License-Identifier: MPL-2.0
package provider

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	nd "github.com/netascode/go-nd"
	"github.com/youmark/pkcs8"
	"terraform-provider-nd/internal/registry"
)

func init() {
	registry.RegisterResource("infra", func() resource.Resource { return &webServerCertificate{} })
}

type webServerCertificate struct{ client *nd.Client }
type certModel struct {
	Certificate  types.String `tfsdk:"certificate_pem"`
	Root         types.String `tfsdk:"gateway_root_ca_pem"`
	Intermediate types.String `tfsdk:"gateway_intermediate_ca_pem"`
	Key          types.String `tfsdk:"private_key_pem_wo"`
}

func (*webServerCertificate) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_web_server_certificate"
}
func (*webServerCertificate) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{Description: "Manages the active Nexus Dashboard webServer system certificate. Destroy relinquishes management without removing the serving certificate.", Attributes: map[string]schema.Attribute{
		"gateway_root_ca_pem":         schema.StringAttribute{Optional: true, Description: "Public root CA PEM for the management listener. Omit to reuse its current chain."},
		"gateway_intermediate_ca_pem": schema.StringAttribute{Optional: true, Description: "Public intermediate PEM chain, used with gateway_root_ca_pem. Omit for a leaf signed directly by that root."},
		"certificate_pem":             schema.StringAttribute{Required: true, Description: "One PEM-encoded server leaf certificate. Install issuer trust on the dashboard separately."},
		"private_key_pem_wo":          schema.StringAttribute{Required: true, Sensitive: true, WriteOnly: true, Description: "Matching unencrypted PEM private key. Read from configuration only, never saved to plan or state."},
	}}
}
func (r *webServerCertificate) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*NDClient)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider client", "Expected a Nexus Dashboard client.")
		return
	}
	r.client = c.ApiClient
}
func (r *webServerCertificate) secure() error {
	u, err := url.Parse(r.client.Url)
	if err != nil || u.Scheme != "https" || u.Host == "" || r.client.Insecure {
		return errors.New("certificate management requires a trusted HTTPS endpoint and insecure=false")
	}
	return nil
}

func leafFingerprint(cert string) (string, error) {
	block, rest := pem.Decode([]byte(cert))
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return "", errors.New("expected one PEM leaf certificate")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}
func (r *webServerCertificate) served(ctx context.Context) (string, error) {
	// Fresh connection for every probe: a pooled connection can report the old leaf after activation.
	client := &http.Client{Transport: r.client.HttpClient.Transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.client.Url+"/version.json", nil)
	if err != nil {
		return "", err
	}
	req.Close = true
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.TLS == nil || len(res.TLS.PeerCertificates) == 0 || len(res.TLS.VerifiedChains) == 0 || res.StatusCode != http.StatusOK {
		return "", errors.New("could not verify dashboard HTTPS endpoint")
	}
	sum := sha256.Sum256(res.TLS.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}

type uploadFile struct {
	Name string `json:"certificateName"`
	Kind string `json:"certificateType"`
	Cert []byte `json:"certificate,omitempty"`
	Key  []byte `json:"key,omitempty"`
}

func uploadPayload(cert, key, name string) (string, error) {
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		return "", errors.New("expected a valid certificate and matching private key")
	}
	pass := make([]byte, 32)
	if _, err = rand.Read(pass); err != nil {
		return "", err
	}
	password := base64.RawURLEncoding.EncodeToString(pass)
	encrypted, err := pkcs8.MarshalPrivateKey(pair.PrivateKey, []byte(password), nil)
	if err != nil {
		return "", errors.New("could not encrypt supplied private key")
	}
	payload, err := json.Marshal(struct {
		Password string       `json:"password"`
		Files    []uploadFile `json:"certificate"`
	}{password, []uploadFile{{
		// ND 4.3.1 validates each system item independently as a cert/key pair.
		Name: name + ".pem", Kind: "system", Cert: []byte(cert),
		Key: pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: encrypted}),
	}}})
	return string(payload), err
}

const certPath = "/infra/security/certificates"

func successfulUpload(res nd.Res, name string) bool {
	rows := res.Get("certificateMetadata")
	if !rows.IsArray() {
		return false
	}
	seen := false
	for _, row := range rows.Array() {
		if row.Get("status").String() != "success" {
			return false
		}
		if row.Get("certificateName").String() == name+".pem" {
			seen = true
		}
	}
	return seen
}

// Choose a readable, per-issuance basename for new uploads. Reuse an older
// provider's entry on retry rather than duplicating or detaching it for display.
func systemInventoryName(leaf *x509.Certificate, rows nd.Res) (string, bool, error) {
	if !rows.IsArray() {
		return "", false, errors.New("invalid certificate inventory response")
	}
	digest := sha256.Sum256(leaf.Raw)
	friendly := fmt.Sprintf("dashboard-https-%s-%x", leaf.NotAfter.UTC().Format("2006-01-02"), digest[:8])
	legacy := fmt.Sprintf("tf-%x", digest)
	for _, name := range []string{friendly, legacy} {
		for _, row := range rows.Array() {
			if row.Get("certificateName").String() != name+".pem" {
				continue
			}
			if row.Get("certificateType").String() != "system" {
				return "", false, errors.New("certificate inventory filename is already used by another certificate type")
			}
			return name, true, nil
		}
	}
	return friendly, false, nil
}
func (r *webServerCertificate) reconcile(ctx context.Context, cert, key string, root, intermediate types.String) error {
	if err := r.secure(); err != nil {
		return err
	}
	fingerprint, err := leafFingerprint(cert)
	if err != nil {
		return err
	}
	block, _ := pem.Decode([]byte(cert))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return errors.New("invalid X.509 leaf certificate")
	}
	endpoint, _ := url.Parse(r.client.Url)
	if err := leaf.VerifyHostname(endpoint.Hostname()); err != nil {
		return errors.New("certificate does not cover the configured dashboard hostname or IP")
	}
	now := time.Now()
	if leaf.IsCA || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return errors.New("expected a currently valid end-entity certificate")
	}
	if len(leaf.ExtKeyUsage) > 0 {
		valid := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageAny || usage == x509.ExtKeyUsageServerAuth {
				valid = true
			}
		}
		if !valid {
			return errors.New("certificate does not permit TLS server authentication")
		}
	}
	if _, err := tls.X509KeyPair([]byte(cert), []byte(key)); err != nil {
		return errors.New("expected a valid certificate and matching private key")
	}
	serving, err := r.served(ctx)
	if err != nil {
		return err
	}
	if !intermediate.IsNull() && root.IsNull() {
		return errors.New("gateway_intermediate_ca_pem requires gateway_root_ca_pem")
	}
	if serving == fingerprint && root.IsNull() {
		return nil
	}
	// Use a private client: never follow a redirect with the upload body and never log payloads.
	c, err := r.gatewayClient()
	if err != nil {
		return err
	}
	withContext := func(req *nd.Req) { req.HttpReq = req.HttpReq.WithContext(ctx) }
	before, err := gatewaySettings(ctx, c)
	if err != nil {
		return err
	}
	gateway, err := gatewayRequest(ctx, c, http.MethodGet, gatewayPath, nil)
	if err != nil {
		return err
	}
	change, err := prepareGateway(gateway, leaf, cert, key, root.ValueString(), intermediate.ValueString(), !root.IsNull())
	if err != nil {
		return err
	}
	if serving == fingerprint && !change.changed {
		return nil
	}
	list, err := c.Get(certPath, nd.NoLogPayload, withContext)
	if err != nil {
		return err
	}
	name, exists, err := systemInventoryName(leaf, list.Get("certificateMetadata"))
	if err != nil {
		return err
	}
	if !exists {
		payload, err := uploadPayload(cert, key, name)
		if err != nil {
			return err
		}
		res, err := c.Post(certPath, payload, nd.NoLogPayload, withContext)
		if err != nil {
			return err
		}
		if !successfulUpload(res, name) {
			return errors.New("dashboard rejected one or more certificate upload items")
		}
	}
	_, attachErr := c.Put("/infra/security/features/webServer/certificates/"+name+".pem", "", nd.NoLogPayload, withContext)
	if attachErr != nil {
		return fmt.Errorf("webServer attachment failed; no gateway write attempted: %w", attachErr)
	}
	gatewayErr := change.activate(ctx, c, before)
	wait, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for {
		if got, e := r.served(wait); e == nil && got == fingerprint {
			data, e := gatewayRequest(wait, c, http.MethodGet, gatewayPath, nil)
			if e == nil {
				confirmed, e := prepareGateway(data, leaf, cert, key, root.ValueString(), intermediate.ValueString(), !root.IsNull())
				if e == nil && !confirmed.changed {
					after, e := gatewaySettings(wait, c)
					if e != nil {
						return e
					}
					if !reflect.DeepEqual(before, after) {
						return errors.New("gateway certificate activated but unrelated gateway settings changed; inspect before retrying")
					}
					return nil
				}
			}

		}
		select {
		case <-wait.Done():
			if gatewayErr != nil {
				return fmt.Errorf("gateway activation not confirmed: %w", gatewayErr)
			}
			return errors.New("dashboard did not serve the requested certificate before timeout")
		case <-time.After(2 * time.Second):
		}
	}
}
func (r *webServerCertificate) apply(ctx context.Context, plan tfsdk.Plan, config tfsdk.Config, state *tfsdk.State, d *diag.Diagnostics) {
	var model certModel
	var key types.String
	d.Append(plan.Get(ctx, &model)...)
	d.Append(config.GetAttribute(ctx, path.Root("private_key_pem_wo"), &key)...)
	if d.HasError() {
		return
	}
	if err := r.reconcile(ctx, model.Certificate.ValueString(), key.ValueString(), model.Root, model.Intermediate); err != nil {
		d.AddError("Cannot configure dashboard web server certificate", err.Error())
		return
	}
	model.Key = types.StringNull()
	d.Append(state.Set(ctx, model)...)
}
func (r *webServerCertificate) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.apply(ctx, req.Plan, req.Config, &resp.State, &resp.Diagnostics)
}
func (r *webServerCertificate) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.apply(ctx, req.Plan, req.Config, &resp.State, &resp.Diagnostics)
}
func (r *webServerCertificate) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m certModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.secure(); err != nil {
		resp.Diagnostics.AddError("Cannot verify dashboard certificate", err.Error())
		return
	}
	expected, err := leafFingerprint(m.Certificate.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid certificate state", err.Error())
		return
	}
	got, err := r.served(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Cannot verify dashboard certificate", err.Error())
		return
	}
	if got != expected {
		resp.State.RemoveResource(ctx)
		return
	}
	if !m.Root.IsNull() {
		c, err := r.gatewayClient()
		if err != nil {
			resp.Diagnostics.AddError("Cannot read gateway CA chain", err.Error())
			return
		}
		data, err := gatewayRequest(ctx, c, http.MethodGet, gatewayPath, nil)
		if err != nil {
			resp.Diagnostics.AddError("Cannot read gateway CA chain", err.Error())
			return
		}
		block, _ := pem.Decode([]byte(m.Certificate.ValueString()))
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			resp.Diagnostics.AddError("Invalid stored certificate", err.Error())
			return
		}
		g, err := prepareGateway(data, leaf, m.Certificate.ValueString(), "", m.Root.ValueString(), m.Intermediate.ValueString(), true)
		if err != nil {
			resp.Diagnostics.AddError("Cannot compare gateway CA chain", err.Error())
			return
		}
		if g.changed {
			resp.State.RemoveResource(ctx)
		}
	}
}
func (*webServerCertificate) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
} // Never detach the serving certificate on destroy.
