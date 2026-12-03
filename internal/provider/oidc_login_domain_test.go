// SPDX-License-Identifier: MPL-2.0
package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	nd "github.com/netascode/go-nd"
	"github.com/stretchr/testify/require"
)

func TestOIDCLoginDomainLifecycle(t *testing.T) {
	ctx := context.Background()
	var stored *domainDocument
	writes := 0
	defaultName := "local"
	expectedSecret := "fixture-one"
	var failRead bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer fixture", r.Header.Get("Authorization"))
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/infra/aaa/logindomains/pilot":
			if failRead {
				http.Error(w, "sensitive-diagnostic", 403)
				return
			}
			if stored == nil {
				http.NotFound(w, r)
				return
			}
			json.NewEncoder(w).Encode(stored)
		case "POST /api/v1/infra/aaa/loginDomains", "PUT /api/v1/infra/aaa/logindomains/pilot":
			var v domainDocument
			require.NoError(t, json.NewDecoder(r.Body).Decode(&v))
			if r.Method == "POST" {
				require.Nil(t, stored)
			} else {
				require.NotNil(t, stored)
			}
			require.Equal(t, "OIDC", v.Realm)
			require.Equal(t, "pilot", v.Name)
			require.NotNil(t, v.Servers.OIDC.IDP)
			require.Equal(t, base64.StdEncoding.EncodeToString([]byte(expectedSecret)), v.Servers.OIDC.IDP.Secret)
			writes++
			stored = &v
		case "GET /api/v1/infra/aaa/defaultAuth":
			json.NewEncoder(w).Encode(map[string]string{"domainName": defaultName})
		case "DELETE /api/v1/infra/aaa/logindomains/pilot":
			stored = nil
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected endpoint %s %s", r.Method, r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	defer server.Close()
	client, err := nd.NewClient(server.URL, "/api/v1", "fixture", "fixture", "local", false)
	require.NoError(t, err)
	client.HttpClient = server.Client()
	client.Token = "fixture"
	client.AuthTimeStamp = time.Now()
	client.AuthTokenTimeout = time.Hour
	r := oidcLoginDomain{client: &client}
	schemaResp := resource.SchemaResponse{}
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	s := schemaResp.Schema
	scopes, d := types.SetValueFrom(ctx, types.StringType, []string{"openid", "profile"})
	require.False(t, d.HasError())
	m := oidcModel{Name: types.StringValue("pilot"), Description: types.StringValue("test"), Issuer: types.StringValue("https://issuer.example/realms/staff"), ClientID: types.StringValue("dashboard"), Version: types.Int64Value(1), Scopes: scopes, AuthType: types.StringValue("Localuser"), Username: types.StringValue("preferred_username"), Proxy: types.BoolValue(false)}
	inputs := func() (tfsdk.Plan, tfsdk.Config) {
		p := tfsdk.State{Schema: s}
		require.False(t, p.Set(ctx, m).HasError())
		c := m
		c.Secret = types.StringValue(expectedSecret)
		cfg := tfsdk.State{Schema: s}
		require.False(t, cfg.Set(ctx, c).HasError())
		return tfsdk.Plan{Schema: s, Raw: p.Raw}, tfsdk.Config{Schema: s, Raw: cfg.Raw}
	}
	plan, cfg := inputs()
	create := func() resource.CreateResponse {
		out := resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(ctx, resource.CreateRequest{Plan: plan, Config: cfg}, &out)
		return out
	}
	out := create()
	require.False(t, out.Diagnostics.HasError())
	require.True(t, create().Diagnostics.HasError())
	require.Equal(t, 1, writes)
	stored.Description = "changed elsewhere"
	stored.Servers.OIDC.IDP.Banner = "https://idp.example/notice"
	read := resource.ReadResponse{State: out.State}
	r.Read(ctx, resource.ReadRequest{State: out.State}, &read)
	require.False(t, read.Diagnostics.HasError())
	var actual oidcModel
	require.False(t, read.State.Get(ctx, &actual).HasError())
	require.Equal(t, "changed elsewhere", actual.Description.ValueString())
	require.True(t, actual.Secret.IsNull())
	expectedSecret = "fixture-two"
	m.Version = types.Int64Value(2)
	plan, cfg = inputs()
	updated := resource.UpdateResponse{State: read.State}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, Config: cfg, State: read.State}, &updated)
	require.False(t, updated.Diagnostics.HasError())
	require.Equal(t, 2, writes)
	require.Equal(t, "https://idp.example/notice", stored.Servers.OIDC.IDP.Banner)
	failRead = true
	_, err = r.get(ctx, "pilot")
	require.ErrorContains(t, err, "403")
	require.NotContains(t, err.Error(), "sensitive-diagnostic")
	failRead = false
	stored.Realm = "RADIUS"
	_, err = r.get(ctx, "pilot")
	require.Error(t, err)
	stored.Realm = "OIDC"
	defaultName = "pilot"
	del := resource.DeleteResponse{}
	r.Delete(ctx, resource.DeleteRequest{State: updated.State}, &del)
	require.True(t, del.Diagnostics.HasError())
	require.NotNil(t, stored)
	defaultName = "local"
	del = resource.DeleteResponse{}
	r.Delete(ctx, resource.DeleteRequest{State: updated.State}, &del)
	require.False(t, del.Diagnostics.HasError())
	require.Nil(t, stored)
	absent := resource.ReadResponse{State: updated.State}
	r.Read(ctx, resource.ReadRequest{State: updated.State}, &absent)
	require.True(t, absent.State.Raw.IsNull())
}
func TestOIDCDomainBoundaries(t *testing.T) {
	for _, name := range []string{"local", "LOCAL", "DefaultAuth", "../pilot", ""} {
		require.False(t, validDomain(name))
	}
	for _, issuer := range []string{"http://example.com", "https://u:p@example.com", "https://example.com?a=1", "https://example.com/#fragment"} {
		require.False(t, validateIssuer(issuer))
	}
}
