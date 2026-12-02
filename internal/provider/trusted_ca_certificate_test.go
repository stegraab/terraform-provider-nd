// SPDX-License-Identifier: MPL-2.0
package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	nd "github.com/netascode/go-nd"
	"github.com/stretchr/testify/require"
)

func fixtureCA(t *testing.T, isCA bool) caModel {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(41), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	fp, err := leafFingerprint(cert)
	require.NoError(t, err)
	return caModel{Name: types.StringValue("issuer.pem"), PEM: types.StringValue(cert), Digest: types.StringValue(fp)}
}
func TestTrustedCAValidation(t *testing.T) {
	m := fixtureCA(t, true)
	require.NoError(t, validateCA(m))
	other := m
	other.Digest = types.StringValue(strings.Repeat("0", 64))
	require.Error(t, validateCA(other))
	other = m
	other.PEM = types.StringValue(m.PEM.ValueString() + m.PEM.ValueString())
	require.Error(t, validateCA(other))
	require.Error(t, validateCA(fixtureCA(t, false)))
}
func TestTrustedCALifecycle(t *testing.T) {
	ctx := context.Background()
	m := fixtureCA(t, true)
	name := m.Name.ValueString()
	exists := false
	reject := true
	uploads := 0
	version := 1
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v1"+certPath, r.URL.Path)
		switch r.Method {
		case "GET":
			rows := []map[string]any{}
			if exists {
				rows = append(rows, map[string]any{"certificateName": name, "certificateType": "ca", "version": version})
			}
			json.NewEncoder(w).Encode(map[string]any{"certificateMetadata": rows})
		case "POST":
			var body map[string][]map[string]string
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			require.Len(t, body, 1)
			require.Len(t, body["certificate"], 1)
			entry := body["certificate"][0]
			require.Len(t, entry, 3)
			require.Equal(t, "ca", entry["certificateType"])
			require.Equal(t, name, entry["certificateName"])
			require.Equal(t, base64.StdEncoding.EncodeToString([]byte(m.PEM.ValueString())), entry["certificate"])
			status := "failed"
			uploads++
			if !reject {
				exists = true
				status = "success"
			}
			w.WriteHeader(207)
			json.NewEncoder(w).Encode(map[string]any{"certificateMetadata": []map[string]string{{"certificateName": name, "status": status}}})
		default:
			t.Errorf("unexpected mutating request %s", r.Method)
			w.WriteHeader(405)
		}
	}))
	defer server.Close()
	c, err := nd.NewClient(server.URL, "/api/v1", "fixture", "fixture", "local", false, nd.MaxRetries(0))
	require.NoError(t, err)
	c.HttpClient = server.Client()
	c.Token = "fixture"
	c.AuthTimeStamp = time.Now()
	c.AuthTokenTimeout = time.Hour
	r := trustedCA{client: &c}
	sr := resource.SchemaResponse{}
	r.Schema(ctx, resource.SchemaRequest{}, &sr)
	desired := tfsdk.State{Schema: sr.Schema}
	require.False(t, desired.Set(ctx, m).HasError())
	plan := tfsdk.Plan{Schema: sr.Schema, Raw: desired.Raw}
	fresh := func() resource.CreateResponse { return resource.CreateResponse{State: tfsdk.State{Schema: sr.Schema}} }
	create := func() resource.CreateResponse {
		out := fresh()
		r.Create(ctx, resource.CreateRequest{Plan: plan}, &out)
		return out
	}
	require.True(t, create().Diagnostics.HasError())
	reject = false
	created := create()
	require.False(t, created.Diagnostics.HasError())
	require.True(t, create().Diagnostics.HasError())
	require.Equal(t, 2, uploads)
	imp := resource.ImportStateResponse{State: tfsdk.State{Schema: sr.Schema}}
	r.ImportState(ctx, resource.ImportStateRequest{ID: name + "@" + m.Digest.ValueString()}, &imp)
	require.False(t, imp.Diagnostics.HasError())
	read := resource.ReadResponse{State: imp.State}
	r.Read(ctx, resource.ReadRequest{State: imp.State}, &read)
	require.False(t, read.Diagnostics.HasError())
	out := resource.UpdateResponse{State: read.State}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, State: read.State}, &out)
	require.False(t, out.Diagnostics.HasError())
	require.Equal(t, 2, uploads)
	r.Delete(ctx, resource.DeleteRequest{State: created.State}, &resource.DeleteResponse{})
	require.True(t, exists)
	version++
	drift := resource.ReadResponse{State: out.State}
	r.Read(ctx, resource.ReadRequest{State: out.State}, &drift)
	require.True(t, drift.Diagnostics.HasError())
	exists = false
	absent := resource.ReadResponse{State: out.State}
	r.Read(ctx, resource.ReadRequest{State: out.State}, &absent)
	require.False(t, absent.Diagnostics.HasError())
	require.True(t, absent.State.Raw.IsNull())
}
