// SPDX-License-Identifier: MPL-2.0
package provider

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/types"
	nd "github.com/netascode/go-nd"
	"github.com/stretchr/testify/require"
)

func gatewayFixture(t *testing.T) (root, leaf, key string) {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	end := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, end, ca, &k.PublicKey, caKey)
	require.NoError(t, err)
	encode := func(kind string, d []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: d}))
	}
	return encode("CERTIFICATE", caDER), encode("CERTIFICATE", der), encode("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k))
}

// A real TLS listener keeps serving its original leaf after inventory attachment.
// Only a cookie-authenticated v4 PUT causes the listener to load the new PEM.
func TestWebServerGatewayRotation(t *testing.T) {
	root, cert, key := gatewayFixture(t)
	var active atomic.Pointer[tls.Certificate]
	var puts, uploads, attachments atomic.Int32
	var inventoryName, live string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version.json":
			io.WriteString(w, "{}")
		case "/login":
			io.WriteString(w, `{"token":"fixture"}`)
		case gatewaySettingsPath:
			json.NewEncoder(w).Encode(object{"config": object{"log_level": "info", "disable_refresh_csrf_check": false, "http_server_options": object{"ssl_ciphers": []string{"unchanged"}, "certificate": object{"cert": live}}}})
		case gatewayPath:
			cookie, err := r.Cookie("AuthCookie")
			require.NoError(t, err)
			require.Equal(t, "fixture", cookie.Value)
			if r.Method == http.MethodGet {
				json.NewEncoder(w).Encode(object{"metadata": object{"resourceVersion": 7}, "spec": object{"name": "default", "idleSessionTimeoutSeconds": 1234, "httpServerOptions": object{"minVersion": "TLS12", "certificateMetadata": object{"domainName": "*", "certificate": live, "rootCA": root}}}})
				return
			}
			require.Equal(t, "PUT", r.Method)
			var body struct {
				Spec struct {
					Idle int `json:"idleSessionTimeoutSeconds"`
					HTTP struct {
						Min  string            `json:"minVersion"`
						Cert map[string]string `json:"certificateMetadata"`
					} `json:"httpServerOptions"`
				} `json:"spec"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			cm := body.Spec.HTTP.Cert
			require.Equal(t, 1234, body.Spec.Idle)
			require.Equal(t, "TLS12", body.Spec.HTTP.Min)
			require.Equal(t, "*", cm["domainName"])
			require.Equal(t, root, cm["rootCA"])
			require.Equal(t, key, cm["key"])
			pair, err := tls.X509KeyPair([]byte(cm["certificate"]), []byte(cm["key"]))
			require.NoError(t, err)
			live = cm["certificate"]
			puts.Add(1)
			active.Store(&pair)
			io.WriteString(w, "{}")
		case "/api/v1" + certPath:
			if r.Method == http.MethodGet {
				io.WriteString(w, `{"certificateMetadata":[]}`)
				return
			}
			var data struct {
				Files []uploadFile `json:"certificate"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&data))
			require.Len(t, data.Files, 1)
			inventoryName = data.Files[0].Name
			require.Contains(t, string(data.Files[0].Key), "BEGIN ENCRYPTED PRIVATE KEY")
			uploads.Add(1)
			json.NewEncoder(w).Encode(object{"certificateMetadata": []object{{"certificateName": inventoryName, "status": "success"}}})
		default:
			if strings.HasPrefix(r.URL.Path, "/api/v1/infra/security/features/webServer/certificates/") && r.Method == "PUT" {
				attachments.Add(1)
				io.WriteString(w, "{}")
				return
			}
			http.NotFound(w, r)
		}
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{*active.Load()}}, nil
	}}
	server.StartTLS()
	defer server.Close()
	initial := server.TLS.Certificates[0]
	active.Store(&initial)
	live = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: initial.Certificate[0]}))
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	require.True(t, roots.AppendCertsFromPEM([]byte(root)))
	c, err := nd.NewClient(server.URL, "/api/v1", "fixture", "fixture", "local", false)
	require.NoError(t, err)
	c.HttpClient.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	r := webServerCertificate{client: &c}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		require.NoError(t, r.reconcile(ctx, cert, key, types.StringNull(), types.StringNull()))
	}
	require.EqualValues(t, 1, puts.Load())
	require.EqualValues(t, 1, attachments.Load())
	require.EqualValues(t, 1, uploads.Load())
}

func TestGatewayGuardrails(t *testing.T) {
	root, leaf, _ := gatewayFixture(t)
	b, _ := pem.Decode([]byte(leaf))
	parsed, err := x509.ParseCertificate(b.Bytes)
	require.NoError(t, err)
	data := object{"metadata": object{"resourceVersion": "91"}, "spec": object{"name": "default", "httpServerOptions": object{"certificateMetadata": object{"certificate": root, "rootCA": ""}}}}
	_, err = prepareGateway(data, parsed, leaf, "key", "", "", false)
	require.Error(t, err)
	g, err := prepareGateway(data, parsed, leaf, "key", root, "", true)
	require.NoError(t, err)
	require.Equal(t, "91", g.version)
	require.True(t, g.changed)
	for _, tc := range []struct {
		name, revision string
		settings       object
		want           string
	}{{"revision changed", "92", object{"http_server_options": object{}}, "revision changed"}, {"settings changed", "91", object{"http_server_options": object{}, "log_level": "another value"}, "settings changed"}} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, http.MethodGet, r.Method)
				if r.URL.Path == gatewayPath {
					json.NewEncoder(w).Encode(object{"metadata": object{"resourceVersion": tc.revision}})
					return
				}
				json.NewEncoder(w).Encode(object{"config": object{"http_server_options": object{"certificate": object{}}}})
			}))
			defer server.Close()
			c := nd.Client{Url: server.URL, HttpClient: server.Client(), Token: "fixture"}
			require.ErrorContains(t, g.activate(context.Background(), &c, tc.settings), tc.want)
		})
	}
}

func TestGatewayWriteSuppressesErrorBodyAndRedirect(t *testing.T) {
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusInternalServerError} {
		var targetCalls atomic.Int32
		target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetCalls.Add(1) }))
		first := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", target.URL)
			w.WriteHeader(code)
			io.WriteString(w, "sensitive-fixture-response")
		}))
		c := nd.Client{Url: first.URL, HttpClient: first.Client(), Token: "fixture"}
		_, err := gatewayRequest(context.Background(), &c, http.MethodPut, gatewayPath, []byte("private-fixture-body"))
		require.Error(t, err)
		require.NotContains(t, err.Error(), "fixture")
		require.Zero(t, targetCalls.Load())
		first.Close()
		target.Close()
	}
}
