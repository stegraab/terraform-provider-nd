// SPDX-License-Identifier: MPL-2.0
package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	nd "github.com/netascode/go-nd"
	"github.com/stretchr/testify/require"
)

func TestConditionalDNSLifecycle(t *testing.T) {
	const before = `{"name":"cluster","networkingMode":"l2","externalServiceStatusList":[],"virtualIpList":[],"ntp":{"serverList":[{"host":"time.example"}]},"coredns":{"forwardList":[{"from":"another.example","toList":["192.0.2.1"]},{"toList":["192.0.2.53","192.0.2.54"]}],"searchDomainList":["example.com"]}}`
	var config jsonFields
	require.NoError(t, json.Unmarshal([]byte(before), &config))
	writes := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v1/infra/cluster/config", r.URL.Path)
		require.Equal(t, "Bearer fixture", r.Header.Get("Authorization"))
		switch r.Method {
		case "GET":
			json.NewEncoder(w).Encode(config)
		case "PUT":
			var change jsonFields
			require.NoError(t, json.NewDecoder(r.Body).Decode(&change))
			require.NotContains(t, change, "name")
			require.NotContains(t, change, "networkingMode")
			require.NotContains(t, change, "externalServiceStatusList")
			for k, v := range change {
				config[k] = v
			}
			writes++
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected %s", r.Method)
			w.WriteHeader(405)
		}
	}))
	defer server.Close()
	client, err := nd.NewClient(server.URL, "/api/v1", "fixture", "fixture", "local", false)
	require.NoError(t, err)
	client.HttpClient = server.Client()
	client.Token = "fixture"
	client.AuthTimeStamp = time.Now()
	client.AuthTokenTimeout = time.Hour
	ctx := context.Background()
	r := dnsForwardingRule{client: &client}
	f := forward{"corp.example", []string{"192.0.2.4", "192.0.2.3"}, "sequential"}
	require.NoError(t, r.change(ctx, "create", f))
	cfg, err := r.snapshot(ctx)
	require.NoError(t, err)
	got, err := cfg.get(f.Domain)
	require.NoError(t, err)
	require.Equal(t, &f, got)
	require.NotContains(t, cfg.rules[2], "from")
	require.JSONEq(t, `["192.0.2.53","192.0.2.54"]`, string(cfg.rules[2]["toList"]))
	require.Equal(t, `["example.com"]`, string(cfg.dns["searchDomainList"]))
	require.ErrorContains(t, r.change(ctx, "create", f), "import")
	require.Equal(t, 1, writes)
	f.Policy = "round_robin"
	f.Servers = []string{"192.0.2.3", "192.0.2.4"}
	require.NoError(t, r.change(ctx, "update", f))
	require.NoError(t, r.change(ctx, "delete", f))
	require.NoError(t, r.change(ctx, "delete", f))
	require.Equal(t, 3, writes)
	require.Error(t, r.change(ctx, "update", f))
	after, err := json.Marshal(config)
	require.NoError(t, err)
	require.JSONEq(t, before, string(after))
}
func TestConditionalDNSSafeMerge(t *testing.T) {
	for _, s := range []string{`{"unknownSetting":true}`, `{"ntp":{"keyList":[{"keyId":1}]}}`, `{"httpProxy":{"authentication":{"user":"name"}}}`} {
		var cfg clusterDNS
		require.NoError(t, json.Unmarshal([]byte(s), &cfg.config))
		_, err := cfg.payload()
		require.Error(t, err)
	}
	var cfg clusterDNS
	require.NoError(t, json.Unmarshal([]byte(`[{"from":"x.EXAMPLE."},{"from":"example."},{"from":"."}]`), &cfg.rules))
	i, p, err := cfg.locate("y.example")
	require.NoError(t, err)
	require.Equal(t, -1, i)
	require.Equal(t, 1, p)
	cfg.rules = append(cfg.rules, jsonFields{"from": json.RawMessage(`"x.example"`)})
	_, _, err = cfg.locate("x.example")
	require.ErrorContains(t, err, "duplicate")
}
