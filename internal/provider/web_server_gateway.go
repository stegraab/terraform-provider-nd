// SPDX-License-Identifier: MPL-2.0
package provider

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"

	nd "github.com/netascode/go-nd"
)

const gatewayPath = "/nexus/infra/api/aaa/v4/gatewayconfiguration/default"
const gatewaySettingsPath = "/api/config/dn/apigwcfg/default"

type object = map[string]any

func (r *webServerCertificate) gatewayClient() (*nd.Client, error) {
	src := r.client
	c, err := nd.NewClient(src.Url, src.BasePath, src.Usr, src.Pwd, src.Domain, false, nd.MaxRetries(0))
	if err != nil {
		return nil, err
	}
	c.HttpClient.Timeout = src.HttpClient.Timeout
	c.HttpClient.Transport = src.HttpClient.Transport
	c.HttpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if err = c.Authenticate(); err != nil {
		return nil, errors.New("could not authenticate to dashboard")
	}
	return &c, nil
}

// Unlike the inventory API this route uses AuthCookie. Never pass its request or
// response through SDK payload logging: a failed write may echo a private key.
func gatewayRequest(ctx context.Context, c *nd.Client, method, path string, body []byte) (object, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.Url+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.AddCookie(&http.Cookie{Name: "AuthCookie", Value: c.Token})
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *c.HttpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("gateway %s returned HTTP %d", method, res.StatusCode)
	}
	if method == http.MethodPut {
		return nil, nil
	}
	var result object
	dec := json.NewDecoder(io.LimitReader(res.Body, 1<<20))
	dec.UseNumber()
	if err = dec.Decode(&result); err != nil {
		return nil, errors.New("invalid gateway readback")
	}
	return result, nil
}
func gatewaySettings(ctx context.Context, c *nd.Client) (object, error) {
	data, err := gatewayRequest(ctx, c, http.MethodGet, gatewaySettingsPath, nil)
	if err != nil {
		return nil, err
	}
	cfg, ok := data["config"].(object)
	httpOpts, _ := cfg["http_server_options"].(object)
	if !ok || httpOpts == nil || httpOpts["certificate"] == nil {
		return nil, errors.New("incomplete gateway settings")
	}
	delete(httpOpts, "certificate")
	return cfg, nil
}
func caPool(text string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for text = strings.TrimSpace(text); text != ""; text = strings.TrimSpace(text) {
		if !strings.HasPrefix(text, "-----BEGIN CERTIFICATE-----") {
			return nil, errors.New("expected CA certificate PEM")
		}
		b, rest := pem.Decode([]byte(text))
		if b == nil || b.Type != "CERTIFICATE" {
			return nil, errors.New("invalid CA PEM")
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil || !cert.IsCA {
			return nil, errors.New("invalid CA certificate")
		}
		pool.AddCert(cert)
		text = string(rest)
	}
	return pool, nil
}

type gatewayChange struct {
	spec    object
	version string
	changed bool
}

// API versions may encode the revision as a JSON number or an opaque string.
func gatewayVersion(metadata object) string {
	switch v := metadata["resourceVersion"].(type) {
	case json.Number:
		return v.String()
	case string:
		return v
	default:
		return ""
	}
}

func prepareGateway(data object, leaf *x509.Certificate, cert, key, root, intermediate string, explicit bool) (gatewayChange, error) {
	spec, _ := data["spec"].(object)
	opts, _ := spec["httpServerOptions"].(object)
	meta, _ := opts["certificateMetadata"].(object)
	md, _ := data["metadata"].(object)
	version := gatewayVersion(md)
	if spec["name"] != "default" || meta == nil || version == "" {
		return gatewayChange{}, errors.New("invalid default gateway configuration or missing resource version")
	}
	liveRoot, _ := meta["rootCA"].(string)
	liveInt, _ := meta["intermediateCA"].(string)
	if !explicit {
		root, intermediate = liveRoot, liveInt
	}
	roots, err := caPool(root)
	if err != nil {
		return gatewayChange{}, err
	}
	inter, err := caPool(intermediate)
	if err != nil {
		return gatewayChange{}, err
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter}); err != nil {
		return gatewayChange{}, errors.New("leaf does not verify with gateway CA chain; provide gateway_root_ca_pem and the issuing intermediate if needed")
	}
	live, _ := meta["certificate"].(string)
	b, _ := pem.Decode([]byte(live))
	if b == nil {
		return gatewayChange{}, errors.New("cannot identify configured gateway leaf")
	}
	changed := !bytes.Equal(b.Bytes, leaf.Raw) || strings.TrimSpace(liveRoot) != strings.TrimSpace(root) || strings.TrimSpace(liveInt) != strings.TrimSpace(intermediate)
	if changed {
		if _, ok := leaf.PublicKey.(*rsa.PublicKey); !ok {
			return gatewayChange{}, errors.New("the versioned gateway activation API requires an RSA server key")
		}
	}
	// Keep all other spec fields as read (including timeouts and TLS options).
	// Replace read-only validity metadata with just the writable certificate fields.
	replacement := object{"certificate": cert, "key": key, "rootCA": root, "intermediateCA": intermediate}
	if domain, ok := meta["domainName"]; ok {
		replacement["domainName"] = domain
	}
	opts["certificateMetadata"] = replacement
	return gatewayChange{spec: spec, version: version, changed: changed}, nil
}
func (g gatewayChange) activate(ctx context.Context, c *nd.Client, before object) error {
	if !g.changed {
		return nil
	}
	settings, err := gatewaySettings(ctx, c)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(settings, before) {
		return errors.New("gateway settings changed during reconciliation; refusing activation")
	}
	current, err := gatewayRequest(ctx, c, http.MethodGet, gatewayPath, nil)
	if err != nil {
		return err
	}
	md, _ := current["metadata"].(object)
	if gatewayVersion(md) != g.version {
		return errors.New("gateway revision changed during reconciliation; refusing activation")
	}
	payload, err := json.Marshal(object{"spec": g.spec})
	if err != nil {
		return err
	}
	_, err = gatewayRequest(ctx, c, http.MethodPut, gatewayPath, payload)
	return err
}
