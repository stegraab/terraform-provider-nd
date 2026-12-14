// SPDX-License-Identifier: MPL-2.0
package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	nd "github.com/netascode/go-nd"
)

func configureInfraClient(_ context.Context, q resource.ConfigureRequest, p *resource.ConfigureResponse, dest **nd.Client) {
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
		p.Diagnostics.AddError("Verified HTTPS required", "Use a trusted HTTPS connection for dashboard credentials.")
		return
	}
	c, err := nd.NewClient(src.Url, src.BasePath, src.Usr, src.Pwd, src.Domain, false, nd.MaxRetries(0))
	if err != nil {
		p.Diagnostics.AddError("Cannot configure dashboard client", err.Error())
		return
	}
	c.HttpClient.Transport = src.HttpClient.Transport
	c.HttpClient.Timeout = src.HttpClient.Timeout
	c.HttpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	*dest = &c
}

// Use status codes (not text matching) for 404, and never log request/response bodies:
// some dashboards return the client secret in a successful GET or an error response.
func infraJSON(ctx context.Context, c *nd.Client, method, endpoint string, body, out any) (int, error) {
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return 0, err
		}
	}
	if err := c.Authenticate(); err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Url+c.BasePath+endpoint, &buf)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HttpClient.Do(req)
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
