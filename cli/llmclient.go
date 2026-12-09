package cli

import (
	"net/http"
	"net/url"
	"strings"
)

// headerRoundTripper injects headers into model API requests without clobbering
// values the provider already set (e.g. content-type, authorization).
type headerRoundTripper struct {
	base    http.RoundTripper
	headers map[string]string
}

func (h headerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	for k, v := range h.headers {
		if v == "" {
			continue
		}
		if r.Header.Get(k) == "" {
			r.Header.Set(k, v)
		}
	}
	return h.base.RoundTrip(r)
}

// modelHTTPClient builds the HTTP client used for model API calls. For OpenCode
// endpoints it adds the stable x-opencode-session header that OpenCode Go
// requires (routing + prompt caching) and a non-generic User-Agent. It preserves
// the default transport's timeouts/pool and the optional model proxy.
func modelHTTPClient(baseURL, proxy, sessionID string) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(proxy) != "" {
		if u, err := url.Parse(proxy); err == nil && u.Host != "" {
			tr.Proxy = http.ProxyURL(u)
		}
	} else {
		tr.Proxy = http.ProxyFromEnvironment
	}
	headers := map[string]string{"User-Agent": "artemisia"}
	if strings.Contains(strings.ToLower(baseURL), "opencode.ai") {
		headers["x-opencode-session"] = sessionID
	}
	return &http.Client{Transport: headerRoundTripper{base: tr, headers: headers}}
}
