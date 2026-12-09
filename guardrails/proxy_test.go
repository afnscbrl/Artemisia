package guardrails

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestProxyEnforcesScopeAndForwardsLoopback(t *testing.T) {
	policy, _ := testPolicy(t, nil)
	proxy, err := StartProxy(policy, NewNoise("off"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "proxied-ok")
	}))
	defer srv.Close()

	pu, err := url.Parse(proxy.URL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "proxied-ok") {
		t.Fatalf("loopback through proxy = %q", body)
	}

	resp, err = client.Get("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope status = %d, want 403", resp.StatusCode)
	}
}

func TestProxyConnectLoopback(t *testing.T) {
	policy, _ := testPolicy(t, nil)
	proxy, err := StartProxy(policy, NewNoise("off"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls-ok")
	}))
	defer srv.Close()

	pu, _ := url.Parse(proxy.URL())
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test server
	}}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "tls-ok") {
		t.Fatalf("CONNECT body = %q", body)
	}
}
