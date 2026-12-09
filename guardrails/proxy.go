package guardrails

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Proxy is a local HTTP/HTTPS (CONNECT) egress gate. It enforces the policy
// allowlist, applies noise pacing, and optionally chains to an upstream
// intercept proxy (--proxy).
type Proxy struct {
	policy   *Policy
	noise    *Noise
	upstream *url.URL

	ln   net.Listener
	srv  *http.Server
	url  string
	once sync.Once

	upMu sync.RWMutex
}

// StartProxy starts the local egress gate on a random loopback port.
func StartProxy(policy *Policy, noise *Noise, upstream string) (*Proxy, error) {
	var up *url.URL
	if strings.TrimSpace(upstream) != "" {
		u, err := url.Parse(upstream)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("guardrails: invalid upstream proxy %q", upstream)
		}
		up = u
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{policy: policy, noise: noise, upstream: up, ln: ln, url: "http://" + ln.Addr().String()}
	p.srv = &http.Server{Handler: p}
	go func() { _ = p.srv.Serve(ln) }()
	if policy != nil {
		policy.ProxyURL = p.url
	}
	return p, nil
}

// URL is the http://127.0.0.1:port address tools should use as their proxy.
func (p *Proxy) URL() string { return p.url }

// Upstream returns the optional intercept proxy the gate chains to, or "".
func (p *Proxy) Upstream() string {
	p.upMu.RLock()
	defer p.upMu.RUnlock()
	if p.upstream == nil {
		return ""
	}
	return p.upstream.String()
}

// SetUpstream replaces the upstream intercept proxy at runtime. An empty value
// clears the chain so the gate dials targets directly.
func (p *Proxy) SetUpstream(raw string) error {
	raw = strings.TrimSpace(raw)
	var up *url.URL
	if raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return fmt.Errorf("guardrails: invalid upstream proxy %q", raw)
		}
		up = u
	}
	p.upMu.Lock()
	p.upstream = up
	p.upMu.Unlock()
	return nil
}

func (p *Proxy) upstreamURL() *url.URL {
	p.upMu.RLock()
	defer p.upMu.RUnlock()
	return p.upstream
}

// Close stops the proxy.
func (p *Proxy) Close() error {
	var err error
	p.once.Do(func() {
		if p.srv != nil {
			err = p.srv.Close()
		}
		if p.ln != nil {
			_ = p.ln.Close()
		}
	})
	return err
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *Proxy) acquire(ctx context.Context, host string) (func(), error) {
	if p.noise == nil {
		return func() {}, nil
	}
	return p.noise.Acquire(ctx, host)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if !p.policy.AllowHost(host) {
		http.Error(w, "guardrail: target outside the authorized egress scope", http.StatusForbidden)
		return
	}
	release, err := p.acquire(r.Context(), host)
	if err != nil {
		http.Error(w, "guardrail: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer release()

	var server net.Conn
	if up := p.upstreamURL(); up != nil {
		server, err = dialUpstreamConnect(up, host, r.Header)
	} else {
		server, err = net.DialTimeout("tcp", host, 15*time.Second)
	}
	if err != nil {
		http.Error(w, "guardrail: upstream dial failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer server.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "guardrail: response writer cannot hijack", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(server, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, server); done <- struct{}{} }()
	<-done
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Host
	if target == "" {
		target = r.Host
	}
	if !p.policy.AllowHost(target) {
		http.Error(w, "guardrail: target outside the authorized egress scope", http.StatusForbidden)
		return
	}
	release, err := p.acquire(r.Context(), target)
	if err != nil {
		http.Error(w, "guardrail: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer release()

	out := r.Clone(r.Context())
	out.RequestURI = ""
	if out.URL.Scheme == "" {
		out.URL.Scheme = "http"
	}
	out.Header.Del("Proxy-Connection")

	tr := http.DefaultTransport.(*http.Transport).Clone()
	if up := p.upstreamURL(); up != nil {
		tr.Proxy = http.ProxyURL(up)
	} else {
		tr.Proxy = nil
	}
	resp, err := tr.RoundTrip(out)
	if err != nil {
		http.Error(w, "guardrail: upstream request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func dialUpstreamConnect(up *url.URL, target string, header http.Header) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", up.Host, 15*time.Second)
	if err != nil {
		return nil, err
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	if up.User != nil {
		user := up.User.Username()
		pass, _ := up.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		req.Header.Set("Proxy-Authorization", "Basic "+token)
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("upstream proxy returned %s", resp.Status)
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}
