// Package oast provides a local out-of-band application security testing
// callback receiver. It is a plain HTTP listener with correlation tokens and an
// append-only event log, suitable for blind SSRF, blind XSS, XXE and OOB
// injection proofs when the target can reach the listener (same host/lab) or
// the operator exposes it through a controlled public URL/tunnel.
package oast

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Event is one callback received from a target.
type Event struct {
	ID          string              `json:"id"`
	Label       string              `json:"label,omitempty"`
	ReceivedAt  string              `json:"received_at"`
	Method      string              `json:"method"`
	Path        string              `json:"path"`
	RawQuery    string              `json:"raw_query,omitempty"`
	RemoteAddr  string              `json:"remote_addr"`
	Headers     map[string][]string `json:"headers,omitempty"`
	ContentType string              `json:"content_type,omitempty"`
	Body        string              `json:"body,omitempty"`
	BodyBytes   int                 `json:"body_bytes,omitempty"`
}

// Config configures the receiver.
type Config struct {
	ListenAddr string // empty -> 127.0.0.1:0
	PublicURL  string // optional base URL reachable from the target
	SessionDir string
	MaxEvents  int // in-memory retention (default 1000)
	MaxBody    int // per-callback body cap (default 64 KiB)
}

// Server is the callback receiver. It is safe for concurrent use.
type Server struct {
	mu       sync.Mutex
	logMu    sync.Mutex
	ln       net.Listener
	srv      *http.Server
	base     string
	public   string
	prefix   string
	dir      string
	eventLog string
	events   []Event
	notify   chan struct{}
	max      int
	maxBody  int
	closed   bool
}

// New starts the HTTP callback listener.
func New(cfg Config) (*Server, error) {
	addr := strings.TrimSpace(cfg.ListenAddr)
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	public := strings.TrimRight(strings.TrimSpace(cfg.PublicURL), "/")
	prefix := ""
	if u, err := url.Parse(public); err == nil && u.Path != "" && u.Path != "/" {
		prefix = "/" + strings.Trim(u.Path, "/")
	}
	s := &Server{
		ln:       ln,
		base:     "http://" + ln.Addr().String(),
		public:   public,
		prefix:   prefix,
		dir:      cfg.SessionDir,
		eventLog: filepath.Join(cfg.SessionDir, "oast", "events.jsonl"),
		notify:   make(chan struct{}),
		max:      cfg.MaxEvents,
		maxBody:  cfg.MaxBody,
	}
	if s.max <= 0 {
		s.max = 1000
	}
	if s.maxBody <= 0 {
		s.maxBody = 64 << 10
	}
	if s.dir != "" {
		_ = os.MkdirAll(filepath.Join(s.dir, "oast"), 0o700)
	}
	s.srv = &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

// Host returns the host:port of the callback base (public override when set).
func (s *Server) Host() string {
	if s == nil {
		return ""
	}
	u, err := url.Parse(s.BaseURL())
	if err != nil {
		return ""
	}
	return u.Host
}

// BaseURL returns the URL clients should use (public override when set).
func (s *Server) BaseURL() string {
	if s == nil {
		return ""
	}
	if s.public != "" {
		return s.public
	}
	return s.base
}

func (s *Server) token() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// URL returns a fresh callback URL for label.
func (s *Server) URL(label string) (string, error) {
	if s == nil {
		return "", fmt.Errorf("oast is disabled")
	}
	label = strings.TrimSpace(label)
	tok, err := s.token()
	if err != nil {
		return "", err
	}
	u := s.BaseURL() + "/" + tok
	if label != "" {
		u += "/" + url.PathEscape(label)
	}
	return u, nil
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := readLimited(r.Body, s.maxBody)
	ev := Event{
		ReceivedAt:  time.Now().UTC().Format(time.RFC3339Nano),
		Method:      r.Method,
		Path:        r.URL.Path,
		RawQuery:    r.URL.RawQuery,
		RemoteAddr:  r.RemoteAddr,
		Headers:     map[string][]string{},
		ContentType: r.Header.Get("Content-Type"),
		Body:        string(body),
		BodyBytes:   len(body),
	}
	for k, v := range r.Header {
		ev.Headers[k] = append([]string(nil), v...)
	}
	parsePath := r.URL.Path
	if s.prefix != "" && strings.HasPrefix(parsePath, s.prefix) {
		parsePath = strings.TrimPrefix(parsePath, s.prefix)
	}
	parts := strings.Split(strings.Trim(parsePath, "/"), "/")
	if len(parts) > 0 && parts[0] != "" {
		ev.ID = parts[0]
	}
	if len(parts) > 1 {
		if label, err := url.PathUnescape(parts[1]); err == nil {
			ev.Label = label
		}
	}
	s.mu.Lock()
	s.events = append(s.events, ev)
	if len(s.events) > s.max {
		s.events = s.events[len(s.events)-s.max:]
	}
	close(s.notify)
	s.notify = make(chan struct{})
	s.mu.Unlock()
	if s.dir != "" {
		line, _ := json.Marshal(ev)
		s.logMu.Lock()
		if f, err := os.OpenFile(s.eventLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			_, _ = f.Write(append(line, '\n'))
			_ = f.Close()
		}
		_ = os.WriteFile(filepath.Join(s.dir, "oast", ev.ID+".txt"), []byte(renderEvent(ev)), 0o600)
		s.logMu.Unlock()
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("artemisia-oast: ok\n"))
}

func renderEvent(ev Event) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s%s from %s\n%s\n\n", ev.Method, ev.Path, "?"+ev.RawQuery, ev.RemoteAddr, ev.ReceivedAt)
	for k, vals := range ev.Headers {
		for _, v := range vals {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	b.WriteString("\n")
	b.WriteString(ev.Body)
	return b.String()
}

func readLimited(r interface{ Read([]byte) (int, error) }, max int) ([]byte, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := r.Read(tmp)
		if n > 0 {
			if len(buf)+n > max {
				buf = append(buf, tmp[:max-len(buf)]...)
				return buf, nil
			}
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			return buf, nil
		}
	}
}

// Events returns events received after since (RFC3339Nano). wait blocks up to
// that duration for a new callback; zero returns immediately.
func (s *Server) Events(since string, wait time.Duration) []Event {
	if s == nil {
		return nil
	}
	if wait > 0 {
		s.mu.Lock()
		newer := false
		for _, ev := range s.events {
			if since == "" || ev.ReceivedAt > since {
				newer = true
				break
			}
		}
		ch := s.notify
		s.mu.Unlock()
		if !newer {
			select {
			case <-ch:
			case <-time.After(wait):
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Event, 0, len(s.events))
	sinceTime, sinceErr := time.Parse(time.RFC3339Nano, since)
	for _, ev := range s.events {
		if since != "" {
			evTime, err := time.Parse(time.RFC3339Nano, ev.ReceivedAt)
			if sinceErr == nil && err == nil {
				if !evTime.After(sinceTime) {
					continue
				}
			} else if ev.ReceivedAt <= since {
				continue
			}
		}
		out = append(out, ev)
	}
	return out
}

// Clear drops the in-memory event list (the append-only log and files stay).
func (s *Server) Clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.events = nil
	s.mu.Unlock()
}

// Close stops the listener.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	if s.srv != nil {
		return s.srv.Close()
	}
	return nil
}
