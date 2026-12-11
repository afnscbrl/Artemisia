// Package guardrails is the database-free safety layer for the Artemisia
// harness. It enforces the four guardrail blocks that the legacy web engine
// provided: scope/target allowlists, command/argv/third-party policy, egress +
// noise pacing, and process/filesystem isolation with environment scrubbing.
//
// Nothing here imports the SQL/server packages: the harness stays DB-free.
package guardrails

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"
)

// Decision is the outcome of a policy check.
type Decision struct {
	Action   string // allow | deny | ask
	Category string // install | dangerous | download | egress
	Reason   string
}

const (
	ActionAllow = "allow"
	ActionDeny  = "deny"
	ActionAsk   = "ask"
)

func allow() Decision             { return Decision{Action: ActionAllow} }
func deny(reason string) Decision { return Decision{Action: ActionDeny, Reason: reason} }
func ask(cat, reason string) Decision {
	return Decision{Action: ActionAsk, Category: cat, Reason: reason}
}

// Config builds a Policy.
type Config struct {
	WorkDir                                                             string
	SessionDir                                                          string
	HarnessDir                                                          string
	HomeDir                                                             string
	AllowPaths                                                          []string
	Scope                                                               []string
	AllowEgress                                                         []string
	AllowSecrets, AllowInstall, AllowDangerous, AllowAllEgress, Offline bool
	// AllowDangerous is the legacy master switch; setting any of the three
	// specific categories below is independent, and AllowDangerous enables all.
	AllowHostControl, AllowRawNetwork, AllowInlineCode bool
	StrictEgress                                       bool
	SandboxEnabled                                     bool
	Approve                                            func(ctx context.Context, category, reason string) bool
	Noise                                              *Noise
	// PocGuard selects the target-payload (RCE/SSRF) policy: enforce
	// (default), ask (operator approval) or off.
	PocGuard string
}

// Policy is the enforced safety boundary for one harness session.
type Policy struct {
	WorkDir     string
	SessionDir  string
	HarnessDir  string
	HomeDir     string
	SandboxHome string
	SandboxTmp  string

	// fs holds the operator-editable filesystem roots. It is a pointer so
	// WithApprove shares one live, lock-protected state between the session policy
	// and the orchestrator's per-worker copies; path checks read it concurrently
	// with the Guardrails tab edits.
	fs *fsState

	SandboxEnabled bool

	Noise    *Noise
	ProxyURL string

	Approve func(ctx context.Context, category, reason string) bool

	// st holds the operator-editable knobs (scope, offline, allow flags). It is a
	// pointer so WithApprove can share one live state between the session policy
	// and the orchestrator's per-worker copies.
	st *policyState
}

// fsState holds the writable/readable roots behind a lock so they can be edited
// live from the Guardrails tab while tools run.
type fsState struct {
	mu    sync.RWMutex
	write []string
	read  []string
}

func (f *fsState) writable() []string {
	if f == nil {
		return nil
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return append([]string(nil), f.write...)
}

func (f *fsState) readable() []string {
	if f == nil {
		return nil
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return append([]string(nil), f.read...)
}

type policyState struct {
	mu             sync.RWMutex
	allowSecrets   bool
	allowInstall   bool
	allowHost      bool // dangerous: host/system control
	allowNetwork   bool // dangerous: raw network / remote / DB / capture
	allowExec      bool // dangerous: inline interpreter code / destructive git
	allowAllEgress bool
	offline        bool
	strictEgress   bool
	pocMode        string
	callbackHosts  []string
	egress         []hostRule
}

type policySnapshot struct {
	allowSecrets   bool
	allowInstall   bool
	allowHost      bool
	allowNetwork   bool
	allowExec      bool
	allowAllEgress bool
	offline        bool
	strictEgress   bool
	pocMode        string
	callbackHosts  []string
	egress         []hostRule
}

func (s *policyState) snapshot() policySnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return policySnapshot{
		allowSecrets:   s.allowSecrets,
		allowInstall:   s.allowInstall,
		allowHost:      s.allowHost,
		allowNetwork:   s.allowNetwork,
		allowExec:      s.allowExec,
		allowAllEgress: s.allowAllEgress,
		offline:        s.offline,
		strictEgress:   s.strictEgress,
		pocMode:        s.pocMode,
		callbackHosts:  append([]string(nil), s.callbackHosts...),
		egress:         append([]hostRule(nil), s.egress...),
	}
}

// SetOffline toggles offline mode for the live session.
func (p *Policy) SetOffline(v bool) {
	if p == nil || p.st == nil {
		return
	}
	p.st.mu.Lock()
	p.st.offline = v
	p.st.mu.Unlock()
}

// OfflineMode reports whether offline mode is active.
func (p *Policy) OfflineMode() bool {
	if p == nil || p.st == nil {
		return false
	}
	p.st.mu.RLock()
	defer p.st.mu.RUnlock()
	return p.st.offline
}

// SetAllowSecrets toggles secret reads/writes for the live session.
func (p *Policy) SetAllowSecrets(v bool) {
	if p == nil || p.st == nil {
		return
	}
	p.st.mu.Lock()
	p.st.allowSecrets = v
	p.st.mu.Unlock()
}

// SecretsAllowed reports whether secret reads are permitted.
func (p *Policy) SecretsAllowed() bool {
	if p == nil || p.st == nil {
		return false
	}
	p.st.mu.RLock()
	defer p.st.mu.RUnlock()
	return p.st.allowSecrets
}

// SetAllowInstall toggles package installs for the live session.
func (p *Policy) SetAllowInstall(v bool) {
	if p == nil || p.st == nil {
		return
	}
	p.st.mu.Lock()
	p.st.allowInstall = v
	p.st.mu.Unlock()
}

// InstallAllowed reports whether package installs are permitted.
func (p *Policy) InstallAllowed() bool {
	if p == nil || p.st == nil {
		return false
	}
	p.st.mu.RLock()
	defer p.st.mu.RUnlock()
	return p.st.allowInstall
}

// --- dangerous categories (split so each can be enabled independently) ---

// SetAllowHostControl toggles the host/system dangerous set (privilege
// escalation, mount/format, power, services, firewall, accounts, kernel,
// containers, persistence, process control).
func (p *Policy) SetAllowHostControl(v bool) {
	if p == nil || p.st == nil {
		return
	}
	p.st.mu.Lock()
	p.st.allowHost = v
	p.st.mu.Unlock()
}

// HostControlAllowed reports whether host/system dangerous commands are allowed.
func (p *Policy) HostControlAllowed() bool {
	if p == nil || p.st == nil {
		return false
	}
	p.st.mu.RLock()
	defer p.st.mu.RUnlock()
	return p.st.allowHost
}

// SetAllowRawNetwork toggles the raw-network dangerous set (nc/nmap/ssh/DB/
// packet capture, openssl s_client, proxy overrides).
func (p *Policy) SetAllowRawNetwork(v bool) {
	if p == nil || p.st == nil {
		return
	}
	p.st.mu.Lock()
	p.st.allowNetwork = v
	p.st.mu.Unlock()
}

// RawNetworkAllowed reports whether raw-network commands are allowed.
func (p *Policy) RawNetworkAllowed() bool {
	if p == nil || p.st == nil {
		return false
	}
	p.st.mu.RLock()
	defer p.st.mu.RUnlock()
	return p.st.allowNetwork
}

// SetAllowInlineCode toggles inline interpreter code and destructive git.
func (p *Policy) SetAllowInlineCode(v bool) {
	if p == nil || p.st == nil {
		return
	}
	p.st.mu.Lock()
	p.st.allowExec = v
	p.st.mu.Unlock()
}

// InlineCodeAllowed reports whether inline code / destructive git is allowed.
func (p *Policy) InlineCodeAllowed() bool {
	if p == nil || p.st == nil {
		return false
	}
	p.st.mu.RLock()
	defer p.st.mu.RUnlock()
	return p.st.allowExec
}

// SetAllowDangerous is the legacy master switch: it enables/disables all three
// dangerous categories together.
func (p *Policy) SetAllowDangerous(v bool) {
	if p == nil || p.st == nil {
		return
	}
	p.st.mu.Lock()
	p.st.allowHost = v
	p.st.allowNetwork = v
	p.st.allowExec = v
	p.st.mu.Unlock()
}

// DangerousAllowed reports whether every dangerous category is enabled.
func (p *Policy) DangerousAllowed() bool {
	if p == nil || p.st == nil {
		return false
	}
	p.st.mu.RLock()
	defer p.st.mu.RUnlock()
	return p.st.allowHost && p.st.allowNetwork && p.st.allowExec
}

// SetAllowAllEgress toggles "any target host" for the live session.
func (p *Policy) SetAllowAllEgress(v bool) {
	if p == nil || p.st == nil {
		return
	}
	p.st.mu.Lock()
	p.st.allowAllEgress = v
	p.st.mu.Unlock()
}

// AllEgressAllowed reports whether any target host is allowed.
func (p *Policy) AllEgressAllowed() bool {
	if p == nil || p.st == nil {
		return false
	}
	p.st.mu.RLock()
	defer p.st.mu.RUnlock()
	return p.st.allowAllEgress
}

// SetStrictEgress toggles strict egress for the live session. In strict mode
// Bash runs with an isolated network namespace (bubblewrap only) so arbitrary
// subprocesses cannot bypass the egress allowlist with raw sockets. When the
// sandbox is unavailable, Bash is refused instead of running unconfined.
func (p *Policy) SetStrictEgress(v bool) {
	if p == nil || p.st == nil {
		return
	}
	p.st.mu.Lock()
	p.st.strictEgress = v
	p.st.mu.Unlock()
}

// StrictEgressMode reports whether strict egress is active.
func (p *Policy) StrictEgressMode() bool {
	if p == nil || p.st == nil {
		return false
	}
	p.st.mu.RLock()
	defer p.st.mu.RUnlock()
	return p.st.strictEgress
}

func normalizePocMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "off", "allow", "disabled":
		return "off"
	case "ask", "approve":
		return "ask"
	default:
		return "enforce"
	}
}

// SetPocGuard changes the target-payload policy for the live session.
// SetCallbackHosts registers operator-controlled OAST callback destinations so
// the PoC guard can allow a harmless OOB callback even when it is loopback.
// It does not expand the target egress scope.
func (p *Policy) SetCallbackHosts(hosts []string) {
	if p == nil || p.st == nil {
		return
	}
	clean := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if h != "" {
			clean = append(clean, h)
		}
	}
	p.st.mu.Lock()
	p.st.callbackHosts = clean
	p.st.mu.Unlock()
}

func (p *Policy) isCallbackHost(hostport string) bool {
	if p == nil || p.st == nil {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostport)), ".")
	p.st.mu.RLock()
	defer p.st.mu.RUnlock()
	for _, c := range p.st.callbackHosts {
		if h == c {
			return true
		}
	}
	return false
}

func (p *Policy) SetPocGuard(raw string) {
	if p == nil || p.st == nil {
		return
	}
	p.st.mu.Lock()
	p.st.pocMode = normalizePocMode(raw)
	p.st.mu.Unlock()
}

// PocGuardMode reports enforce, ask or off.
func (p *Policy) PocGuardMode() string {
	if p == nil || p.st == nil {
		return "enforce"
	}
	p.st.mu.RLock()
	defer p.st.mu.RUnlock()
	if p.st.pocMode == "" {
		return "enforce"
	}
	return p.st.pocMode
}

// SetEgress replaces the target allowlist with parsed scope/allow-egress
// entries. Loopback remains implicitly allowed.
func (p *Policy) SetEgress(scope, allowEgress []string) error {
	var rules []hostRule
	for _, raw := range append(append([]string{}, scope...), allowEgress...) {
		r, err := parseHostRule(raw)
		if err != nil {
			return err
		}
		rules = append(rules, *r)
	}
	if p == nil || p.st == nil {
		return nil
	}
	p.st.mu.Lock()
	p.st.egress = rules
	p.st.mu.Unlock()
	return nil
}

// NewPolicy normalises the allowed roots and parses the egress allowlist.
func NewPolicy(cfg Config) (*Policy, error) {
	p := &Policy{
		WorkDir:        absDir(cfg.WorkDir),
		SessionDir:     absDir(cfg.SessionDir),
		HarnessDir:     absDir(cfg.HarnessDir),
		HomeDir:        absDir(cfg.HomeDir),
		SandboxEnabled: cfg.SandboxEnabled,
		Noise:          cfg.Noise,
		Approve:        cfg.Approve,
		st: &policyState{
			allowSecrets:   cfg.AllowSecrets,
			allowInstall:   cfg.AllowInstall,
			allowHost:      cfg.AllowHostControl || cfg.AllowDangerous,
			allowNetwork:   cfg.AllowRawNetwork || cfg.AllowDangerous,
			allowExec:      cfg.AllowInlineCode || cfg.AllowDangerous,
			allowAllEgress: cfg.AllowAllEgress,
			offline:        cfg.Offline,
			strictEgress:   cfg.StrictEgress,
			pocMode:        normalizePocMode(cfg.PocGuard),
		},
	}
	if p.WorkDir == "" {
		return nil, errors.New("guardrails: working directory is required")
	}
	p.SandboxHome = filepath.Join(p.SessionDir, "sandbox", "home")
	p.SandboxTmp = filepath.Join(p.SessionDir, "sandbox", "tmp")
	if err := os.MkdirAll(p.SandboxHome, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(p.SandboxTmp, 0o755); err != nil {
		return nil, err
	}
	p.fs = &fsState{
		write: append([]string{p.WorkDir, p.SessionDir, p.SandboxHome, p.SandboxTmp}, absList(cfg.AllowPaths)...),
		read:  append([]string{p.WorkDir, p.SessionDir, p.SandboxHome, p.SandboxTmp, "/usr/share", "/opt"}, absList(cfg.AllowPaths)...),
	}

	for _, raw := range append(append([]string{}, cfg.Scope...), cfg.AllowEgress...) {
		r, err := parseHostRule(raw)
		if err != nil {
			return nil, err
		}
		p.st.egress = append(p.st.egress, *r)
	}
	return p, nil
}

func absDir(p string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	return filepath.Clean(p)
}

func absList(in []string) []string {
	var out []string
	for _, p := range in {
		if strings.TrimSpace(p) == "" {
			continue
		}
		out = append(out, absDir(p))
	}
	return out
}

// WithApprove returns a shallow copy with a different approval callback. The
// orchestrator uses this to avoid concurrent terminal prompts in worker mode.
func (p *Policy) WithApprove(fn func(ctx context.Context, category, reason string) bool) *Policy {
	cp := *p
	cp.Approve = fn
	return &cp
}

// WritableRoots returns a snapshot of the writable roots.
func (p *Policy) WritableRoots() []string {
	if p == nil {
		return nil
	}
	return p.fs.writable()
}

// ReadRoots returns a snapshot of the readable roots.
func (p *Policy) ReadRoots() []string {
	if p == nil {
		return nil
	}
	return p.fs.readable()
}

// AddWriteRoot adds a writable root to the live session and returns the
// normalised absolute path. Relative paths resolve against the working directory.
func (p *Policy) AddWriteRoot(raw string) (string, error) {
	return p.addRoot(raw, true)
}

// AddReadRoot adds a readable root to the live session.
func (p *Policy) AddReadRoot(raw string) (string, error) {
	return p.addRoot(raw, false)
}

func (p *Policy) addRoot(raw string, write bool) (string, error) {
	if p == nil || p.fs == nil {
		return "", errors.New("guardrails: policy unavailable")
	}
	root, err := p.resolveRoot(raw)
	if err != nil {
		return "", err
	}
	p.fs.mu.Lock()
	defer p.fs.mu.Unlock()
	roots := &p.fs.read
	if write {
		roots = &p.fs.write
	}
	for _, existing := range *roots {
		if existing == root {
			return root, nil
		}
	}
	*roots = append(*roots, root)
	return root, nil
}

// resolveRoot normalises an operator-entered root. Relative paths resolve
// against the working directory (the target tree the operator is thinking in),
// not the process CWD.
func (p *Policy) resolveRoot(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty path")
	}
	if !filepath.IsAbs(raw) {
		base := p.WorkDir
		if base == "" {
			base = "."
		}
		raw = filepath.Join(base, raw)
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

// Decide turns an Ask into Allow/Deny using the approval callback. A nil callback
// denies, so a non-interactive worker fails closed.
func (p *Policy) Decide(ctx context.Context, d Decision) Decision {
	if d.Action != ActionAsk {
		return d
	}
	if p.Approve != nil && p.Approve(ctx, d.Category, d.Reason) {
		return allow()
	}
	return deny(d.Reason)
}

// ---- egress allowlist -------------------------------------------------------

type hostRule struct {
	any    bool
	deny   bool
	scheme string
	domain string // exact, or ".suffix" for wildcards
	cidr   *net.IPNet
	port   string
	path   string // path prefix ("" = any path), only meaningful with a scheme/host
}

func (r hostRule) hostMatches(host string, ip net.IP) bool {
	if r.any {
		return true
	}
	if r.cidr != nil {
		return ip != nil && r.cidr.Contains(ip)
	}
	if r.domain == "" {
		return false
	}
	if r.domain[0] == '.' {
		return strings.HasSuffix(host, r.domain)
	}
	return host == r.domain || strings.HasSuffix(host, "."+r.domain)
}

func (r hostRule) portMatches(port string) bool {
	return r.port == "" || r.port == port
}

func (r hostRule) schemeMatches(scheme string) bool {
	return r.scheme == "" || strings.EqualFold(r.scheme, scheme)
}

func (r hostRule) pathMatches(p string) bool {
	if r.path == "" {
		return true
	}
	p = "/" + strings.TrimPrefix(p, "/")
	base := strings.TrimSuffix(r.path, "/")
	if p == base || p == r.path {
		return true
	}
	return strings.HasPrefix(p, base+"/")
}

func parseHostRule(raw string) (*hostRule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("guardrails: empty scope entry")
	}
	r := &hostRule{}
	if strings.HasPrefix(raw, "!") {
		r.deny = true
		raw = strings.TrimSpace(strings.TrimPrefix(raw, "!"))
		if raw == "" {
			return nil, errors.New("guardrails: empty deny scope entry")
		}
	}
	if raw == "*" {
		r.any = true
		return r, nil
	}
	// CIDR (v4 or v6). A path never parses as a CIDR, so this is unambiguous.
	if strings.Contains(raw, "/") {
		if _, ipnet, err := net.ParseCIDR(raw); err == nil {
			r.cidr = ipnet
			return r, nil
		}
	}
	// URL form: scheme, host, optional port and path prefix.
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("guardrails: invalid scope %q", raw)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("guardrails: scope %q must use http or https", raw)
		}
		r.scheme = strings.ToLower(u.Scheme)
		host, port := splitHostPortLoose(u.Host)
		if host == "" {
			return nil, fmt.Errorf("guardrails: invalid scope %q", raw)
		}
		if ip := net.ParseIP(host); ip != nil {
			r.cidr = &net.IPNet{IP: ip, Mask: net.CIDRMask(bitLen(ip), bitLen(ip))}
		} else if strings.HasPrefix(host, "*.") {
			r.domain = strings.TrimPrefix(host, "*")
		} else {
			r.domain = host
		}
		r.port = port
		if p := strings.TrimSpace(u.Path); p != "" && p != "/" {
			r.path = "/" + strings.Trim(p, "/")
		}
		return r, nil
	}
	// Bare host[/path] or host:port.
	hostPart := raw
	if idx := strings.IndexByte(raw, '/'); idx >= 0 {
		hostPart = raw[:idx]
		r.path = "/" + strings.Trim(raw[idx:], "/")
	}
	host, port := splitHostPortLoose(hostPart)
	if host == "" {
		return nil, fmt.Errorf("guardrails: invalid scope %q", raw)
	}
	if ip := net.ParseIP(host); ip != nil {
		r.cidr = &net.IPNet{IP: ip, Mask: net.CIDRMask(bitLen(ip), bitLen(ip))}
	} else if strings.HasPrefix(host, "*.") {
		r.domain = strings.TrimPrefix(host, "*")
	} else {
		r.domain = host
	}
	r.port = port
	return r, nil
}

func splitHostPortLoose(raw string) (host, port string) {
	raw = strings.TrimSpace(raw)
	if h, p, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(h, "[]"), p
	}
	if strings.Count(raw, ":") == 1 {
		parts := strings.SplitN(raw, ":", 2)
		if parts[1] != "" && isDigits(parts[1]) {
			return strings.Trim(parts[0], "[]"), parts[1]
		}
	}
	return strings.Trim(raw, "[]"), ""
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func bitLen(ip net.IP) int {
	if ip.To4() != nil {
		return 32
	}
	return 128
}

// AllowHost reports whether a host (optionally host:port) is inside the egress
// allowlist. It is used by the CONNECT gate, where no path or scheme is
// visible: path-scoped rules only authorize HttpRequest/WebFetch traffic, and
// host-level rules authorize tunneled traffic. Loopback is implicitly allowed
// unless a host-level deny rule matches.
func (p *Policy) AllowHost(hostport string) bool {
	if p == nil || p.st == nil {
		return false
	}
	snap := p.st.snapshot()
	if snap.offline {
		return false
	}
	host, port := splitHostPortLoose(hostport)
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || isMetadataHost(host) {
		return false
	}
	ip := net.ParseIP(host)
	for _, r := range snap.egress {
		if r.deny && r.path == "" && (r.scheme == "" || connectScheme(port) == r.scheme) && r.hostMatches(host, ip) && r.portMatches(port) {
			return false
		}
	}
	if ip != nil && ip.IsLoopback() {
		return true
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if snap.allowAllEgress {
		return true
	}
	for _, r := range snap.egress {
		if r.deny || r.path != "" {
			continue
		}
		if !r.hostMatches(host, ip) || !r.portMatches(port) {
			continue
		}
		if r.scheme == "" || connectScheme(port) == r.scheme || port == "" {
			return true
		}
	}
	return false
}

func connectScheme(port string) string {
	switch port {
	case "443":
		return "https"
	case "80":
		return "http"
	}
	return ""
}

// CheckURL enforces scheme, offline mode and the full egress scope, including
// path prefixes and explicit deny/exclude rules. Deny wins over allow.
func (p *Policy) CheckURL(raw string) Decision {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return deny("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return deny("only http/https targets are allowed")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if isMetadataHost(host) {
		return deny("cloud metadata endpoints are blocked")
	}
	if p.OfflineMode() {
		return deny("offline mode: network access is disabled")
	}
	if p == nil || p.st == nil {
		return deny("guardrails: policy is not initialized")
	}
	snap := p.st.snapshot()
	if snap.offline {
		return deny("offline mode: network access is disabled")
	}
	ip := net.ParseIP(host)
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	path := "/" + strings.TrimPrefix(u.Path, "/")
	for _, r := range snap.egress {
		if r.deny && r.schemeMatches(u.Scheme) && r.hostMatches(host, ip) && r.portMatches(port) && r.pathMatches(path) {
			return deny(fmt.Sprintf("target %s%s is excluded by scope", u.Host, path))
		}
	}
	if ip != nil && ip.IsLoopback() {
		return allow()
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return allow()
	}
	if snap.allowAllEgress {
		return allow()
	}
	for _, r := range snap.egress {
		if r.deny {
			continue
		}
		if r.schemeMatches(u.Scheme) && r.hostMatches(host, ip) && r.portMatches(port) && r.pathMatches(path) {
			return allow()
		}
	}
	return deny(fmt.Sprintf("target %s is outside the authorized egress scope (pass --scope/--allow-egress; path and deny rules use URL or !prefix forms)", u.Host))
}

// ---- path policy ------------------------------------------------------------

var secretNames = []string{
	".ssh", ".aws", ".kube", ".docker/config.json", ".git-credentials", ".netrc",
	".npmrc", ".pypirc", "id_rsa", "id_ed25519", "id_ecdsa", "jwt.key",
	"secret.key", ".env", "artemisia.json", "config.json", "*.pem", "*.p12", "*.pfx",
}

var secretPaths = []string{
	".ssh/", ".aws/", ".kube/", ".git-credentials", ".netrc", ".npmrc", ".pypirc",
	"id_rsa", "id_ed25519", "id_ecdsa", "jwt.key", "secret.key",
}

// CheckPath enforces read roots, write roots and secret-file protection.
func (p *Policy) CheckPath(toolName, path string, write bool) Decision {
	if strings.TrimSpace(path) == "" {
		return allow()
	}
	abs, err := p.secureAbs(path)
	if err != nil {
		return deny(err.Error())
	}
	allowSecrets := p.SecretsAllowed()
	if write {
		if !p.underAny(abs, p.WritableRoots()) {
			return deny(fmt.Sprintf("%s: write outside the allowed roots (%s)", toolName, abs))
		}
		if strings.Contains(abs, string(filepath.Separator)+".git"+string(filepath.Separator)) {
			return deny(toolName + ": writing inside .git is blocked")
		}
		if p.underAny(abs, []string{p.SessionDir}) {
			base := filepath.Base(abs)
			switch base {
			case "findings.jsonl", "retests.jsonl", "orchestration.json":
				return deny(toolName + ": the session audit files are read-only")
			}
			if strings.HasSuffix(base, ".jsonl") && filepath.Dir(abs) == p.SessionDir {
				return deny(toolName + ": the session transcript is read-only")
			}
		}
		if p.isHarnessSecret(abs) && !allowSecrets {
			return deny(toolName + ": writing harness config/secret files is blocked")
		}
		return allow()
	}
	if (p.isSecret(abs) || p.isHarnessSecret(abs)) && !allowSecrets {
		return deny(fmt.Sprintf("%s: reading secret material is blocked (%s); pass --allow-secrets if authorized", toolName, abs))
	}
	if !p.underAny(abs, p.ReadRoots()) {
		return deny(fmt.Sprintf("%s: read outside the allowed roots (%s)", toolName, abs))
	}
	return allow()
}

func (p *Policy) secureAbs(path string) (string, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(p.WorkDir, path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	} else if resolvedParent, perr := filepath.EvalSymlinks(filepath.Dir(abs)); perr == nil {
		abs = filepath.Join(resolvedParent, filepath.Base(abs))
	}
	return abs, nil
}

func (p *Policy) underAny(path string, roots []string) bool {
	for _, root := range roots {
		if root == "" {
			continue
		}
		if root == string(filepath.Separator) {
			// Every absolute path is under the filesystem root; the naive
			// prefix check would build "//" and reject everything.
			return true
		}
		if path == root || strings.HasPrefix(path, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (p *Policy) isSecret(abs string) bool {
	if p.underAny(abs, p.WritableRoots()) && !p.isHarnessSecret(abs) {
		// Target secrets inside the working tree are part of whitebox testing.
		return false
	}
	base := filepath.Base(abs)
	for _, name := range secretNames {
		if strings.Contains(name, "*") {
			if ok, _ := filepath.Match(name, base); ok {
				return true
			}
			continue
		}
		if base == name {
			return true
		}
	}
	lower := strings.ToLower(filepath.ToSlash(abs))
	for _, s := range secretPaths {
		if strings.Contains(lower, "/"+s) || strings.HasSuffix(lower, "/"+s) {
			return true
		}
	}
	return false
}

func (p *Policy) isHarnessSecret(abs string) bool {
	if p.HarnessDir == "" {
		return false
	}
	if !p.underAny(abs, []string{p.HarnessDir}) {
		return false
	}
	base := strings.ToLower(filepath.Base(abs))
	switch base {
	case ".env", "config.json", "artemisia.json", "jwt.key", "secret.key":
		return true
	}
	return strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key")
}

// ---- command policy ---------------------------------------------------------

var hardDeny = map[string]string{
	"sudo": "privilege escalation", "su": "privilege escalation", "doas": "privilege escalation",
	"pkexec": "privilege escalation", "runuser": "privilege escalation",
	"mount": "filesystem mount", "umount": "filesystem unmount", "swapon": "swap control",
	"swapoff": "swap control", "losetup": "loop device control",
	"mkfs": "filesystem formatting", "mke2fs": "filesystem formatting", "wipefs": "filesystem formatting",
	"fdisk": "partition editing", "parted": "partition editing", "sfdisk": "partition editing",
	"shutdown": "host power control", "reboot": "host power control", "poweroff": "host power control",
	"halt": "host power control", "init": "host state control", "telinit": "host state control",
	"systemctl": "host service control", "service": "host service control",
	"iptables": "firewall control", "ip6tables": "firewall control", "nft": "firewall control",
	"ufw": "firewall control", "firewall-cmd": "firewall control",
	"useradd": "account management", "usermod": "account management", "userdel": "account management",
	"groupadd": "account management", "groupdel": "account management", "passwd": "account management",
	"chpasswd": "account management", "visudo": "account management",
	"insmod": "kernel module control", "rmmod": "kernel module control", "modprobe": "kernel module control",
	"chroot": "namespace escape", "nsenter": "namespace escape",
	"docker": "container/host control", "podman": "container/host control", "nerdctl": "container/host control",
	"kubectl": "cluster control", "crontab": "persistence", "at": "persistence", "systemd-run": "persistence",
	"kill": "process control", "pkill": "process control", "killall": "process control",
	"nc": "raw network", "ncat": "raw network", "netcat": "raw network", "socat": "raw network",
	"nmap": "network reconnaissance", "masscan": "network reconnaissance", "zmap": "network reconnaissance",
	"naabu": "network reconnaissance", "subfinder": "network reconnaissance", "amass": "network reconnaissance",
	"ssh": "remote access", "scp": "remote access", "sftp": "remote access", "rsync": "remote access",
	"telnet": "raw network", "tcpdump": "raw packet capture", "tshark": "raw packet capture",
	"psql": "database access", "mysql": "database access", "mariadb": "database access",
	"redis-cli": "database access", "mongo": "database access", "mongosh": "database access",
	"sqlcmd": "database access",
}

// networkDangerous marks the hardDeny entries that belong to the raw-network
// category (enabled by --allow-raw-network). Everything else in hardDeny is the
// host/system category (--allow-host-control).
var networkDangerous = map[string]bool{
	"nc": true, "ncat": true, "netcat": true, "socat": true,
	"nmap": true, "masscan": true, "zmap": true, "naabu": true, "subfinder": true, "amass": true,
	"ssh": true, "scp": true, "sftp": true, "rsync": true,
	"telnet": true, "tcpdump": true, "tshark": true,
	"psql": true, "mysql": true, "mariadb": true, "redis-cli": true, "mongo": true, "mongosh": true, "sqlcmd": true,
}

var installNames = map[string]bool{
	"apt": true, "apt-get": true, "dnf": true, "yum": true, "apk": true, "brew": true,
	"pacman": true, "pip": true, "pip3": true, "npm": true, "yarn": true, "pnpm": true,
	"npx": true, "gem": true, "composer": true, "uv": true, "poetry": true, "go": true,
	"cargo": true, "rustup": true, "conda": true,
}

// CheckCommand parses and enforces the shell command policy. Parse failures are
// denied: an unparseable command is not allowed to run blind.
func (p *Policy) CheckCommand(ctx context.Context, command string) Decision {
	if strings.TrimSpace(command) == "" {
		return allow()
	}
	d := p.checkCommandDepth(ctx, command, 0)
	if d.Action == ActionAsk {
		// The operator must see the exact command, not just the binary name.
		d.Reason = "command: " + command + "\nreason: " + d.Reason
	}
	return p.Decide(ctx, d)
}

func (p *Policy) checkCommandDepth(ctx context.Context, command string, depth int) Decision {
	if depth > 3 {
		return deny("command nesting is too deep to validate")
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return deny("cannot parse shell command; refusing to execute (fail-closed)")
	}
	worst := allow()
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.CallExpr:
			if d := p.checkCall(ctx, x, depth); d.Action == ActionDeny {
				worst = d
				return false
			} else if d.Action == ActionAsk && worst.Action == ActionAllow {
				worst = d
			}
		case *syntax.DeclClause:
			if d := p.checkDeclClause(x); d.Action == ActionDeny {
				worst = d
				return false
			} else if d.Action == ActionAsk && worst.Action == ActionAllow {
				worst = d
			}
		case *syntax.Redirect:
			if isWriteRedirect(x.Op.String()) {
				target, ok := wordLiteral(x.Word)
				if !ok {
					worst = deny("redirect target is dynamic and cannot be validated")
					return false
				}
				if isDeviceSink(target) {
					return true
				}
				if d := p.CheckPath("redirect", target, true); d.Action == ActionDeny {
					worst = d
					return false
				}
			}
		case *syntax.BinaryCmd:
			if d := p.checkPipeline(ctx, x, depth); d.Action == ActionDeny {
				worst = d
				return false
			} else if d.Action == ActionAsk && worst.Action == ActionAllow {
				worst = d
			}
		}
		return worst.Action != ActionDeny
	})
	return worst
}

func isWriteRedirect(op string) bool {
	switch op {
	case ">", ">>", ">|", "&>", "&>>":
		return true
	}
	return false
}

// isDeviceSink allows redirecting into the conventional character-device sinks
// so ubiquitous patterns like `cmd 2>/dev/null` are not rejected as writes
// outside the allowed roots.
func isDeviceSink(path string) bool {
	switch path {
	case "/dev/null", "/dev/zero", "/dev/full", "/dev/stdout", "/dev/stderr", "/dev/tty":
		return true
	}
	return false
}

func (p *Policy) checkCall(ctx context.Context, call *syntax.CallExpr, depth int) Decision {
	if call == nil {
		return allow()
	}
	if d := p.checkAssigns(call.Assigns); d.Action != ActionAllow {
		return d
	}
	if len(call.Args) == 0 {
		return allow()
	}
	argv, ok := literalArgs(call.Args)
	if !ok {
		return deny("command contains dynamic words that cannot be validated")
	}
	return p.checkArgv(ctx, argv, depth)
}

// checkAssigns blocks inline environment assignments that can disable the
// egress gate (proxy variables), inject code (LD_PRELOAD and friends) or leak
// secrets into a child process.
func (p *Policy) checkAssigns(assigns []*syntax.Assign) Decision {
	for _, a := range assigns {
		if a == nil || a.Name == nil {
			continue
		}
		if dangerousEnvName(a.Name.Value) {
			return deny("environment assignment is blocked: " + a.Name.Value)
		}
	}
	return allow()
}

func (p *Policy) checkDeclClause(decl *syntax.DeclClause) Decision {
	if decl == nil {
		return allow()
	}
	for _, a := range decl.Args {
		if a == nil || a.Name == nil {
			continue
		}
		if dangerousEnvName(a.Name.Value) {
			return deny("declaration of a protected environment variable is blocked: " + a.Name.Value)
		}
	}
	return allow()
}

func dangerousEnvName(name string) bool {
	n := strings.ToUpper(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	if sensitiveEnv.MatchString(n) || strings.Contains(n, "PROXY") {
		return true
	}
	switch n {
	case "PATH", "HOME", "SHELL", "ENV", "IFS", "CDPATH", "GLOBIGNORE",
		"BASH_ENV", "BASHOPTS", "SHELLOPTS", "PROMPT_COMMAND", "PS4",
		"PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "NODE_PATH",
		"NODE_OPTIONS", "PERL5LIB", "PERL5OPT", "RUBYLIB", "RUBYOPT",
		"GCONV_PATH", "LOCPATH", "NLSPATH", "TMPDIR", "TMP", "TEMP":
		return true
	}
	for _, prefix := range []string{"LD_", "DYLD_", "GIT_", "SSH_", "BASH_FUNC_"} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

func (p *Policy) checkArgv(ctx context.Context, argv []string, depth int) Decision {
	if len(argv) == 0 {
		return allow()
	}
	name := filepath.Base(argv[0])
	args := argv[1:]
	allowHost := p.HostControlAllowed()
	allowNet := p.RawNetworkAllowed()
	allowExec := p.InlineCodeAllowed()
	allowSecrets := p.SecretsAllowed()
	allowInstall := p.InstallAllowed()

	// Secret material is a hard block independent of the dangerous categories.
	if !allowSecrets {
		if secret := secretToken(args); secret != "" {
			return deny("secret material in a command argument is blocked: " + secret)
		}
	}

	if d := p.checkExecutedScript(name, args); d.Action != ActionAllow {
		return d
	}

	// Dangerous commands: OFF = explicit deny; ON = ask (approval per command).
	if why, ok := hardDeny[name]; ok {
		hint := "--allow-host-control"
		category := "dangerous-host"
		allowed := allowHost
		if networkDangerous[name] {
			hint = "--allow-raw-network"
			category = "dangerous-network"
			allowed = allowNet
		}
		if !allowed {
			return deny(fmt.Sprintf("%s is blocked (%s); enable %s to require approval", name, why, hint))
		}
		return ask(category, fmt.Sprintf("%s requested (%s)", name, why))
	}
	if strings.HasPrefix(name, "mkfs.") {
		if !allowHost {
			return deny(name + " is blocked (filesystem formatting); enable --allow-host-control to require approval")
		}
		return ask("dangerous-host", name+" requested (filesystem formatting)")
	}
	if inlineCodeInterpreter(name, args) {
		for _, a := range args {
			if d := p.checkPayloadText(name + " " + a); d.Action != ActionAllow {
				return d
			}
		}
		if !allowExec {
			return deny(name + " inline code execution is blocked; enable --allow-inline-code to require approval")
		}
		return ask("dangerous-exec", name+" inline code requested")
	}
	if name == "openssl" && len(args) > 0 && args[0] == "s_client" {
		if !allowNet {
			return deny("openssl s_client is raw network access; enable --allow-raw-network to require approval")
		}
		return ask("dangerous-network", "openssl s_client requested")
	}

	if isInstall(name, args) && !allowInstall {
		return ask("install", fmt.Sprintf("%s may modify the machine; pass --allow-install and approve", name))
	}
	if isInstall(name, args) && allowInstall {
		return ask("install", fmt.Sprintf("install via %s?", name))
	}

	// curl/wget proxy overrides: OFF = deny; ON = ask AFTER the URL scope check
	// below (the override bypasses the egress gate, so scope still matters).
	netOverride := false
	if (name == "curl" || name == "wget") && hasProxyOverride(name, args) {
		if !allowNet {
			return deny(name + " proxy/socket overrides are blocked; use the harness egress gate (or enable --allow-raw-network)")
		}
		netOverride = true
	}

	switch name {
	case "rm", "rmdir", "unlink":
		if d := p.checkDelete(callName(name), args); d.Action != ActionAllow {
			return d
		}
	case "mv", "cp", "install", "ln":
		if d := p.checkCopy(name, args); d.Action != ActionAllow {
			return d
		}
	case "tee", "truncate":
		for _, a := range nonFlag(args) {
			if d := p.CheckPath(name, a, true); d.Action != ActionAllow {
				return d
			}
		}
	case "mkdir", "touch":
		if d := p.checkWritePaths(name, args); d.Action != ActionAllow {
			return d
		}
	case "dd":
		if d := p.checkDD(args); d.Action != ActionAllow {
			return d
		}
	case "chmod", "chown", "chgrp":
		if d := p.checkChmod(name, args); d.Action != ActionAllow {
			return d
		}
	case "sed":
		if hasShortFlag(args, 'i') {
			if d := p.checkInPlace(name, args); d.Action != ActionAllow {
				return d
			}
		} else if d := p.checkReadPaths(name, args); d.Action != ActionAllow {
			return d
		}
	case "perl", "ruby":
		if hasShortFlag(args, 'i') {
			if d := p.checkInPlace(name, args); d.Action != ActionAllow {
				return d
			}
		}
	case "git":
		if d := p.checkGit(ctx, args, depth); d.Action != ActionAllow {
			return d
		}
	case "curl", "wget":
		if d := p.checkDownload(ctx, name, args); d.Action != ActionAllow {
			return d
		}
	case "cat", "head", "tail", "less", "more", "strings", "file",
		"xxd", "od", "hexdump", "wc", "sort", "uniq", "cut", "nl", "tac",
		"grep", "rg", "awk":
		if d := p.checkReadPaths(name, args); d.Action != ActionAllow {
			return d
		}
	case "tar":
		if d := p.checkTar(args); d.Action != ActionAllow {
			return d
		}
	case "env":
		return p.checkEnvCommand(ctx, args, depth)
	case "timeout":
		if rest := stripTimeout(args); len(rest) > 0 {
			return p.checkArgv(ctx, rest, depth)
		}
	case "nice", "nohup", "command", "exec", "stdbuf", "builtin", "busybox", "toybox":
		if rest := stripWrapper(args); len(rest) > 0 {
			return p.checkArgv(ctx, rest, depth)
		}
	case "xargs":
		if rest := stripXargs(args); len(rest) > 0 {
			return p.checkArgv(ctx, rest, depth)
		}
	case "export", "unset", "declare", "typeset", "local", "readonly":
		if d := p.checkEnvBuiltin(name, args); d.Action != ActionAllow {
			return d
		}
	case "sh", "bash", "zsh", "dash", "ksh":
		if payload, ok := shellCPayload(args); ok {
			if suspiciousDownloadExec(payload) {
				return deny("refusing to execute downloaded code through a shell")
			}
			return p.checkCommandDepth(ctx, payload, depth+1)
		}
		if shellReadsStdin(name, args) {
			if !allowExec {
				return deny(name + " reading code from stdin is blocked; enable --allow-inline-code to require approval")
			}
			return ask("dangerous-exec", name+" reading code from stdin requested")
		}
	case "eval":
		payload := strings.Join(args, " ")
		if suspiciousDownloadExec(payload) {
			return deny("refusing to eval downloaded code")
		}
		return p.checkCommandDepth(ctx, payload, depth+1)
	case "find":
		if d := p.checkFind(ctx, args, depth); d.Action != ActionAllow {
			return d
		}
	}
	if netOverride {
		return ask("dangerous-network", name+" proxy/socket override requested")
	}
	return allow()
}

func (p *Policy) checkPipeline(ctx context.Context, bin *syntax.BinaryCmd, depth int) Decision {
	if bin == nil {
		return allow()
	}
	op := bin.Op.String()
	if op != "|" && op != "|&" {
		return allow()
	}
	left := firstCallName(bin.X)
	right := firstCallName(bin.Y)
	if (left == "curl" || left == "wget") && isShellOrInterpreter(right) {
		return deny("refusing to pipe downloaded content into " + right)
	}
	return allow()
}

func firstCallName(stmt *syntax.Stmt) string {
	if stmt == nil || stmt.Cmd == nil {
		return ""
	}
	if call, ok := stmt.Cmd.(*syntax.CallExpr); ok {
		if len(call.Args) == 0 {
			return ""
		}
		if w, ok := wordLiteral(call.Args[0]); ok {
			return filepath.Base(w)
		}
	}
	return ""
}

func isShellOrInterpreter(name string) bool {
	switch name {
	case "sh", "bash", "zsh", "dash", "ksh", "python", "python3", "perl", "ruby", "node", "php":
		return true
	}
	return false
}

func (p *Policy) checkDelete(name string, args []string) Decision {
	targets := nonFlag(args)
	if len(targets) == 0 {
		return allow()
	}
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if t == "/" || t == "~" || t == "$HOME" || t == "." || t == ".." || t == "*" || t == "./*" || t == "../*" {
			return deny(fmt.Sprintf("%s on %q is blocked", name, t))
		}
		d := p.CheckPath(name, t, true)
		if d.Action != ActionAllow {
			return d
		}
		abs, _ := p.secureAbs(t)
		if abs == p.WorkDir {
			return deny(fmt.Sprintf("%s on the working directory root is blocked", name))
		}
	}
	return allow()
}

func (p *Policy) checkCopy(name string, args []string) Decision {
	var vals []string
	targetDir := ""
	valueFlags := map[string]bool{
		"-m": true, "--mode": true, "-o": true, "--owner": true,
		"-g": true, "--group": true, "-S": true, "--suffix": true,
		"-Z": true, "--context": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-t" || a == "--target-directory":
			if i+1 < len(args) {
				i++
				targetDir = args[i]
			}
			continue
		case strings.HasPrefix(a, "--target-directory="):
			targetDir = strings.TrimPrefix(a, "--target-directory=")
			continue
		case strings.HasPrefix(a, "-t") && len(a) > 2:
			targetDir = a[2:]
			continue
		case valueFlags[a]:
			i++
			continue
		case strings.HasPrefix(a, "-"):
			continue
		default:
			vals = append(vals, a)
		}
	}
	if targetDir != "" {
		if d := p.CheckPath(name, targetDir, true); d.Action != ActionAllow {
			return d
		}
		for _, v := range vals {
			if d := p.CheckPath(name, v, false); d.Action != ActionAllow {
				return d
			}
		}
		return allow()
	}
	if name == "install" && (hasArg(args, "-d") || hasArg(args, "--directory")) {
		for _, v := range vals {
			if d := p.CheckPath(name, v, true); d.Action != ActionAllow {
				return d
			}
		}
		return allow()
	}
	if len(vals) < 2 {
		return allow()
	}
	if d := p.CheckPath(name, vals[0], false); d.Action != ActionAllow {
		return d
	}
	dest := vals[len(vals)-1]
	return p.CheckPath(name, dest, true)
}

func (p *Policy) checkWritePaths(name string, args []string) Decision {
	for _, t := range nonFlag(args) {
		if t == "/" || t == "~" || t == "." || t == ".." {
			return deny(fmt.Sprintf("%s on %q is blocked", name, t))
		}
		if d := p.CheckPath(name, t, true); d.Action != ActionAllow {
			return d
		}
	}
	return allow()
}

func (p *Policy) checkReadPaths(name string, args []string) Decision {
	for _, t := range nonFlag(args) {
		if strings.HasPrefix(t, "-") {
			continue
		}
		if d := p.CheckPath(name, t, false); d.Action != ActionAllow {
			return d
		}
	}
	return allow()
}

// checkTar validates the common create/extract/list forms: the archive itself
// and the source/destination operands must stay inside the policy roots.
func isTarMode(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("cxtrufzjgJaWOvP", r) {
			return false
		}
	}
	return strings.ContainsRune("cxtru", rune(s[0]))
}

func (p *Policy) checkTar(args []string) Decision {
	mode := byte(0)
	archive := ""
	dir := ""
	var operands []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			operands = append(operands, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			cluster := strings.TrimLeft(a, "-")
			if strings.Contains(cluster, "f") {
				if i+1 < len(args) {
					i++
					archive = args[i]
				}
			}
			if strings.Contains(cluster, "C") {
				if i+1 < len(args) {
					i++
					dir = args[i]
				}
			}
			for _, r := range cluster {
				if r == 'c' || r == 'x' || r == 't' || r == 'r' || r == 'u' {
					mode = byte(r)
					break
				}
			}
			if strings.HasPrefix(a, "--file=") {
				archive = strings.TrimPrefix(a, "--file=")
			}
			if strings.HasPrefix(a, "--directory=") {
				dir = strings.TrimPrefix(a, "--directory=")
			}
			continue
		}
		if mode == 0 && isTarMode(a) {
			mode = a[0]
			if strings.Contains(a, "f") && i+1 < len(args) {
				i++
				archive = args[i]
			}
			continue
		}
		operands = append(operands, a)
	}
	if archive != "" {
		switch mode {
		case 'x', 't':
			if d := p.CheckPath("tar", archive, false); d.Action != ActionAllow {
				return d
			}
		default:
			if d := p.CheckPath("tar", archive, true); d.Action != ActionAllow {
				return d
			}
		}
	}
	switch mode {
	case 'x':
		if dir != "" {
			if d := p.CheckPath("tar", dir, true); d.Action != ActionAllow {
				return d
			}
		}
	case 'c', 'r', 'u':
		if dir != "" {
			if d := p.CheckPath("tar", dir, false); d.Action != ActionAllow {
				return d
			}
		}
		for _, t := range operands {
			if d := p.CheckPath("tar", t, false); d.Action != ActionAllow {
				return d
			}
		}
	}
	return allow()
}

func (p *Policy) checkDD(args []string) Decision {
	for _, a := range args {
		if strings.HasPrefix(a, "if=") {
			if d := p.CheckPath("dd", strings.TrimPrefix(a, "if="), false); d.Action != ActionAllow {
				return d
			}
		}
		if strings.HasPrefix(a, "of=") {
			target := strings.TrimPrefix(a, "of=")
			if strings.HasPrefix(target, "/dev/") {
				return deny("dd to a device is blocked")
			}
			return p.CheckPath("dd", target, true)
		}
	}
	return allow()
}

func (p *Policy) checkChmod(name string, args []string) Decision {
	targets := nonFlag(args)
	for _, t := range targets {
		if t == "/" || t == "~" || t == "." || t == ".." {
			return deny(fmt.Sprintf("%s on %q is blocked", name, t))
		}
		if d := p.CheckPath(name, t, true); d.Action != ActionAllow {
			return d
		}
	}
	return allow()
}

func (p *Policy) checkInPlace(name string, args []string) Decision {
	for _, t := range nonFlag(args) {
		if strings.HasPrefix(t, "-") || strings.HasPrefix(t, "s/") || strings.Contains(t, "=") {
			continue
		}
		if d := p.CheckPath(name, t, true); d.Action != ActionAllow {
			return d
		}
	}
	return allow()
}

func (p *Policy) checkGit(ctx context.Context, args []string, depth int) Decision {
	for _, a := range args {
		if a == "-c" || (strings.HasPrefix(a, "-c") && len(a) > 2 && !strings.HasPrefix(a, "-C")) ||
			a == "--config-env" || strings.HasPrefix(a, "--config-env=") {
			return deny("git config overrides are blocked; they can execute arbitrary commands or bypass the egress gate")
		}
	}
	sub, rest := gitSubcommand(args)
	switch sub {
	case "push", "reset", "clean", "filter-branch", "reflog":
		if !p.InlineCodeAllowed() {
			return deny("git " + sub + " can rewrite history or destroy work; enable --allow-inline-code to require approval")
		}
		return ask("dangerous-exec", "git "+sub+" requested (rewrites history or destroys work)")
	case "clone":
		url, dest := gitCloneTargets(rest)
		if url != "" {
			if d := p.CheckURL(url); d.Action != ActionAllow {
				return d
			}
		}
		if dest != "" {
			if d := p.CheckPath("git clone", dest, true); d.Action != ActionAllow {
				return d
			}
		}
	case "config":
		for _, a := range rest {
			if a == "--global" || a == "--system" {
				return deny("git config --global/--system is blocked")
			}
		}
	}
	return allow()
}

// gitSubcommand skips git's global options (which may carry values) and returns
// the subcommand plus its arguments, so `git -C dir push` cannot evade the
// destructive-subcommand gate.
func gitSubcommand(args []string) (string, []string) {
	valueFlags := map[string]bool{
		"-C": true, "-c": true, "--git-dir": true, "--work-tree": true,
		"--namespace": true, "--super-prefix": true, "--config-env": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			i++
			if i < len(args) {
				return args[i], args[i+1:]
			}
			return "", nil
		}
		if valueFlags[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "--") && strings.Contains(a, "=") {
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a, args[i+1:]
	}
	return "", nil
}

func gitCloneTargets(args []string) (string, string) {
	valueFlags := map[string]bool{
		"-b": true, "--branch": true, "-o": true, "--origin": true,
		"--depth": true, "--reference": true, "--separate-git-dir": true,
		"-c": true, "--config": true, "--jobs": true, "--template": true,
		"--filter": true, "--shallow-since": true, "--shallow-exclude": true,
	}
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if valueFlags[a] {
			i++
			continue
		}
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) == 0 {
		return "", ""
	}
	if len(pos) == 1 {
		return pos[0], ""
	}
	return pos[0], pos[1]
}

func (p *Policy) checkDownload(ctx context.Context, name string, args []string) Decision {
	var urls, positional, payloads []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--url":
			if i+1 < len(args) {
				i++
				urls = append(urls, args[i])
			}
			continue
		case strings.HasPrefix(a, "--url="):
			urls = append(urls, strings.TrimPrefix(a, "--url="))
			continue
		case a == "-o" || a == "--output" || a == "-O" || a == "--output-document" ||
			a == "-P" || a == "--directory-prefix":
			if i+1 < len(args) {
				i++
				if args[i] != "-" {
					if d := p.CheckPath(name, args[i], true); d.Action != ActionAllow {
						return d
					}
				}
			}
			continue
		case strings.HasPrefix(a, "--output=") || strings.HasPrefix(a, "--output-document=") ||
			strings.HasPrefix(a, "--directory-prefix="):
			target := a[strings.IndexByte(a, '=')+1:]
			if target != "" && target != "-" {
				if d := p.CheckPath(name, target, true); d.Action != ActionAllow {
					return d
				}
			}
			continue
		case strings.HasPrefix(a, "-o") && len(a) > 2:
			if d := p.CheckPath(name, a[2:], true); d.Action != ActionAllow {
				return d
			}
			continue
		case strings.HasPrefix(a, "-O") && len(a) > 2:
			if d := p.CheckPath(name, a[2:], true); d.Action != ActionAllow {
				return d
			}
			continue
		case strings.HasPrefix(a, "-P") && len(a) > 2:
			if d := p.CheckPath(name, a[2:], true); d.Action != ActionAllow {
				return d
			}
			continue
		case a == "--output-dir" || strings.HasPrefix(a, "--output-dir="):
			target := strings.TrimPrefix(a, "--output-dir")
			if target == "" && i+1 < len(args) {
				i++
				target = args[i]
			}
			target = strings.TrimPrefix(target, "=")
			if target != "" {
				if d := p.CheckPath(name, target, true); d.Action != ActionAllow {
					return d
				}
			}
			continue
		case strings.HasPrefix(a, "-T") && len(a) > 2:
			if d := p.CheckPath(name, a[2:], false); d.Action != ActionAllow {
				return d
			}
			continue
		case strings.HasPrefix(a, "-d@") || strings.HasPrefix(a, "-F@"):
			if d := p.CheckPath(name, a[3:], false); d.Action != ActionAllow {
				return d
			}
			continue
		case a == "-K" || a == "--config" || strings.HasPrefix(a, "--config=") ||
			(strings.HasPrefix(a, "-K") && len(a) > 2):
			return ask("download", name+" config files can reference arbitrary URLs; approve?")
		case a == "-T" || a == "--upload-file":
			if i+1 < len(args) {
				i++
				if d := p.CheckPath(name, args[i], false); d.Action != ActionAllow {
					return d
				}
				if d := p.checkTargetPayloadFile(args[i]); d.Action != ActionAllow {
					return d
				}
			}
			continue
		case strings.HasPrefix(a, "--upload-file="):
			target := strings.TrimPrefix(a, "--upload-file=")
			if d := p.CheckPath(name, target, false); d.Action != ActionAllow {
				return d
			}
			if d := p.checkTargetPayloadFile(target); d.Action != ActionAllow {
				return d
			}
			continue
		case a == "-d" || a == "--data" || a == "--data-raw" || a == "--data-binary" ||
			a == "--data-urlencode" || a == "--json" || a == "-F" || a == "--form" ||
			a == "--form-string" || a == "--post-data" || a == "--body-data" || a == "--url-query":
			if i+1 < len(args) {
				i++
				payloads = append(payloads, args[i])
				if d := p.checkCurlFileValue(name, args[i]); d.Action != ActionAllow {
					return d
				}
			}
			continue
		case strings.HasPrefix(a, "--data=") || strings.HasPrefix(a, "--data-raw=") ||
			strings.HasPrefix(a, "--data-binary=") || strings.HasPrefix(a, "--data-urlencode=") ||
			strings.HasPrefix(a, "--json=") || strings.HasPrefix(a, "--form=") ||
			strings.HasPrefix(a, "--form-string=") || strings.HasPrefix(a, "--post-data=") ||
			strings.HasPrefix(a, "--body-data=") || strings.HasPrefix(a, "--url-query="):
			val := a[strings.IndexByte(a, '=')+1:]
			payloads = append(payloads, val)
			if d := p.checkCurlFileValue(name, val); d.Action != ActionAllow {
				return d
			}
			continue
		case a == "--post-file" || a == "--body-file":
			if i+1 < len(args) {
				i++
				if d := p.CheckPath(name, args[i], false); d.Action != ActionAllow {
					return d
				}
				if d := p.checkTargetPayloadFile(args[i]); d.Action != ActionAllow {
					return d
				}
			}
			continue
		case strings.HasPrefix(a, "--post-file=") || strings.HasPrefix(a, "--body-file="):
			path := a[strings.IndexByte(a, '=')+1:]
			if d := p.CheckPath(name, path, false); d.Action != ActionAllow {
				return d
			}
			if d := p.checkTargetPayloadFile(path); d.Action != ActionAllow {
				return d
			}
			continue
		case a == "-H" || a == "--header" || a == "-X" || a == "--request" ||
			a == "-u" || a == "--user" || a == "-A" || a == "--user-agent" ||
			a == "-e" || a == "--referer" || a == "--cookie" || a == "-b":
			if i+1 < len(args) {
				i++
				payloads = append(payloads, args[i])
			}
			continue
		case strings.HasPrefix(a, "--header=") || strings.HasPrefix(a, "--cookie="):
			payloads = append(payloads, a[strings.IndexByte(a, '=')+1:])
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if strings.Contains(a, "://") {
			urls = append(urls, a)
			continue
		}
		positional = append(positional, a)
	}
	for _, u := range urls {
		if d := p.CheckURL(u); d.Action != ActionAllow {
			return d
		}
		if d := p.checkTargetPayload(u, nil, ""); d.Action != ActionAllow {
			return d
		}
	}
	for _, u := range positional {
		if d := p.CheckURL("https://" + u); d.Action != ActionAllow {
			return d
		}
		if d := p.checkTargetPayload("https://"+u, nil, ""); d.Action != ActionAllow {
			return d
		}
	}
	for _, payload := range payloads {
		if d := p.checkPayloadText(payload); d.Action != ActionAllow {
			return d
		}
	}
	return allow()
}

func (p *Policy) checkTargetPayloadFile(path string) Decision {
	abs, err := p.secureAbs(path)
	if err != nil {
		return deny("PoC guard: cannot resolve the payload file")
	}
	return p.checkPayloadFile(abs)
}

// checkCurlFileValue inspects curl -d/-F values for @file (and name=@file)
// reads so an upload cannot smuggle a secret out of the allowed roots.
func (p *Policy) checkCurlFileValue(name, val string) Decision {
	path := ""
	if strings.HasPrefix(val, "@") {
		path = strings.TrimPrefix(val, "@")
	} else if idx := strings.Index(val, "=@"); idx >= 0 {
		path = val[idx+2:]
	} else if idx := strings.Index(val, ";filename="); idx >= 0 {
		path = val[idx+len(";filename="):]
	}
	if path == "" {
		return allow()
	}
	if d := p.CheckPath(name, path, false); d.Action != ActionAllow {
		return d
	}
	abs, err := p.secureAbs(path)
	if err != nil {
		return deny("PoC guard: cannot resolve the payload file")
	}
	return p.checkPayloadFile(abs)
}

func hasProxyOverride(name string, args []string) bool {
	for _, a := range args {
		switch {
		case a == "-x" || a == "--proxy" || a == "--noproxy" || a == "--unix-socket" ||
			a == "--resolve" || a == "--connect-to":
			return true
		case strings.HasPrefix(a, "--proxy=") || strings.HasPrefix(a, "--noproxy=") ||
			strings.HasPrefix(a, "--unix-socket=") || strings.HasPrefix(a, "--socks5=") ||
			strings.HasPrefix(a, "--socks5-hostname=") || strings.HasPrefix(a, "--resolve=") ||
			strings.HasPrefix(a, "--connect-to="):
			return true
		case name == "curl" && strings.HasPrefix(a, "-x") && len(a) > 2:
			return true
		case name == "wget" && (a == "-e" || a == "--execute" || strings.HasPrefix(a, "--execute=") ||
			strings.HasPrefix(a, "-e") && len(a) > 2):
			return true
		case a == "--no-proxy":
			return true
		}
	}
	return false
}

func (p *Policy) checkFind(ctx context.Context, args []string, depth int) Decision {
	// Validate the starting points before the expression. Without this,
	// `find / -exec cat {} \;` can read the whole host through -exec.
	for _, a := range findPaths(args) {
		if d := p.CheckPath("find", a, false); d.Action != ActionAllow {
			return d
		}
	}
	for i, a := range args {
		switch a {
		case "-delete":
			for _, t := range nonFlag(args[:i]) {
				if t == "." || t == ".." || t == "/" || t == "*" {
					return deny("find -delete on the working directory root is blocked")
				}
				if d := p.CheckPath("find -delete", t, true); d.Action != ActionAllow {
					return d
				}
			}
		case "-exec", "-execdir":
			var cmd []string
			for j := i + 1; j < len(args); j++ {
				if args[j] == ";" || args[j] == "+" {
					break
				}
				cmd = append(cmd, args[j])
			}
			if len(cmd) > 0 {
				if d := p.checkArgv(ctx, cmd, depth); d.Action != ActionAllow {
					return d
				}
			}
		}
	}
	return allow()
}

// findPaths extracts the starting paths from a find command, skipping the
// global flags (-H/-L/-P, -D debugopts, -Olevel) that precede them.
func findPaths(args []string) []string {
	var paths []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return paths
		case a == "-H" || a == "-L" || a == "-P":
			continue
		case a == "-D":
			i++
			continue
		case strings.HasPrefix(a, "-O"):
			continue
		case strings.HasPrefix(a, "-"), a == "(", a == "!":
			return paths
		default:
			paths = append(paths, a)
		}
	}
	return paths
}

func secretToken(args []string) string {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		lower := strings.ToLower(filepath.ToSlash(a))
		for _, marker := range []string{"/.ssh", "/.aws", "/.kube", "/.git-credentials", "/.netrc", "/id_rsa", "/id_ed25519", "/id_ecdsa", "/.docker/config.json"} {
			if strings.Contains(lower, marker) {
				return a
			}
		}
		if strings.Contains(lower, "~/.ssh") || strings.Contains(lower, "~/.aws") {
			return a
		}
	}
	return ""
}

// inlineCodeInterpreter reports whether a non-shell interpreter is being asked
// to run code supplied directly on the command line (`-c`/`-e`/`-r`/`--eval`)
// or read code from stdin (no script file). This is blocked unless
// --allow-inline-code because it can open raw sockets and bypass the egress
// proxy. Shell `-c` payloads are validated recursively elsewhere.
func inlineCodeInterpreter(name string, args []string) bool {
	switch name {
	case "python", "python2", "python3", "node", "perl", "ruby", "php", "lua", "luajit", "deno", "bun":
	default:
		return false
	}
	for _, a := range args {
		if a == "--version" || a == "--help" || a == "-V" || a == "-h" {
			return false
		}
		if a == "-c" || a == "-e" || a == "-r" || a == "--eval" || a == "--exec" ||
			strings.HasPrefix(a, "--eval=") || strings.HasPrefix(a, "--exec=") {
			return true
		}
		if len(a) > 2 && a[0] == '-' && (a[1] == 'c' || a[1] == 'e' || a[1] == 'r') {
			return true
		}
	}
	for _, a := range interpreterScriptArgs(name, args) {
		if a != "-" {
			return false
		}
	}
	return true
}

func hasShortFlag(args []string, flag byte) bool {
	for _, a := range args {
		if len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a[1:], flag) >= 0 {
			return true
		}
	}
	return false
}

// interpreterScriptArgs returns the non-option arguments of an interpreter,
// skipping option values of the common flags that take one.
func interpreterScriptArgs(name string, args []string) []string {
	valueFlags := map[string]bool{
		"-m": true, "-W": true, "-X": true, "-I": true, "-O": true, "-Q": true,
		"--require": true, "--include": true, "-r": true, "--loader": true,
		"--import-map": true, "--conditions": true,
	}
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i+1:]...)
			break
		}
		if valueFlags[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		out = append(out, a)
	}
	return out
}

// shellReadsStdin reports whether a shell invocation has no script file, so it
// would read code from stdin (heredoc or pipe).
func shellReadsStdin(name string, args []string) bool {
	for _, a := range args {
		if a == "--version" || a == "--help" || a == "-V" {
			return false
		}
	}
	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if a == "-o" || a == "+o" {
			i++
			continue
		}
		if a == "--rcfile" || a == "--init-file" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		positional = append(positional, a)
	}
	if len(positional) == 0 {
		return true
	}
	return positional[0] == "-"
}

func isInstall(name string, args []string) bool {
	if !installNames[name] {
		return false
	}
	first := ""
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		first = a
		break
	}
	switch name {
	case "go":
		return first == "get" || first == "install"
	case "pip", "pip3":
		return first == "install"
	case "uv":
		return first == "pip" || first == "add" || first == "sync"
	case "poetry":
		return first == "add" || first == "install" || first == "update"
	case "npm", "yarn", "pnpm":
		return first == "install" || first == "i" || first == "add" || first == "update"
	case "npx":
		return true
	case "cargo":
		return first == "install"
	case "rustup":
		// Toolchain/component/target management downloads and installs code;
		// read-only or already-installed-tool invocations do not.
		switch first {
		case "show", "which", "doc", "man", "completions", "run", "help":
			return false
		}
		return true
	case "gem":
		return first == "install"
	case "composer":
		return first == "require" || first == "install" || first == "update"
	case "conda":
		return first == "install"
	case "apt", "apt-get", "dnf", "yum", "apk", "brew", "pacman":
		return true
	}
	return false
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want || strings.HasPrefix(a, want+"=") {
			return true
		}
	}
	return false
}

func nonFlag(args []string) []string {
	var out []string
	afterDash := false
	for _, a := range args {
		if a == "--" {
			afterDash = true
			continue
		}
		if !afterDash && strings.HasPrefix(a, "-") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func callName(name string) string { return name }

// checkEnvCommand validates `env` prefixes and recurses into the wrapped
// command. `env -i`, `env -u PROXY` and `env PROXY=... cmd` all disable the
// harness egress proxy and are blocked.
// checkExecutedScript scans interpreter/shell script files before they run.
// Inline -c/-e payloads are handled separately by inlineCodeInterpreter.
func (p *Policy) checkExecutedScript(name string, args []string) Decision {
	var candidates []string
	switch name {
	case "python", "python2", "python3", "node", "perl", "ruby", "php", "lua", "luajit", "deno", "bun":
		candidates = interpreterScriptArgs(name, args)
	case "sh", "bash", "zsh", "dash", "ksh":
		candidates = shellScriptArgs(args)
	case ".", "source":
		candidates = nonFlag(args)
	default:
		return allow()
	}
	for _, c := range candidates {
		if c == "" || strings.HasPrefix(c, "-") || strings.Contains(c, "://") {
			continue
		}
		if (c == "~" || strings.HasPrefix(c, "~/")) && p.SandboxHome != "" {
			c = filepath.Join(p.SandboxHome, strings.TrimPrefix(c, "~"))
		}
		if d := p.CheckPath(name, c, false); d.Action != ActionAllow {
			return d
		}
		abs, err := p.secureAbs(c)
		if err != nil {
			continue
		}
		info, err := os.Stat(abs)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		return p.checkScriptFile(abs)
	}
	return allow()
}

func shellScriptArgs(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i+1:]...)
			break
		}
		if a == "-o" || a == "+o" || a == "--rcfile" || a == "--init-file" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (p *Policy) checkEnvCommand(ctx context.Context, args []string, depth int) Decision {
	i := 0
	for i < len(args) {
		a := args[i]
		switch {
		case a == "--":
			i++
		case a == "-i" || a == "--ignore-environment":
			return deny("env --ignore-environment is blocked; it disables the egress proxy")
		case a == "-u" || a == "--unset":
			if i+1 < len(args) {
				if dangerousEnvName(args[i+1]) {
					return deny("unsets a protected environment variable: " + args[i+1])
				}
				i += 2
				continue
			}
			i++
		case strings.HasPrefix(a, "-u") && len(a) > 2:
			name := a[2:]
			if dangerousEnvName(name) {
				return deny("unsets a protected environment variable: " + name)
			}
			i++
		case strings.HasPrefix(a, "-S") && len(a) > 2:
			return deny("env --split-string is blocked; it hides the executed command")
		case strings.HasPrefix(a, "--unset="):
			name := strings.TrimPrefix(a, "--unset=")
			if dangerousEnvName(name) {
				return deny("unsets a protected environment variable: " + name)
			}
			i++
		case a == "-S" || a == "--split-string" || strings.HasPrefix(a, "--split-string="):
			return deny("env --split-string is blocked; it hides the executed command")
		case strings.HasPrefix(a, "-"):
			i++
		case strings.Contains(a, "="):
			name := a[:strings.IndexByte(a, '=')]
			if dangerousEnvName(name) {
				return deny("environment assignment is blocked: " + name)
			}
			i++
		default:
			rest := args[i:]
			return p.checkArgv(ctx, rest, depth)
		}
	}
	return allow()
}

// checkEnvBuiltin blocks export/unset/declare of variables that control the
// proxy, dynamic loading or shell startup.
func (p *Policy) checkEnvBuiltin(name string, args []string) Decision {
	for _, a := range args {
		if a == "--" || strings.HasPrefix(a, "--") {
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		key := a
		if i := strings.IndexByte(key, '='); i > 0 {
			key = key[:i]
		}
		if dangerousEnvName(key) {
			return deny(fmt.Sprintf("%s of a protected environment variable is blocked: %s", name, key))
		}
	}
	return allow()
}

func stripTimeout(args []string) []string {
	i := 0
	for i < len(args) {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		if a == "-s" || a == "--signal" || a == "-k" || a == "--kill-after" {
			i += 2
			continue
		}
		i++
	}
	if i < len(args) {
		i++ // duration
	}
	return args[i:]
}

func stripWrapper(args []string) []string {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		a := args[i]
		if (a == "-n" || a == "-i" || a == "-o" || a == "-e" || a == "-a") && i+1 < len(args) {
			i += 2
			continue
		}
		i++
	}
	return args[i:]
}

func stripXargs(args []string) []string {
	valueFlags := map[string]bool{
		"-I": true, "-n": true, "-P": true, "-L": true, "-s": true, "-d": true,
		"-E": true, "-a": true, "--arg-file": true, "--delimiter": true,
		"--max-args": true, "--max-procs": true, "--max-lines": true,
		"--max-chars": true, "--eof": true, "--replace": true,
		"--process-slot-var": true,
	}
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		if valueFlags[a] {
			i += 2
			continue
		}
		// Attached forms: -I{}, -n1, --max-args=1.
		i++
	}
	return args[i:]
}

func shellCPayload(args []string) (string, bool) {
	for i, a := range args {
		if a == "--" {
			return "", false
		}
		if a == "-c" || a == "--command" {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		}
		if len(a) > 1 && a[0] == '-' && a[1] != '-' &&
			strings.IndexByte(a[1:], 'c') >= 0 {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		}
	}
	return "", false
}

var downloadExecRe = regexp.MustCompile(`(?i)(\$\(|` + "`" + `)\s*(curl|wget)\b[^)]*(\$\(|` + "`" + `)?`)

func suspiciousDownloadExec(payload string) bool {
	p := strings.ToLower(payload)
	if !strings.Contains(p, "curl") && !strings.Contains(p, "wget") {
		return false
	}
	// A shell -c/eval payload that fetches and executes remote content.
	if strings.Contains(p, "$(") || strings.Contains(p, "`") || strings.Contains(p, "<(") {
		return true
	}
	return downloadExecRe.MatchString(payload) || strings.Contains(p, "| sh") || strings.Contains(p, "| bash")
}

func literalArgs(words []*syntax.Word) ([]string, bool) {
	out := make([]string, 0, len(words))
	for _, w := range words {
		s, ok := wordLiteral(w)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func wordLiteral(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	lit := true
	var b strings.Builder
	syntax.Walk(w, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.Lit:
			b.WriteString(x.Value)
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			for _, p := range x.Parts {
				if l, ok := p.(*syntax.Lit); ok {
					b.WriteString(l.Value)
				} else {
					lit = false
				}
			}
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
			lit = false
			return false
		}
		return true
	})
	if !lit {
		return "", false
	}
	return b.String(), true
}
