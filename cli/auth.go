package cli

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/afnscbrl/Artemisia/guardrails"
	"github.com/afnscbrl/Norma/permission"
	"github.com/afnscbrl/Norma/tool"
)

// storedCookie is the persisted form of one cookie captured for a role.
type storedCookie struct {
	Name     string    `json:"name"`
	Value    string    `json:"value"`
	Domain   string    `json:"domain,omitempty"`
	Path     string    `json:"path,omitempty"`
	Secure   bool      `json:"secure,omitempty"`
	HTTPOnly bool      `json:"http_only,omitempty"`
	Expires  time.Time `json:"expires,omitempty"`
}

// role is one authenticated identity used by HttpRequest/ReplayAcross. Headers
// and vars may contain {{variable}} placeholders resolved per request.
type role struct {
	Name      string                    `json:"name"`
	Headers   map[string]string         `json:"headers,omitempty"`
	Vars      map[string]string         `json:"vars,omitempty"`
	Cookies   map[string][]storedCookie `json:"cookies,omitempty"`
	CreatedAt string                    `json:"created_at,omitempty"`
	UpdatedAt string                    `json:"updated_at,omitempty"`
}

type roleFile struct {
	Roles   map[string]*role  `json:"roles"`
	Globals map[string]string `json:"vars,omitempty"`
}

// roleStore keeps identities, variables and cookie jars for one session. It is
// safe for concurrent worker use. Secrets are persisted 0600 under the session
// directory and are never echoed back by the tools.
type roleStore struct {
	path string

	mu      sync.Mutex
	roles   map[string]*role
	globals map[string]string
	jars    map[string]http.CookieJar
	loaded  map[string]map[string]bool
}

func newRoleStore(sessionDir string) (*roleStore, error) {
	r := &roleStore{
		path:    filepath.Join(sessionDir, "roles.json"),
		roles:   map[string]*role{},
		globals: map[string]string{},
		jars:    map[string]http.CookieJar{},
		loaded:  map[string]map[string]bool{},
	}
	raw, err := os.ReadFile(r.path)
	if os.IsNotExist(err) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	var f roleFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("roles.json: %w", err)
	}
	for name, rl := range f.Roles {
		if rl == nil {
			continue
		}
		rl.Name = name
		if rl.Headers == nil {
			rl.Headers = map[string]string{}
		}
		if rl.Vars == nil {
			rl.Vars = map[string]string{}
		}
		if rl.Cookies == nil {
			rl.Cookies = map[string][]storedCookie{}
		}
		r.roles[name] = rl
	}
	if f.Globals != nil {
		r.globals = f.Globals
	}
	return r, nil
}

func (r *roleStore) saveLocked() error {
	if r == nil || strings.TrimSpace(r.path) == "" {
		return nil
	}
	f := roleFile{Roles: r.roles, Globals: r.globals}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}

func (r *roleStore) set(name string, headers, vars map[string]string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("role name is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	rl := r.roles[name]
	if rl == nil {
		rl = &role{Name: name, CreatedAt: now, Cookies: map[string][]storedCookie{}}
		r.roles[name] = rl
	}
	rl.Headers = map[string]string{}
	for k, v := range headers {
		rl.Headers[k] = v
	}
	rl.Vars = map[string]string{}
	for k, v := range vars {
		rl.Vars[k] = v
	}
	rl.UpdatedAt = now
	return r.saveLocked()
}

func (r *roleStore) clearCookies(name string) error {
	name = strings.TrimSpace(name)
	r.mu.Lock()
	defer r.mu.Unlock()
	rl := r.roles[name]
	if rl == nil {
		return fmt.Errorf("unknown role %q", name)
	}
	rl.Cookies = map[string][]storedCookie{}
	delete(r.loaded, name)
	r.jars[name] = nil
	return r.saveLocked()
}

func (r *roleStore) delete(name string) error {
	name = strings.TrimSpace(name)
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.roles, name)
	delete(r.jars, name)
	delete(r.loaded, name)
	return r.saveLocked()
}

func (r *roleStore) setVar(roleName, key, value string) error {
	roleName = strings.TrimSpace(roleName)
	key = strings.TrimSpace(key)
	if key == "" {
		return fmt.Errorf("variable name is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if roleName == "" {
		r.globals[key] = value
		return r.saveLocked()
	}
	rl := r.roles[roleName]
	if rl == nil {
		return fmt.Errorf("unknown role %q: create it with action=set first", roleName)
	}
	if rl.Vars == nil {
		rl.Vars = map[string]string{}
	}
	rl.Vars[key] = value
	rl.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return r.saveLocked()
}

func (r *roleStore) get(name string) *role {
	r.mu.Lock()
	defer r.mu.Unlock()
	rl := r.roles[strings.TrimSpace(name)]
	if rl == nil {
		return nil
	}
	cp := *rl
	cp.Headers = map[string]string{}
	for k, v := range rl.Headers {
		cp.Headers[k] = v
	}
	cp.Vars = map[string]string{}
	for k, v := range rl.Vars {
		cp.Vars[k] = v
	}
	return &cp
}

func (r *roleStore) names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.roles))
	for name := range r.roles {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (r *roleStore) summary() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	names := make([]string, 0, len(r.roles))
	for name := range r.roles {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		rl := r.roles[name]
		headerKeys := make([]string, 0, len(rl.Headers))
		for k := range rl.Headers {
			headerKeys = append(headerKeys, k)
		}
		sort.Strings(headerKeys)
		varKeys := make([]string, 0, len(rl.Vars))
		for k := range rl.Vars {
			varKeys = append(varKeys, k)
		}
		sort.Strings(varKeys)
		cookies := 0
		for _, list := range rl.Cookies {
			cookies += len(list)
		}
		out = append(out, map[string]any{
			"name": name, "headers": headerKeys, "vars": varKeys,
			"cookies": cookies, "updated_at": rl.UpdatedAt,
		})
	}
	return out
}

var templateVarRe = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}`)

// expand resolves {{name}} placeholders from the role vars, then globals. An
// unknown placeholder is left untouched so payload templates are not mangled.
func (r *roleStore) expand(text, roleName string) string {
	if r == nil || !strings.Contains(text, "{{") {
		return text
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	lookup := func(key string) (string, bool) {
		if rl := r.roles[roleName]; rl != nil {
			if v, ok := rl.Vars[key]; ok {
				return v, true
			}
		}
		v, ok := r.globals[key]
		return v, ok
	}
	return templateVarRe.ReplaceAllStringFunc(text, func(m string) string {
		sub := templateVarRe.FindStringSubmatch(m)
		if len(sub) != 2 {
			return m
		}
		if v, ok := lookup(sub[1]); ok {
			return v
		}
		return m
	})
}

func (r *roleStore) jar(roleName string) http.CookieJar {
	if r == nil || strings.TrimSpace(roleName) == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	j := r.jars[roleName]
	if j == nil {
		j, _ = cookiejar.New(nil)
		r.jars[roleName] = j
	}
	return j
}

// applyCookies loads persisted cookies for the request host into the role jar
// (once per host) before the request is sent.
func (r *roleStore) applyCookies(roleName string, u *url.URL) {
	if r == nil || strings.TrimSpace(roleName) == "" || u == nil {
		return
	}
	host := strings.ToLower(u.Hostname())
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.loaded[roleName] == nil {
		r.loaded[roleName] = map[string]bool{}
	}
	if r.loaded[roleName][host] {
		return
	}
	r.loaded[roleName][host] = true
	j := r.jars[roleName]
	if j == nil {
		j, _ = cookiejar.New(nil)
		r.jars[roleName] = j
	}
	rl := r.roles[roleName]
	if rl == nil {
		return
	}
	for chost, list := range rl.Cookies {
		if !strings.EqualFold(chost, host) && !strings.HasSuffix(strings.ToLower(host), "."+strings.ToLower(chost)) {
			continue
		}
		cookies := make([]*http.Cookie, 0, len(list))
		for _, c := range list {
			cookies = append(cookies, &http.Cookie{
				Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path,
				Secure: c.Secure, HttpOnly: c.HTTPOnly, Expires: c.Expires,
			})
		}
		base := &url.URL{Scheme: u.Scheme, Host: chost, Path: "/"}
		j.SetCookies(base, cookies)
	}
}

// captureCookies persists Set-Cookie values for the role after a response.
func (r *roleStore) captureCookies(roleName string, u *url.URL, resp *http.Response) {
	if r == nil || strings.TrimSpace(roleName) == "" || resp == nil || u == nil {
		return
	}
	cookies := resp.Cookies()
	if len(cookies) == 0 {
		return
	}
	host := strings.ToLower(u.Hostname())
	r.mu.Lock()
	defer r.mu.Unlock()
	rl := r.roles[roleName]
	if rl == nil {
		return
	}
	if rl.Cookies == nil {
		rl.Cookies = map[string][]storedCookie{}
	}
	for _, c := range cookies {
		ck := host
		if strings.TrimSpace(c.Domain) != "" {
			ck = strings.TrimPrefix(strings.ToLower(c.Domain), ".")
		}
		sc := storedCookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HTTPOnly: c.HttpOnly, Expires: c.Expires}
		list := rl.Cookies[ck]
		replaced := false
		for i := range list {
			if list[i].Name == sc.Name && list[i].Path == sc.Path {
				list[i] = sc
				replaced = true
				break
			}
		}
		if !replaced {
			list = append(list, sc)
		}
		rl.Cookies[ck] = list
	}
	delete(r.loaded, roleName)
	_ = r.saveLocked()
}

// extractSpec describes one value to capture from a response into a role
// variable (or a global variable when role is empty).
type extractSpec struct {
	From    string `json:"from"` // header|cookie|json|regex|body
	Name    string `json:"name"` // header/cookie name
	Path    string `json:"path"` // JSON dot path
	Pattern string `json:"pattern"`
	Group   int    `json:"group"`
}

func (r *roleStore) extract(roleName string, resp *http.Response, body []byte, specs map[string]extractSpec) ([]string, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(specs))
	for k := range specs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	values := make(map[string]string, len(specs))
	for _, varName := range keys {
		spec := specs[varName]
		v, err := extractValue(resp, body, spec)
		if err != nil {
			return nil, fmt.Errorf("extract %s: %w", varName, err)
		}
		values[varName] = v
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if strings.TrimSpace(roleName) == "" {
		for k, v := range values {
			r.globals[k] = v
		}
	} else {
		rl := r.roles[roleName]
		if rl == nil {
			return nil, fmt.Errorf("unknown role %q", roleName)
		}
		if rl.Vars == nil {
			rl.Vars = map[string]string{}
		}
		for k, v := range values {
			rl.Vars[k] = v
		}
		rl.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if err := r.saveLocked(); err != nil {
		return nil, err
	}
	return keys, nil
}

func extractValue(resp *http.Response, body []byte, spec extractSpec) (string, error) {
	switch strings.ToLower(strings.TrimSpace(spec.From)) {
	case "header":
		name := spec.Name
		if name == "" {
			name = spec.Path
		}
		if resp == nil || name == "" {
			return "", fmt.Errorf("header name is required")
		}
		v := resp.Header.Get(name)
		if v == "" {
			return "", fmt.Errorf("header %s not found", name)
		}
		return v, nil
	case "cookie":
		if resp == nil {
			return "", fmt.Errorf("no response")
		}
		name := spec.Name
		if name == "" {
			name = spec.Path
		}
		for _, c := range resp.Cookies() {
			if c.Name == name {
				return c.Value, nil
			}
		}
		return "", fmt.Errorf("cookie %s not found", name)
	case "json":
		var doc any
		if err := json.Unmarshal(body, &doc); err != nil {
			return "", fmt.Errorf("invalid JSON response: %w", err)
		}
		v, ok := jsonPath(doc, spec.Path)
		if !ok {
			return "", fmt.Errorf("json path %q not found", spec.Path)
		}
		return fmt.Sprint(v), nil
	case "regex":
		re, err := regexp.Compile(spec.Pattern)
		if err != nil {
			return "", fmt.Errorf("invalid regex: %w", err)
		}
		m := re.FindStringSubmatch(string(body))
		if m == nil {
			return "", fmt.Errorf("pattern did not match")
		}
		group := spec.Group
		if group == 0 && len(m) > 1 {
			group = 1
		}
		if group < 0 || group >= len(m) {
			return "", fmt.Errorf("regex group %d not found", group)
		}
		return m[group], nil
	case "body", "":
		if len(body) == 0 {
			return "", fmt.Errorf("empty response body")
		}
		return string(body), nil
	default:
		return "", fmt.Errorf("unknown extract source %q (use header|cookie|json|regex|body)", spec.From)
	}
}

func jsonPath(doc any, path string) (any, bool) {
	path = strings.TrimSpace(strings.TrimPrefix(path, "$"))
	path = strings.TrimPrefix(path, ".")
	if path == "" {
		return doc, true
	}
	cur := doc
	for _, part := range strings.Split(path, ".") {
		switch x := cur.(type) {
		case map[string]any:
			v, ok := x[part]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			idx := 0
			for _, r := range part {
				if r < '0' || r > '9' {
					return nil, false
				}
				idx = idx*10 + int(r-'0')
			}
			if idx < 0 || idx >= len(x) {
				return nil, false
			}
			cur = x[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

// httpOutcome is the shared result of one executed HTTP request.
type httpOutcome struct {
	Method      string
	URL         string
	Role        string
	Proto       string
	Status      string
	StatusCode  int
	HeaderText  string
	ContentType string
	Location    string
	Body        []byte
	BodyText    string
	Length      int
	SHA256      string
	Truncated   bool
	Saved       string
	SavedVars   []string
	ExtractErr  string
}

func httpExchangeName(prefix, method string) string {
	if strings.TrimSpace(prefix) == "" {
		prefix = "req"
	}
	safe := regexp.MustCompile(`[^a-zA-Z0-9._-]+`).ReplaceAllString(prefix, "-")
	return fmt.Sprintf("%d-%s-%s.exchange.txt", time.Now().UnixNano(), sanitizeMethod(method), safe)
}

// doHTTP executes one request with the shared policy, role, cookie, extraction
// and evidence handling. It is used by HttpRequest and ReplayAcross.
func doHTTP(ctx context.Context, in httpToolInput, policy *guardrails.Policy, roles *roleStore, caCert, httpDir, savePrefix string) (httpOutcome, error) {
	var out httpOutcome
	if roles != nil {
		in.URL = roles.expand(in.URL, in.Role)
		in.Body = roles.expand(in.Body, in.Role)
		expanded := make(map[string]string, len(in.Headers))
		for k, v := range in.Headers {
			expanded[k] = roles.expand(v, in.Role)
		}
		in.Headers = expanded
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}
	u, err := url.Parse(strings.TrimSpace(in.URL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return out, fmt.Errorf("invalid url: %s", in.URL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return out, fmt.Errorf("only http and https are supported")
	}
	if policy != nil {
		if d := policy.CheckURL(u.String()); d.Action != guardrails.ActionAllow {
			return out, fmt.Errorf("guardrail denied: %s", d.Reason)
		}
		if d := policy.CheckTargetPayload(ctx, u.String(), in.Headers, in.Body); d.Action != guardrails.ActionAllow {
			return out, fmt.Errorf("guardrail denied: %s", d.Reason)
		}
	} else if d := guardrails.CheckTargetPayload(u.String(), in.Headers, in.Body); d.Action != guardrails.ActionAllow {
		return out, fmt.Errorf("guardrail denied: %s", d.Reason)
	}
	timeout := time.Duration(in.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	follow := in.FollowRedirects != nil && *in.FollowRedirects
	tlsCfg := &tls.Config{InsecureSkipVerify: in.Insecure} //nolint:gosec // opt-in for target testing
	if !in.Insecure && strings.TrimSpace(caCert) != "" {
		pem, err := os.ReadFile(caCert)
		if err != nil {
			return out, fmt.Errorf("read proxy CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return out, fmt.Errorf("proxy CA contains no PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	transport := &http.Transport{TLSClientConfig: tlsCfg, ForceAttemptHTTP2: true}
	if policy != nil && policy.ProxyURL != "" {
		if pu, err := url.Parse(policy.ProxyURL); err == nil {
			transport.Proxy = http.ProxyURL(pu)
		}
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !follow {
				return http.ErrUseLastResponse
			}
			if policy != nil {
				if d := policy.CheckURL(req.URL.String()); d.Action != guardrails.ActionAllow {
					return fmt.Errorf("guardrail denied redirect: %s", d.Reason)
				}
				hdr := map[string]string{}
				for k := range req.Header {
					hdr[k] = req.Header.Get(k)
				}
				if d := policy.CheckTargetPayload(ctx, req.URL.String(), hdr, ""); d.Action != guardrails.ActionAllow {
					return fmt.Errorf("guardrail denied redirect: %s", d.Reason)
				}
			}
			return nil
		},
	}
	if roles != nil && strings.TrimSpace(in.Role) != "" {
		rl := roles.get(in.Role)
		if rl == nil {
			return out, fmt.Errorf("unknown role %q: create it with ManageSession action=set", in.Role)
		}
		roles.applyCookies(in.Role, u)
		client.Jar = roles.jar(in.Role)
		for k, v := range rl.Headers {
			if _, exists := in.Headers[k]; !exists {
				in.Headers[k] = roles.expand(v, in.Role)
			}
		}
	}
	var bodyReader io.Reader
	if in.Body != "" {
		bodyReader = strings.NewReader(in.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return out, fmt.Errorf("build request: %w", err)
	}
	for k, v := range in.Headers {
		req.Header.Set(k, v)
	}
	if in.Body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(req)
	if err != nil {
		return out, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	if roles != nil {
		roles.captureCookies(in.Role, u, resp)
	}
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPRead+1))
	if err != nil {
		return out, fmt.Errorf("read response: %w", err)
	}
	truncated := len(rawBody) > maxHTTPRead
	if truncated {
		rawBody = rawBody[:maxHTTPRead]
	}
	var hdr strings.Builder
	fmt.Fprintf(&hdr, "%s %s\n", resp.Proto, resp.Status)
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		for _, v := range resp.Header.Values(k) {
			fmt.Fprintf(&hdr, "%s: %s\n", k, v)
		}
	}
	bodyText := string(rawBody)
	contentType := resp.Header.Get("Content-Type")
	if !looksTextual(contentType, rawBody) {
		bodyText = fmt.Sprintf("<binary response: %d bytes>", len(rawBody))
	}
	sum := sha256.Sum256(rawBody)
	out = httpOutcome{
		Method: method, URL: u.String(), Role: in.Role, Proto: resp.Proto,
		Status: resp.Status, StatusCode: resp.StatusCode, HeaderText: hdr.String(),
		ContentType: contentType, Location: resp.Header.Get("Location"),
		Body: rawBody, BodyText: bodyText, Length: len(rawBody),
		SHA256: hex.EncodeToString(sum[:]), Truncated: truncated,
	}
	if strings.TrimSpace(httpDir) != "" {
		if err := os.MkdirAll(httpDir, 0o700); err == nil {
			out.Saved = filepath.Join(httpDir, httpExchangeName(savePrefix, method))
			var b strings.Builder
			fmt.Fprintf(&b, ">>> REQUEST\n%s %s\n", method, u.String())
			if in.Role != "" {
				fmt.Fprintf(&b, "X-Artemisia-Role: %s\n", in.Role)
			}
			hkeys := make([]string, 0, len(in.Headers))
			for k := range in.Headers {
				hkeys = append(hkeys, k)
			}
			sortStrings(hkeys)
			for _, k := range hkeys {
				fmt.Fprintf(&b, "%s: %s\n", k, in.Headers[k])
			}
			if in.Body != "" {
				b.WriteString("\n")
				b.WriteString(in.Body)
			}
			b.WriteString("\n\n<<< RESPONSE\n")
			b.WriteString(hdr.String())
			b.WriteString("\n")
			b.WriteString(bodyText)
			if truncated {
				b.WriteString("\n<truncated at 5 MiB>")
			}
			_ = os.WriteFile(out.Saved, []byte(b.String()), 0o600)
		}
	}
	if len(in.Extract) > 0 {
		if roles == nil {
			out.ExtractErr = "extract requires a role store"
		} else {
			saved, err := roles.extract(in.Role, resp, rawBody, in.Extract)
			if err != nil {
				out.ExtractErr = err.Error()
			} else {
				out.SavedVars = saved
			}
		}
	}
	return out, nil
}

// newManageSessionTool exposes role/session management without ever returning
// header or variable values.
func newManageSessionTool(roles *roleStore) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "ManageSession",
		Description: "Manages authenticated identities for greybox testing: named roles with headers, cookie jars and variables. Variables are resolved in HttpRequest/ReplayAcross with {{name}}. Secrets are stored only in the session (0600) and are never echoed by this tool.",
		Prompt:      "Actions: set (role, headers, vars), delete (role), var (role optional -> global, name, value), list (summaries), clear_cookies (role). Create role A and role B for authorization testing; set Authorization/Cookie headers and vars such as tenant or csrf; use role on HttpRequest and ReplayAcross.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":  map[string]any{"type": "string", "enum": []any{"set", "delete", "var", "list", "clear_cookies"}},
				"role":    map[string]any{"type": "string"},
				"headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				"vars":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				"name":    map[string]any{"type": "string"},
				"value":   map[string]any{"type": "string"},
			},
			"required": []any{"action"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if roles == nil {
				return tool.Errorf("session roles are unavailable"), nil
			}
			var in struct {
				Action  string            `json:"action"`
				Role    string            `json:"role"`
				Headers map[string]string `json:"headers"`
				Vars    map[string]string `json:"vars"`
				Name    string            `json:"name"`
				Value   string            `json:"value"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(in.Action)) {
			case "set":
				if err := roles.set(in.Role, in.Headers, in.Vars); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				return tool.Text(fmt.Sprintf("role %q saved (%d headers, %d vars); values are not echoed", in.Role, len(in.Headers), len(in.Vars))), nil
			case "delete":
				if err := roles.delete(in.Role); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				return tool.Text(fmt.Sprintf("role %q deleted", in.Role)), nil
			case "var":
				if err := roles.setVar(in.Role, in.Name, in.Value); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				scope := "global"
				if strings.TrimSpace(in.Role) != "" {
					scope = "role " + in.Role
				}
				return tool.Text(fmt.Sprintf("var %q set on %s", in.Name, scope)), nil
			case "list":
				raw, _ := json.MarshalIndent(roles.summary(), "", "  ")
				return tool.Text(string(raw)), nil
			case "clear_cookies":
				if err := roles.clearCookies(in.Role); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				return tool.Text(fmt.Sprintf("cookies cleared for role %q", in.Role)), nil
			default:
				return tool.Errorf("unknown action; use set|delete|var|list|clear_cookies"), nil
			}
		},
	})
}

// loadSavedExchangeRequest parses the request half of a saved HttpRequest
// exchange. Authentication headers are stripped so a ReplayAcross role (not the
// original identity) supplies the credentials.
func loadSavedExchangeRequest(path string) (httpToolInput, error) {
	var in httpToolInput
	raw, err := os.ReadFile(path)
	if err != nil {
		return in, err
	}
	s := string(raw)
	const reqStart = ">>> REQUEST\n"
	const reqEnd = "\n\n<<< RESPONSE\n"
	start := strings.Index(s, reqStart)
	if start < 0 {
		return in, fmt.Errorf("not an Artemisia exchange file: missing >>> REQUEST")
	}
	s = s[start+len(reqStart):]
	if end := strings.Index(s, reqEnd); end >= 0 {
		s = s[:end]
	}
	lines := strings.Split(s, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return in, fmt.Errorf("exchange file has no request line")
	}
	parts := strings.SplitN(strings.TrimSpace(lines[0]), " ", 2)
	if len(parts) != 2 {
		return in, fmt.Errorf("invalid request line")
	}
	in.Method = parts[0]
	in.URL = parts[1]
	in.Headers = map[string]string{}
	i := 1
	for ; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			i++
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "authorization", "cookie", "proxy-authorization", "host", "content-length", "x-artemisia-role":
			continue
		}
		in.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	if i < len(lines) {
		in.Body = strings.Join(lines[i:], "\n")
	}
	return in, nil
}

// newReplayAcrossTool replays one request as multiple roles and reports a
// compact authorization diff (status, length, body hash, location).
func newReplayAcrossTool(httpDir string, policy *guardrails.Policy, roles *roleStore, caCert string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "ReplayAcross",
		Description: "Replays the same request as multiple authenticated roles and returns a per-role status/length/body-hash comparison. Use it for BOLA/IDOR/BFLA and role-matrix testing without manually copying tokens between requests. It can replay a saved HttpRequest exchange and strips its authentication headers so each role supplies its own credentials.",
		Prompt:      "Provide method, url, headers, body, or exchange (a saved HttpRequest exchange path), and roles (empty = every configured role). Each request uses that role's headers, variables and cookie jar. Compare status, length and body_sha256; set include_body=true only when you need a preview.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"method":           map[string]any{"type": "string"},
				"url":              map[string]any{"type": "string"},
				"headers":          map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				"body":             map[string]any{"type": "string"},
				"roles":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"timeout_seconds":  map[string]any{"type": "integer"},
				"follow_redirects": map[string]any{"type": "boolean"},
				"insecure":         map[string]any{"type": "boolean"},
				"include_body":     map[string]any{"type": "boolean"},
				"exchange":         map[string]any{"type": "string", "description": "Saved HttpRequest exchange path to replay; authentication headers are stripped so the role supplies credentials."},
			},
			"required": []any{"url"},
		},
		ReadOnly:   func(json.RawMessage) bool { return false },
		Concurrent: func(json.RawMessage) bool { return true },
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if roles == nil {
				return tool.Errorf("session roles are unavailable"), nil
			}
			var in struct {
				httpToolInput
				Roles       []string `json:"roles"`
				IncludeBody bool     `json:"include_body"`
				Exchange    string   `json:"exchange"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			base := in.httpToolInput
			if strings.TrimSpace(in.Exchange) != "" {
				if policy != nil {
					if d := policy.CheckPath("ReplayAcross", in.Exchange, false); d.Action != guardrails.ActionAllow {
						return tool.Errorf("guardrail denied: " + d.Reason), nil
					}
				}
				loaded, err := loadSavedExchangeRequest(in.Exchange)
				if err != nil {
					return tool.Errorf("exchange: " + err.Error()), nil
				}
				base = loaded
			}
			names := in.Roles
			if len(names) == 0 {
				names = roles.names()
			}
			if len(names) == 0 {
				return tool.Errorf("no roles configured: create them with ManageSession action=set"), nil
			}
			type row struct {
				Role       string `json:"role"`
				Status     string `json:"status,omitempty"`
				Length     int    `json:"length,omitempty"`
				BodySHA256 string `json:"body_sha256,omitempty"`
				Location   string `json:"location,omitempty"`
				Error      string `json:"error,omitempty"`
				Saved      string `json:"saved,omitempty"`
				Body       string `json:"body_preview,omitempty"`
			}
			rows := make([]row, 0, len(names))
			for _, roleName := range names {
				one := base
				one.Role = roleName
				out, err := doHTTP(ctx, one, policy, roles, caCert, httpDir, "replay-"+roleName)
				r := row{Role: roleName}
				if err != nil {
					r.Error = err.Error()
				} else {
					r.Status = out.Status
					r.Length = out.Length
					r.BodySHA256 = out.SHA256
					r.Location = out.Location
					r.Saved = out.Saved
					if in.IncludeBody {
						r.Body = truncate(out.BodyText, 4000)
					}
				}
				rows = append(rows, r)
			}
			payload, _ := json.MarshalIndent(map[string]any{"url": base.URL, "method": base.Method, "source": in.Exchange, "results": rows}, "", "  ")
			return tool.Text(string(payload)), nil
		},
	})
}
