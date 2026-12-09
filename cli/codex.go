package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/afnscbrl/Norma/llm"
)

// Codex (ChatGPT Plus/Pro) OAuth + ChatGPT backend constants, matching the
// public Codex CLI client registration.
const (
	codexBaseURL      = "https://chatgpt.com/backend-api/codex"
	codexClientID     = "app_EMoamEEZ73f0CkXaXp7hrann"
	codexAuthorizeURL = "https://auth.openai.com/oauth/authorize"
	codexTokenURL     = "https://auth.openai.com/oauth/token"
	codexCallbackAddr = "127.0.0.1:1455"
	codexCallbackPath = "/auth/callback"
	codexRedirectURI  = "http://localhost:1455/auth/callback"
	codexScope        = "openid profile email offline_access"
	codexUserAgent    = "codex_cli_rs/0.163.0 (linux x86_64) artemisia"
)

// codexTokens is the token block stored in ~/.codex/auth.json.
type codexTokens struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	AccountID    string `json:"account_id,omitempty"`
}

type codexAuthFile struct {
	OpenAIAPIKey *string      `json:"OPENAI_API_KEY,omitempty"`
	Tokens       *codexTokens `json:"tokens,omitempty"`
	LastRefresh  string       `json:"last_refresh,omitempty"`
}

// codexAuth holds the live credential and refreshes it on demand.
type codexAuth struct {
	mu     sync.Mutex
	path   string
	tokens codexTokens
	client *http.Client
}

func codexAuthPath(explicit string) string {
	if v := strings.TrimSpace(explicit); v != "" {
		return expandHome(v)
	}
	if h := strings.TrimSpace(os.Getenv("CODEX_HOME")); h != "" {
		return filepath.Join(h, "auth.json")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	return filepath.Join(home, ".codex", "auth.json")
}

func loadCodexAuth(path, proxy string) (*codexAuth, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("codex auth: %w (run `artemisia --codex-login`)", err)
	}
	var f codexAuthFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("codex auth: parse %s: %w", path, err)
	}
	if f.Tokens == nil || strings.TrimSpace(f.Tokens.AccessToken) == "" {
		return nil, fmt.Errorf("codex auth: %s has no access token (run `artemisia --codex-login`)", path)
	}
	return &codexAuth{
		path:   path,
		tokens: *f.Tokens,
		client: &http.Client{Transport: transportWithProxy(proxy), Timeout: 30 * time.Second},
	}, nil
}

func (a *codexAuth) accountLocked() string {
	if a.tokens.AccountID != "" {
		return a.tokens.AccountID
	}
	if v := jwtClaim(a.tokens.IDToken, "https://api.openai.com/auth", "chatgpt_account_id"); v != "" {
		return v
	}
	return jwtClaim(a.tokens.AccessToken, "https://api.openai.com/auth", "chatgpt_account_id")
}

// Token returns a valid access token (refreshing if needed) and the account id.
func (a *codexAuth) Token(ctx context.Context) (string, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if exp := jwtExpiry(a.tokens.AccessToken); a.tokens.AccessToken != "" && (exp.IsZero() || time.Now().Before(exp.Add(-2*time.Minute))) {
		return a.tokens.AccessToken, a.accountLocked(), nil
	}
	if err := a.refreshLocked(ctx); err != nil {
		return "", "", err
	}
	return a.tokens.AccessToken, a.accountLocked(), nil
}

// ForceRefresh refreshes even if the token still looks valid (used after a 401).
func (a *codexAuth) ForceRefresh(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.refreshLocked(ctx)
}

type codexTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int    `json:"expires_in"`
}

func (a *codexAuth) refreshLocked(ctx context.Context) error {
	if strings.TrimSpace(a.tokens.RefreshToken) == "" {
		return errors.New("codex: no refresh token; run `artemisia --codex-login`")
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {a.tokens.RefreshToken},
		"client_id":     {codexClientID},
	}
	var tr codexTokenResponse
	if err := codexTokenRequest(ctx, a.client, form, &tr); err != nil {
		return fmt.Errorf("codex: token refresh: %w", err)
	}
	if tr.AccessToken == "" {
		return errors.New("codex: token refresh returned no access token")
	}
	a.tokens.AccessToken = tr.AccessToken
	if tr.RefreshToken != "" {
		a.tokens.RefreshToken = tr.RefreshToken
	}
	if tr.IDToken != "" {
		a.tokens.IDToken = tr.IDToken
	}
	a.tokens.AccountID = ""
	return a.saveLocked()
}

func (a *codexAuth) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(a.path), 0o755); err != nil {
		return err
	}
	f := codexAuthFile{
		Tokens:      &a.tokens,
		LastRefresh: time.Now().UTC().Format(time.RFC3339),
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(a.path, b, 0o600)
}

func codexTokenRequest(ctx context.Context, client *http.Client, form url.Values, out *codexTokenResponse) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, codexTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", codexUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode token response: %w", err)
	}
	return nil
}

// jwtClaim reads a string claim. path is an optional nested object (e.g. the
// OpenAI auth namespace); key falls back to a top-level claim.
func jwtClaim(token, path, key string) string {
	p := jwtPayload(token)
	if p == nil {
		return ""
	}
	if path != "" {
		if ns, ok := p[path].(map[string]any); ok {
			if s, ok := ns[key].(string); ok {
				return s
			}
		}
	}
	if s, ok := p[key].(string); ok {
		return s
	}
	return ""
}

func jwtExpiry(token string) time.Time {
	p := jwtPayload(token)
	if p == nil {
		return time.Time{}
	}
	if n, ok := p["exp"].(float64); ok {
		return time.Unix(int64(n), 0)
	}
	return time.Time{}
}

func jwtPayload(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	enc := strings.NewReplacer("-", "+", "_", "/").Replace(parts[1])
	if m := len(enc) % 4; m != 0 {
		enc += strings.Repeat("=", 4-m)
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil
	}
	var p map[string]any
	if json.Unmarshal(raw, &p) != nil {
		return nil
	}
	return p
}

// --- login flow ---

func codexLogin(ctx context.Context, explicitPath, proxy string) error {
	verifier, challenge, err := pkcePair()
	if err != nil {
		return err
	}
	state, err := randomHex(16)
	if err != nil {
		return err
	}
	q := url.Values{
		"response_type":              {"code"},
		"client_id":                  {codexClientID},
		"redirect_uri":               {codexRedirectURI},
		"scope":                      {codexScope},
		"code_verifier":              {verifier},
		"code_challenge":             {challenge},
		"code_challenge_method":      {"S256"},
		"state":                      {state},
		"id_token_add_organizations": {"true"},
		"codex_cli_simplified_flow":  {"true"},
		"originator":                 {"codex_cli_rs"},
	}
	// code_verifier is not sent on the authorize request; only the challenge.
	q.Del("code_verifier")
	authURL := codexAuthorizeURL + "?" + q.Encode()

	ln, err := net.Listen("tcp", codexCallbackAddr)
	if err != nil {
		return fmt.Errorf("cannot listen on %s: %w (is another login running?)", codexCallbackAddr, err)
	}
	defer ln.Close()

	codes := make(chan string, 1)
	fail := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc(codexCallbackPath, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") != state {
			http.Error(w, "state mismatch", http.StatusBadRequest)
			select {
			case fail <- errors.New("oauth state mismatch"):
			default:
			}
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "missing code", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, "Codex login complete. You can close this tab and return to Artemisia.")
		select {
		case codes <- code:
		default:
		}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	fmt.Fprintf(os.Stderr, "\nSign in to Codex by opening this URL:\n\n  %s\n\n", authURL)
	_ = openBrowser(authURL)

	var code string
	select {
	case code = <-codes:
	case err := <-fail:
		return err
	case <-time.After(5 * time.Minute):
		return errors.New("codex login timed out")
	case <-ctx.Done():
		return ctx.Err()
	}

	client := &http.Client{Transport: transportWithProxy(proxy), Timeout: 30 * time.Second}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {codexClientID},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {codexRedirectURI},
	}
	var tr codexTokenResponse
	if err := codexTokenRequest(ctx, client, form, &tr); err != nil {
		return fmt.Errorf("codex: exchange code: %w", err)
	}
	if tr.AccessToken == "" {
		return errors.New("codex: exchange returned no access token")
	}
	auth := &codexAuth{
		path: codexAuthPath(explicitPath),
		tokens: codexTokens{
			AccessToken:  tr.AccessToken,
			RefreshToken: tr.RefreshToken,
			IDToken:      tr.IDToken,
		},
	}
	if err := auth.saveLocked(); err != nil {
		return fmt.Errorf("codex: save credentials: %w", err)
	}
	email := jwtClaim(tr.IDToken, "https://api.openai.com/profile", "email")
	if email == "" {
		email = jwtClaim(tr.AccessToken, "https://api.openai.com/profile", "email")
	}
	if email != "" {
		fmt.Fprintf(os.Stderr, "codex: signed in as %s\n", email)
	}
	return nil
}

func pkcePair() (verifier, challenge string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func openBrowser(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	return cmd.Start()
}

// --- provider ---

func normalizeCyberProgram(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "off", "none":
		return ""
	case "standard":
		return "standard"
	case "blue", "daybreak", "daybreak_blue", "daybreakblue":
		return "daybreak_blue"
	case "red", "daybreak_red", "daybreakred":
		return "daybreak_red"
	default:
		return strings.TrimSpace(v)
	}
}

// resolveCodexModel strips a -daybreak / -daybreak-red suffix (setting the
// program unless one was given explicitly) and returns the wire model id.
func resolveCodexModel(model, program string) (string, string) {
	program = normalizeCyberProgram(program)
	m := strings.TrimSpace(model)
	lower := strings.ToLower(m)
	switch {
	case strings.HasSuffix(lower, "-daybreak-red"):
		m = m[:len(m)-len("-daybreak-red")]
		if program == "" {
			program = "daybreak_red"
		}
	case strings.HasSuffix(lower, "-daybreak"):
		m = m[:len(m)-len("-daybreak")]
		if program == "" {
			program = "daybreak_blue"
		}
	}
	return m, program
}

func injectAccessProgram(body []byte, program string) []byte {
	if len(body) == 0 || program == "" {
		return body
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return body
	}
	m["access_programs"] = map[string]any{"cyber": program}
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

func transportWithProxy(proxy string) http.RoundTripper {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(proxy) != "" {
		if u, err := url.Parse(proxy); err == nil && u.Host != "" {
			tr.Proxy = http.ProxyURL(u)
		}
	} else {
		tr.Proxy = http.ProxyFromEnvironment
	}
	return tr
}

// newCodexProvider builds an OpenAI Responses provider pointed at the ChatGPT
// Codex backend, using the OAuth access token and Codex headers. It also forces
// the planner's non-streaming Complete through the streaming path, which the
// Codex backend expects.
func newCodexProvider(cfg Config, sessionID string) (llm.Provider, error) {
	model, program := resolveCodexModel(cfg.Model, cfg.CyberAccessProgram)
	auth, err := loadCodexAuth(codexAuthPath(cfg.CodexAuth), cfg.LLMProxy)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: &codexRoundTripper{
		base:    transportWithProxy(cfg.LLMProxy),
		auth:    auth,
		program: program,
		session: sessionID,
	}}
	inner, err := llm.NewProvider(llm.Config{
		Format:     llm.FormatOpenAIResponses,
		Model:      model,
		BaseURL:    codexBaseURL,
		APIKey:     "chatgpt-oauth",
		HTTPClient: client,
	})
	if err != nil {
		return nil, err
	}
	return streamingProvider{Provider: inner}, nil
}

// codexRoundTripper injects the Codex auth + identity headers, the Daybreak
// access program, and refreshes the token once on a 401.
type codexRoundTripper struct {
	base    http.RoundTripper
	auth    *codexAuth
	program string
	session string
}

func (t *codexRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	body = injectAccessProgram(body, t.program)
	for attempt := 0; attempt < 2; attempt++ {
		token, account, err := t.auth.Token(req.Context())
		if err != nil {
			return nil, err
		}
		r := req.Clone(req.Context())
		if body != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		r.Header.Set("Authorization", "Bearer "+token)
		if account != "" {
			r.Header.Set("chatgpt-account-id", account)
		}
		r.Header.Set("OpenAI-Beta", "responses=experimental")
		r.Header.Set("originator", "codex_cli_rs")
		r.Header.Set("User-Agent", codexUserAgent)
		if t.session != "" {
			r.Header.Set("session_id", t.session)
		}
		resp, err := t.base.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_ = resp.Body.Close()
			if err := t.auth.ForceRefresh(req.Context()); err != nil {
				return nil, err
			}
			continue
		}
		return resp, nil
	}
	return nil, errors.New("codex: request failed after token refresh")
}

// accessProgramRoundTripper injects access_programs.cyber into Responses API
// request bodies for non-Codex providers (e.g. an OpenAI API key + Daybreak).
type accessProgramRoundTripper struct {
	base    http.RoundTripper
	program string
}

func (t accessProgramRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body == nil || !strings.Contains(req.URL.Path, "/responses") {
		return t.base.RoundTrip(req)
	}
	body, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}
	nb := injectAccessProgram(body, t.program)
	r := req.Clone(req.Context())
	r.Body = io.NopCloser(bytes.NewReader(nb))
	r.ContentLength = int64(len(nb))
	return t.base.RoundTrip(r)
}

// streamingProvider forces Complete through Stream (accumulating the result), so
// the Codex backend always receives a streaming Responses call.
type streamingProvider struct {
	llm.Provider
}

func (p streamingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Provider.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}
