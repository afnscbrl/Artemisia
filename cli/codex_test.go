package cli

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func fakeJWT(t *testing.T, payload map[string]any) string {
	t.Helper()
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return h + "." + base64.RawURLEncoding.EncodeToString(b) + ".sig"
}

type stubRT struct {
	fn func(*http.Request) (*http.Response, error)
}

func (s stubRT) RoundTrip(r *http.Request) (*http.Response, error) { return s.fn(r) }

func okResponse() *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}
}

func TestResolveCodexModelDaybreak(t *testing.T) {
	cases := []struct {
		model, program, wantModel, wantProgram string
	}{
		{"gpt-6-sol", "", "gpt-6-sol", ""},
		{"gpt-6-sol-daybreak", "", "gpt-6-sol", "daybreak_blue"},
		{"gpt-6-sol-daybreak-red", "", "gpt-6-sol", "daybreak_red"},
		{"gpt-6-sol-daybreak", "standard", "gpt-6-sol", "standard"},
		{"gpt-6-sol", "daybreak_red", "gpt-6-sol", "daybreak_red"},
	}
	for _, c := range cases {
		m, p := resolveCodexModel(c.model, c.program)
		if m != c.wantModel || p != c.wantProgram {
			t.Fatalf("resolve(%q,%q)=(%q,%q), want (%q,%q)", c.model, c.program, m, p, c.wantModel, c.wantProgram)
		}
	}
}

func TestNormalizeCyberProgram(t *testing.T) {
	for in, want := range map[string]string{
		"":              "",
		"off":           "",
		"blue":          "daybreak_blue",
		"daybreak":      "daybreak_blue",
		"daybreak_blue": "daybreak_blue",
		"red":           "daybreak_red",
		"daybreak_red":  "daybreak_red",
		"standard":      "standard",
	} {
		if got := normalizeCyberProgram(in); got != want {
			t.Fatalf("normalize(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestInjectAccessProgram(t *testing.T) {
	out := injectAccessProgram([]byte(`{"model":"gpt-6-sol"}`), "daybreak_blue")
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	ap, _ := m["access_programs"].(map[string]any)
	if ap["cyber"] != "daybreak_blue" {
		t.Fatalf("access_programs = %v", m["access_programs"])
	}
	// No program means no change.
	if body := injectAccessProgram([]byte(`{"a":1}`), ""); string(body) != `{"a":1}` {
		t.Fatalf("unexpected change: %s", body)
	}
}

func TestJWTClaims(t *testing.T) {
	tok := fakeJWT(t, map[string]any{
		"exp":                            float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth":    map[string]any{"chatgpt_account_id": "acct-1"},
		"https://api.openai.com/profile": map[string]any{"email": "a@b.c"},
	})
	if got := jwtClaim(tok, "https://api.openai.com/auth", "chatgpt_account_id"); got != "acct-1" {
		t.Fatalf("account claim = %q", got)
	}
	if got := jwtClaim(tok, "https://api.openai.com/profile", "email"); got != "a@b.c" {
		t.Fatalf("email claim = %q", got)
	}
	if exp := jwtExpiry(tok); exp.Before(time.Now()) {
		t.Fatalf("expiry = %v", exp)
	}
}

func TestCodexRoundTripperHeadersAndProgram(t *testing.T) {
	tok := fakeJWT(t, map[string]any{
		"exp":                         float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct-1"},
	})
	a := &codexAuth{tokens: codexTokens{AccessToken: tok}, client: http.DefaultClient}

	var gotAuth, gotAccount, gotOrigin, gotBeta, gotSess, gotBody string
	tr := &codexRoundTripper{
		base: stubRT{fn: func(r *http.Request) (*http.Response, error) {
			gotAuth = r.Header.Get("Authorization")
			gotAccount = r.Header.Get("chatgpt-account-id")
			gotOrigin = r.Header.Get("originator")
			gotBeta = r.Header.Get("OpenAI-Beta")
			gotSess = r.Header.Get("session_id")
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			return okResponse(), nil
		}},
		auth: a, program: "daybreak_blue", session: "sess-1",
	}
	req, _ := http.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", strings.NewReader(`{"model":"gpt-6-sol"}`))
	if _, err := tr.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer "+tok {
		t.Fatalf("authorization = %q", gotAuth)
	}
	if gotAccount != "acct-1" {
		t.Fatalf("account header = %q", gotAccount)
	}
	if gotOrigin != "codex_cli_rs" || gotBeta != "responses=experimental" || gotSess != "sess-1" {
		t.Fatalf("headers origin=%q beta=%q session=%q", gotOrigin, gotBeta, gotSess)
	}
	if !strings.Contains(gotBody, `"access_programs"`) || !strings.Contains(gotBody, "daybreak_blue") {
		t.Fatalf("body missing Daybreak: %s", gotBody)
	}
}

func TestAccessProgramRoundTripper(t *testing.T) {
	var body string
	rt := accessProgramRoundTripper{
		base: stubRT{fn: func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			body = string(b)
			return okResponse(), nil
		}},
		program: "daybreak_red",
	}
	req, _ := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/responses", strings.NewReader(`{"model":"gpt-6-sol"}`))
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "daybreak_red") {
		t.Fatalf("responses body missing program: %s", body)
	}

	// Non-Responses endpoints are untouched.
	body = ""
	req2, _ := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/chat/completions", strings.NewReader(`{"model":"x"}`))
	if _, err := rt.RoundTrip(req2); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, "access_programs") {
		t.Fatalf("chat completions body was modified: %s", body)
	}
}
