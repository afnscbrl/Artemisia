package cli

import (
	"context"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/afnscbrl/Norma/llm"
)

type recProvider struct {
	name      string
	completed string
}

func (p *recProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func (p *recProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.completed = p.name
	return llm.Message{}, "end_turn", llm.Usage{}, nil
}

func TestSwitchableProviderSwap(t *testing.T) {
	a := &recProvider{name: "a"}
	b := &recProvider{name: "b"}
	sp := newSwitchableProvider(a, "a")
	if _, _, _, err := sp.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if a.completed != "a" {
		t.Fatalf("initial provider not used: %q", a.completed)
	}
	sp.Swap(b, "b")
	if _, _, _, err := sp.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if b.completed != "b" {
		t.Fatalf("swapped provider not used: %q", b.completed)
	}
	if sp.Label() != "b" {
		t.Fatalf("label = %q", sp.Label())
	}
}

func TestApplyProviderFlagFireworksResetsStaleConfig(t *testing.T) {
	t.Setenv("FIREWORKS_API_KEY", "fw-key")
	cfg := Config{
		Provider: "openai",
		Model:    "deepseek-v4.1-flash",
		BaseURL:  "https://opencode.ai/inference/go/v1",
		APIKey:   "opencode-key",
	}
	applyProviderFlag(&cfg, "fireworks", false, false, false)
	if cfg.Provider != "fireworks" {
		t.Fatalf("provider = %q", cfg.Provider)
	}
	if cfg.Model != "" {
		t.Fatalf("stale model kept: %q", cfg.Model)
	}
	if cfg.BaseURL != "" {
		t.Fatalf("stale base URL kept: %q", cfg.BaseURL)
	}
	if cfg.APIKey != "fw-key" {
		t.Fatalf("api key = %q, want FIREWORKS_API_KEY", cfg.APIKey)
	}
	provider, base, key := resolveProviderAuth(cfg)
	if provider != "openai" || base != fireworksBaseURL || key != "fw-key" {
		t.Fatalf("resolved provider=%q base=%q key=%q", provider, base, key)
	}
}

func TestApplyProviderFlagLeavesExplicitValues(t *testing.T) {
	t.Setenv("FIREWORKS_API_KEY", "fw-key")
	cfg := Config{Provider: "openai", Model: "old", BaseURL: "https://opencode.ai/inference/go/v1", APIKey: "old-key"}
	applyProviderFlag(&cfg, "fireworks", true, true, true)
	if cfg.Model != "old" || cfg.BaseURL != "https://opencode.ai/inference/go/v1" || cfg.APIKey != "old-key" {
		t.Fatalf("explicit values were reset: %+v", cfg)
	}
}

func TestResolveProviderAuthFireworks(t *testing.T) {
	t.Setenv("FIREWORKS_API_KEY", "fw-env-key")
	cfg := defaultConfig()
	cfg.Provider = "fireworks"
	cfg.Model = "accounts/fireworks/models/test"
	provider, base, key := resolveProviderAuth(cfg)
	if provider != "openai" || base != fireworksBaseURL || key != "fw-env-key" {
		t.Fatalf("provider=%q base=%q key=%q", provider, base, key)
	}

	cfg.Provider = "openai"
	cfg.BaseURL = fireworksBaseURL
	cfg.APIKey = "explicit-key"
	provider, base, key = resolveProviderAuth(cfg)
	if provider != "openai" || base != fireworksBaseURL || key != "explicit-key" {
		t.Fatalf("explicit key: provider=%q base=%q key=%q", provider, base, key)
	}
}

func TestBuildProviderFireworksSendsBearerKey(t *testing.T) {
	t.Setenv("FIREWORKS_API_KEY", "fw-test-key")
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer srv.Close()

	cfg := defaultConfig()
	cfg.Provider = "fireworks"
	cfg.Model = "accounts/fireworks/models/test"
	cfg.BaseURL = srv.URL
	prov, err := buildProvider(cfg, "sess")
	if err != nil {
		t.Fatal(err)
	}
	msg, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}})
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer fw-test-key" {
		t.Fatalf("authorization = %q", gotAuth)
	}
	if !strings.HasSuffix(gotPath, "/chat/completions") {
		t.Fatalf("path = %q", gotPath)
	}
	if len(msg.Content) == 0 {
		t.Fatalf("empty response: %+v", msg)
	}
}

func TestApplyEnvFireworksAPIKey(t *testing.T) {
	t.Setenv("ARTEMISIA_LLM_API_KEY", "")
	t.Setenv("FIREWORKS_API_KEY", "fw-env-key")
	cfg := defaultConfig()
	cfg.Provider = "fireworks"
	applyEnv(&cfg)
	if cfg.APIKey != "fw-env-key" {
		t.Fatalf("api key = %q", cfg.APIKey)
	}
}

func TestProviderProfilesBuiltins(t *testing.T) {
	c := defaultConfig()
	profiles := c.providerProfiles()
	if p, ok := profiles["opencode"]; !ok || p.Provider != "openai" || !strings.Contains(p.BaseURL, "opencode.ai") {
		t.Fatalf("opencode profile = %+v (ok=%v)", p, ok)
	}
	if p, ok := profiles["codex"]; !ok || p.Provider != "codex" {
		t.Fatalf("codex profile = %+v (ok=%v)", p, ok)
	}
	if p, ok := profiles["fireworks"]; !ok || p.Provider != "fireworks" || p.BaseURL != fireworksBaseURL || p.Model == "" {
		t.Fatalf("fireworks profile = %+v (ok=%v)", p, ok)
	}
}

func TestSetProviderProfileFireworks(t *testing.T) {
	t.Setenv("FIREWORKS_API_KEY", "fw-key")
	_, h := newTestTUI(t)
	defer h.Close()
	if err := h.SetProviderProfile("fireworks"); err != nil {
		t.Fatalf("SetProviderProfile(fireworks): %v", err)
	}
	if h.cfg.Provider != "fireworks" || h.cfg.BaseURL != fireworksBaseURL || !strings.HasPrefix(h.cfg.Model, "accounts/fireworks/models/") {
		t.Fatalf("fireworks profile not applied: provider=%q model=%q base=%q", h.cfg.Provider, h.cfg.Model, h.cfg.BaseURL)
	}
	if h.cfg.APIKey != "fw-key" {
		t.Fatalf("api key = %q", h.cfg.APIKey)
	}
}

func TestSetModelAndProviderProfile(t *testing.T) {
	_, h := newTestTUI(t)
	defer h.Close()

	if err := h.SetModel("some-model"); err != nil {
		t.Fatalf("SetModel: %v", err)
	}
	if h.cfg.Model != "some-model" {
		t.Fatalf("model = %q", h.cfg.Model)
	}

	if err := h.SetProviderProfile("opencode"); err != nil {
		t.Fatalf("SetProviderProfile(opencode): %v", err)
	}
	if h.cfg.Provider != "openai" || !strings.Contains(h.cfg.BaseURL, "opencode.ai") {
		t.Fatalf("after switch: provider=%q base=%q", h.cfg.Provider, h.cfg.BaseURL)
	}
	if err := h.SetProviderProfile("does-not-exist"); err == nil {
		t.Fatal("unknown provider should fail")
	}
}

func TestTUIProviderCommands(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	m.command("/provider")
	foundOpenCode, foundCodex, foundFireworks := false, false, false
	for _, line := range m.chat {
		if strings.Contains(line.Text, "opencode") {
			foundOpenCode = true
		}
		if strings.Contains(line.Text, "codex") {
			foundCodex = true
		}
		if strings.Contains(line.Text, "fireworks") {
			foundFireworks = true
		}
	}
	if !foundOpenCode || !foundCodex || !foundFireworks {
		t.Fatalf("/provider did not list built-ins: %+v", m.chat)
	}

	m.command("/model some-model")
	if h.cfg.Model != "some-model" {
		t.Fatalf("model = %q", h.cfg.Model)
	}
}

type tempProvider struct {
	completeTemp *float64
	streamTemp   *float64
}

func (p *tempProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.streamTemp = req.Temperature
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *tempProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.completeTemp = req.Temperature
	return llm.Message{}, "end_turn", llm.Usage{}, nil
}

func TestOmitsTemperatureProviders(t *testing.T) {
	for _, name := range []string{"openai", "openai-responses", "codex", "OpenAI"} {
		if !omitsTemperature(name) {
			t.Errorf("omitsTemperature(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"anthropic", "", "custom"} {
		if omitsTemperature(name) {
			t.Errorf("omitsTemperature(%q) = true, want false", name)
		}
	}
}

func TestNoTemperatureProviderStripsField(t *testing.T) {
	temp := 0.0
	inner := &tempProvider{}
	p := &noTemperatureProvider{inner: inner}
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Temperature: &temp}); err != nil {
		t.Fatal(err)
	}
	if inner.completeTemp != nil {
		t.Fatalf("Complete forwarded temperature %v", *inner.completeTemp)
	}
	for range p.Stream(context.Background(), llm.CompletionRequest{Temperature: &temp}) {
	}
	if inner.streamTemp != nil {
		t.Fatalf("Stream forwarded temperature %v", *inner.streamTemp)
	}
}

type usageProvider struct{}

func (p *usageProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		events := []llm.StreamEvent{
			{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 100, CacheReadTokens: 80}},
			{Type: llm.SEMessageDelta, Usage: llm.Usage{InputTokens: 100, CacheReadTokens: 80, OutputTokens: 30}},
			{Type: llm.SEMessageStop},
		}
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *usageProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 5}, nil
}

func TestSwitchableProviderTracksTotalUsage(t *testing.T) {
	sp := newSwitchableProvider(&usageProvider{}, "usage")
	for range sp.Stream(context.Background(), llm.CompletionRequest{}) {
	}
	if got := sp.Usage(); got.InputTokens != 100 || got.OutputTokens != 30 || got.CacheReadTokens != 80 {
		t.Fatalf("stream usage = %+v", got)
	}
	if _, _, _, err := sp.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if got := sp.Usage(); got.InputTokens != 110 || got.OutputTokens != 35 || got.CacheReadTokens != 80 {
		t.Fatalf("combined usage = %+v", got)
	}
}

func TestTUIHeaderShowsTotalTokens(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	h.swapper.addUsage(llm.Usage{InputTokens: 100, OutputTokens: 23, CacheReadTokens: 80})
	header := m.renderHeader()
	if !strings.Contains(header, "tokens 123") {
		t.Fatalf("header missing total tokens: %q", header)
	}
}
