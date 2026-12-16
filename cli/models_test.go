package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func clearModelProviderEnv(t *testing.T) {
	t.Helper()
	t.Setenv("ARTEMISIA_LLM_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("OPENCODE_API_KEY", "")
	t.Setenv("FIREWORKS_API_KEY", "")
	t.Setenv("CODEX_HOME", t.TempDir())
}

func getModelsServer(t *testing.T, models []map[string]any, gotAuth *string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotAuth != nil {
			*gotAuth = r.Header.Get("Authorization")
		}
		if r.URL.Path != "/models" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": models})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestListModelChoicesOpenAICompatible(t *testing.T) {
	clearModelProviderEnv(t)
	var gotAuth string
	srv := getModelsServer(t, []map[string]any{
		{"id": "model-a", "name": "Model A", "type": "chat"},
		{"id": "model-b", "name": "Model B", "type": "chat"},
		{"id": "embed-1", "name": "Embedding", "type": "embedding"},
	}, &gotAuth)
	_, h := newTestTUI(t)
	defer h.Close()
	h.cfg.Provider = "openai"
	h.cfg.Model = "model-a"
	h.cfg.BaseURL = srv.URL
	h.cfg.APIKey = "test-key"

	choices, warnings, err := h.ListModelChoices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v", warnings)
	}
	if gotAuth != "Bearer test-key" {
		t.Fatalf("authorization = %q", gotAuth)
	}
	var ids []string
	for _, c := range choices {
		ids = append(ids, c.Model)
	}
	if strings.Join(ids, ",") != "model-a,model-b" {
		t.Fatalf("models = %v", ids)
	}
}

func TestListModelChoicesFireworksCatalog(t *testing.T) {
	clearModelProviderEnv(t)
	t.Setenv("FIREWORKS_API_KEY", "fw-key")
	var gotAuth, gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"accounts/fireworks/models/test-chat","object":"model","type":"model","display_name":"Test Chat"}]}`))
	}))
	defer srv.Close()
	_, h := newTestTUI(t)
	defer h.Close()
	h.cfg.Provider = "fireworks"
	h.cfg.Model = "accounts/fireworks/models/test-chat"
	h.cfg.BaseURL = srv.URL
	h.cfg.APIKey = ""

	choices, _, err := h.ListModelChoices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer fw-key" {
		t.Fatalf("authorization = %q", gotAuth)
	}
	if gotPath != "/v1/serverless/models" || gotQuery != "use_cases=coding" {
		t.Fatalf("catalog request = %s?%s", gotPath, gotQuery)
	}
	if len(choices) != 1 || choices[0].Model != "accounts/fireworks/models/test-chat" || choices[0].Name != "Test Chat" {
		t.Fatalf("choices = %+v", choices)
	}
}

func TestFireworksCatalogFallbackToGateway(t *testing.T) {
	clearModelProviderEnv(t)
	t.Setenv("FIREWORKS_API_KEY", "fw-key")
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/serverless/models":
			http.Error(w, `{"error":{"message":"temporarily unavailable"}}`, http.StatusServiceUnavailable)
		case "/v1/accounts/fireworks/models":
			_, _ = w.Write([]byte(`{"models":[{"name":"accounts/fireworks/models/gateway-chat","displayName":"Gateway Chat","kind":"HF_BASE_MODEL","supportsServerless":true},{"name":"accounts/fireworks/models/embed","displayName":"Embed","kind":"EMBEDDING_MODEL","supportsServerless":true}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	_, h := newTestTUI(t)
	defer h.Close()
	h.cfg.Provider = "fireworks"
	h.cfg.Model = "accounts/fireworks/models/gateway-chat"
	h.cfg.BaseURL = srv.URL
	h.cfg.APIKey = ""

	choices, _, err := h.ListModelChoices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(choices) != 1 || choices[0].Model != "accounts/fireworks/models/gateway-chat" || choices[0].Name != "Gateway Chat" {
		t.Fatalf("choices = %+v paths=%v", choices, paths)
	}
}

func TestParseModelListOpenCodeShape(t *testing.T) {
	raw := []byte(`{"object":"list","data":[{"id":"deepseek-v4.1-flash","name":"DeepSeek V4.1 Flash 1214","type":"chat"},{"id":"embed-1","name":"Embed","type":"embedding"}]}`)
	models, err := parseModelList(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(models) != 1 || models[0].ID != "deepseek-v4.1-flash" || models[0].Name != "DeepSeek V4.1 Flash 1214" {
		t.Fatalf("models = %+v", models)
	}
}

func TestTUIModelsCommandSelectsModel(t *testing.T) {
	clearModelProviderEnv(t)
	srv := getModelsServer(t, []map[string]any{
		{"id": "model-a", "name": "Model A", "type": "chat"},
		{"id": "model-b", "name": "Model B", "type": "chat"},
	}, nil)
	t.Setenv("OPENAI_API_KEY", "test-key")
	m, h := newTestTUI(t)
	defer h.Close()
	h.cfg.Provider = "openai"
	h.cfg.Model = "model-a"
	h.cfg.BaseURL = srv.URL
	h.cfg.APIKey = ""

	cmd := m.command("/models")
	if cmd == nil {
		t.Fatal("/models returned no command")
	}
	msg := cmd()
	m.Update(msg)
	if m.modal == nil || m.modal.Kind != modalModels {
		t.Fatalf("models modal not opened: %+v", m.modal)
	}
	if len(m.modal.ModelChoices) != 2 || m.modal.ModelChoices[0].Model != "model-a" {
		t.Fatalf("choices = %+v", m.modal.ModelChoices)
	}
	view := m.View()
	if !strings.Contains(view, "model-b") || !strings.Contains(view, "Model B") {
		t.Fatalf("models modal missing entries:\n%s", view)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal != nil {
		t.Fatal("models modal did not close after selection")
	}
	if h.cfg.Model != "model-b" {
		t.Fatalf("model = %q, want model-b", h.cfg.Model)
	}
}

func TestTUIModelsCommandFilterAndProfileSwitch(t *testing.T) {
	clearModelProviderEnv(t)
	srvA := getModelsServer(t, []map[string]any{{"id": "model-a", "type": "chat"}}, nil)
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"alt-model","type":"chat"}]}`))
	}))
	defer srvB.Close()
	t.Setenv("OPENAI_API_KEY", "key-a")
	m, h := newTestTUI(t)
	defer h.Close()
	h.cfg.Provider = "openai"
	h.cfg.Model = "model-a"
	h.cfg.BaseURL = srvA.URL
	h.cfg.APIKey = ""
	h.cfg.Providers = map[string]ProviderProfile{
		"alt": {Provider: "openai", Model: "alt-model", BaseURL: srvB.URL, APIKey: "key-b"},
	}
	cmd := m.command("/models alt-model")
	msg := cmd()
	choices, ok := msg.(tuiModelsMsg)
	if !ok {
		t.Fatalf("msg = %T", msg)
	}
	if len(choices.Choices) != 2 {
		t.Fatalf("fetched choices = %+v", choices.Choices)
	}
	m.Update(msg)
	if m.modal == nil || m.modal.Kind != modalModels || len(m.modal.ModelChoices) != 1 || m.modal.ModelChoices[0].Model != "alt-model" {
		t.Fatalf("filtered modal = %+v", m.modal)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal != nil {
		t.Fatal("modal did not close")
	}
	if h.cfg.Model != "alt-model" || h.cfg.BaseURL != srvB.URL || h.cfg.APIKey != "key-b" {
		t.Fatalf("profile not applied: provider=%q model=%q base=%q key=%q", h.cfg.Provider, h.cfg.Model, h.cfg.BaseURL, h.cfg.APIKey)
	}
}
