package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afnscbrl/Norma/llm"
)

func TestRSIRuntimeHashesScopeAndSession(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.Sandbox = "off"
	cfg.RSIMode = "inject"
	cfg.RSIStore = filepath.Join(dir, "lessons.jsonl")
	cfg.RSIScope = "Acme Corp / client-42"

	h, err := newHarnessWithProvider(cfg, "acme-session-42", false, callbacks{}, &fakeProvider{turns: [][]llm.StreamEvent{{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if strings.Contains(strings.ToLower(h.rsi.Scope()), "acme") || strings.Contains(h.rsi.Scope(), "42") {
		t.Fatalf("raw scope exposed: %q", h.rsi.Scope())
	}
	if strings.Contains(strings.ToLower(h.rsi.session), "acme") || strings.Contains(h.rsi.session, "42") {
		t.Fatalf("raw session exposed: %q", h.rsi.session)
	}
	h.rsi.RecordFinding(Finding{
		ID:        "acme-user-42",
		Title:     "IDOR for Acme Corp user john.doe at https://acme.example/users/42",
		VulnClass: "Acme Corp IDOR",
		Status:    "confirmed",
	})
	raw, err := os.ReadFile(cfg.RSIStore)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"Acme", "acme", "john", "client-42", "user-42", "acme.example"} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("RSI log leaked %q:\n%s", bad, raw)
		}
	}
}
