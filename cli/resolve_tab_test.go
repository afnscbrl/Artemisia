package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artemisia/orchestrator"
	"github.com/afnscbrl/Norma/agentcore"
	"github.com/afnscbrl/Norma/llm"
	tea "github.com/charmbracelet/bubbletea"
)

func TestResolveTabListsAndRetriesBlockedIntent(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.RSIMode = "off"
	cfg.Sandbox = "off"

	h, err := newHarnessWithProvider(cfg, "resolve-test", false, callbacks{}, &fakeProvider{turns: [][]llm.StreamEvent{{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Seed a blocked orchestration state file so the run can be resumed.
	st := orchestrator.State{
		RunID:     "run-resolve",
		Goal:      "resolve test",
		Status:    orchestrator.StatusBlocked,
		MaxRounds: 3,
		Round:     1,
		Intents: []orchestrator.Intent{{
			ID:      "i-1",
			Summary: "probe /admin",
			Status:  orchestrator.StatusBlocked,
			Error:   "worker stopped: timeout",
		}},
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, "orchestration.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	o, err := orchestrator.New(orchestrator.Options{
		Provider:         &fakeProvider{turns: [][]llm.StreamEvent{{}}},
		Goal:             "resolve test",
		StateDir:         h.dir,
		Resume:           true,
		NewWorkerSession: func(orchestrator.Intent, string) (*agentcore.Session, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	h.attachOrchestrator(o)

	bridge := newTUIBridge()
	defer bridge.close()
	m := newTUIModel(h, bridge, "test", "", "")
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.snapshot()
	m.setTab(tabResolve)

	view := m.View()
	if !strings.Contains(view, "i-1") || !strings.Contains(view, "probe /admin") || !strings.Contains(view, "timeout") {
		t.Fatalf("resolve tab missing the blocked intent:\n%s", view)
	}
	if got := len(m.blockedIntents()); got != 1 {
		t.Fatalf("blocked intents = %d, want 1", got)
	}

	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")})
	if got := o.State().Intents[0].Status; got != orchestrator.StatusPending {
		t.Fatalf("retry status = %s, want pending", got)
	}
	m.snapshot()
	if got := len(m.blockedIntents()); got != 0 {
		t.Fatalf("blocked intents after retry = %d, want 0", got)
	}
}
