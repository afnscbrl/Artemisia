package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/afnscbrl/Artemisia/orchestrator"
	"github.com/afnscbrl/Norma/harness"
	"github.com/afnscbrl/Norma/llm"
	"github.com/afnscbrl/Norma/permission"
	tea "github.com/charmbracelet/bubbletea"
)

func newTestTUI(t *testing.T) (*tuiModel, *app) {
	t.Helper()
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.RSIMode = "off"
	cfg.Sandbox = "off"
	cfg.Scope = nil
	prov := &fakeProvider{turns: [][]llm.StreamEvent{{}}}
	h, err := newHarnessWithProvider(cfg, "tui-test", false, callbacks{}, prov)
	if err != nil {
		t.Fatal(err)
	}
	bridge := newTUIBridge()
	m := newTUIModel(h, bridge, "test", "", "")
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	return m, h
}

// guardKeyIndex returns the row index for a guardrail key (the tab groups rows
// into sections, so tests locate by key rather than a fixed position).
func guardKeyIndex(m *tuiModel, key string) int {
	for i, row := range m.guardrailRows() {
		if row.key == key {
			return i
		}
	}
	return -1
}

func TestTUIRendersTabsAndFindings(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	view := m.View()
	for _, want := range []string{"ARTEMISIA", "Chat", "Agents", "Graph", "Findings", "RSI", "Guardrails", "Activity"} {
		if !strings.Contains(view, want) {
			t.Fatalf("view missing %q:\n%s", want, view)
		}
	}

	if _, err := h.findings.add(Finding{Title: "Test IDOR", Severity: "high", Status: "confirmed", Endpoint: "/api/users/2"}); err != nil {
		t.Fatal(err)
	}
	m.snapshot()
	m.setTab(tabFindings)
	view = m.View()
	if !strings.Contains(view, "Test IDOR") || !strings.Contains(view, "HIGH") {
		t.Fatalf("findings view missing row:\n%s", view)
	}

	m.setTab(tabGuardrails)
	view = m.View()
	if !strings.Contains(view, "Guardrails") || !strings.Contains(view, "sandbox") || !strings.Contains(view, "scope") {
		t.Fatalf("guardrails view incomplete:\n%s", view)
	}
}

func TestTUIRendersChatStream(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	m.Update(tuiAgentEvent{Ev: harness.Event{Kind: harness.KindText, Text: "source-first hello"}})
	m.setTab(tabChat)
	if view := m.View(); !strings.Contains(view, "source-first hello") {
		t.Fatalf("chat view missing stream:\n%s", view)
	}
}

func TestTUIPermissionModal(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	resp := make(chan permission.Decision, 1)
	m.Update(tuiPermissionReq{Name: "Bash", Input: json.RawMessage(`{"command":"ls"}`), Resp: resp})
	if m.modal == nil {
		t.Fatal("permission modal not shown")
	}
	if view := m.View(); !strings.Contains(view, "Tool approval") || !strings.Contains(view, "Bash") {
		t.Fatalf("permission modal view:\n%s", view)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	select {
	case d := <-resp:
		if d.Behavior != permission.Allow {
			t.Fatalf("decision = %+v", d)
		}
	default:
		t.Fatal("permission decision not delivered")
	}
	if m.modal != nil {
		t.Fatal("modal did not close")
	}
}

func TestTUIGuardrailsEditing(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	m.setTab(tabGuardrails)

	// "offline": Enter toggles it.
	m.guardCursor = guardKeyIndex(m, "offline")
	if m.guardCursor < 0 {
		t.Fatal("offline row missing")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !h.policy.OfflineMode() {
		t.Fatal("offline was not enabled")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if h.policy.OfflineMode() {
		t.Fatal("offline was not disabled")
	}

	// "allow secrets": Enter toggles it.
	m.guardCursor = guardKeyIndex(m, "secrets")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !h.policy.SecretsAllowed() {
		t.Fatal("allow-secrets was not enabled")
	}

	// "scope": Enter opens the editor and applies on Enter.
	m.guardCursor = guardKeyIndex(m, "scope")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal == nil || m.modal.Kind != modalGuardEdit {
		t.Fatalf("scope editor did not open: %+v", m.modal)
	}
	m.modal.Editor.SetValue("app.example.com, 10.0.0.0/8")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal != nil {
		t.Fatal("scope editor did not close")
	}
	if len(h.cfg.Scope) != 2 {
		t.Fatalf("scope = %v, want two entries", h.cfg.Scope)
	}
	if !h.policy.AllowHost("app.example.com") || !h.policy.AllowHost("10.1.2.3") {
		t.Fatal("edited scope was not applied to the live policy")
	}

	if view := m.View(); !strings.Contains(view, "app.example.com") {
		t.Fatalf("guardrails view missing edited scope:\n%s", view)
	}
}

func TestTUIShowsAgentsFromOrchestration(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	m.hasOrch = true
	m.orch = orchestrator.State{
		Goal: "test goal", Status: "running", Round: 1, MaxRounds: 3,
		Intents: []orchestrator.Intent{{
			ID: "i-1-1", Summary: "Check IDOR", Status: "done", Result: "ok",
			FindingIDs: []string{"f1"}, CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}},
	}
	m.setTab(tabAgents)
	view := m.View()
	for _, want := range []string{"test goal", "Check IDOR", "done"} {
		if !strings.Contains(view, want) {
			t.Fatalf("agents view missing %q:\n%s", want, view)
		}
	}
	m.setTab(tabGraph)
	view = m.View()
	for _, want := range []string{"GOAL", "Check IDOR"} {
		if !strings.Contains(view, want) {
			t.Fatalf("graph view missing %q:\n%s", want, view)
		}
	}
}

func TestTUIGraphExpandsResultsAndFacts(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 200})
	resultMarker := "RESULT_MARKER"
	factMarker := "FACT_MARKER"
	m.hasOrch = true
	m.orch = orchestrator.State{
		Goal: "graph goal", Status: "running", Round: 1, MaxRounds: 2,
		Intents: []orchestrator.Intent{{
			ID: "i-1-1", Summary: "Check IDOR", Status: "done",
			Result:    strings.Repeat("resultado ", 30) + resultMarker,
			CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}},
		Facts: []string{strings.Repeat("fato ", 30) + factMarker},
	}
	m.setTab(tabGraph)
	view := m.View()
	if strings.Contains(view, resultMarker) || strings.Contains(view, factMarker) {
		t.Fatalf("collapsed graph already expanded:\n%s", view)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")})
	view = m.View()
	if !m.graphResultsExpanded || !strings.Contains(view, resultMarker) {
		t.Fatalf("results did not expand:\n%s", view)
	}
	if strings.Contains(view, factMarker) {
		t.Fatalf("facts expanded with results:\n%s", view)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("f")})
	view = m.View()
	if !m.graphFactsExpanded || !strings.Contains(view, factMarker) {
		t.Fatalf("facts did not expand:\n%s", view)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("e")})
	view = m.View()
	if m.graphResultsExpanded || m.graphFactsExpanded {
		t.Fatal("e did not collapse both sections")
	}
	if strings.Contains(view, resultMarker) || strings.Contains(view, factMarker) {
		t.Fatalf("graph still expanded after e:\n%s", view)
	}
}
