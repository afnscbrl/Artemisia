package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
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

func TestTUIGraphOpensSpecificIntentAndFact(t *testing.T) {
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
			Rationale: "authorization hypothesis",
			Result:    strings.Repeat("resultado ", 30) + resultMarker,
			CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}},
		Facts: []string{strings.Repeat("fato ", 30) + factMarker},
	}
	m.findings = []Finding{{ID: "f-1", IntentID: "i-1-1", Title: "nested finding title", Severity: "high"}}
	m.setTab(tabGraph)
	view := m.View()
	if !strings.Contains(view, "GOAL") || !strings.Contains(view, "Check IDOR") {
		t.Fatalf("graph missing goal/intent:\n%s", view)
	}
	if strings.Contains(view, factMarker) || strings.Contains(view, resultMarker) || strings.Contains(view, "nested finding title") {
		t.Fatalf("expanded goal should show intents/facts only, not each intent's content:\n%s", view)
	}

	// Enter opens the selected intent.
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal == nil || m.modal.Kind != modalGraphDetail {
		t.Fatalf("intent detail modal not opened: %+v", m.modal)
	}
	if !strings.Contains(m.modal.Title, "i-1-1") || !strings.Contains(m.modal.GraphBody, resultMarker) || !strings.Contains(m.modal.GraphBody, "authorization hypothesis") {
		t.Fatalf("intent detail incomplete: title=%q body=%q", m.modal.Title, m.modal.GraphBody)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.modal != nil {
		t.Fatal("esc did not close intent detail")
	}

	// Down selects the fact; Enter opens its full text.
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal == nil || m.modal.Kind != modalGraphDetail || !strings.Contains(m.modal.GraphBody, factMarker) {
		t.Fatalf("fact detail not opened: %+v", m.modal)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// g collapses the Goal segment only; Facts remain visible and selectable.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("g")})
	view = m.View()
	if !m.graphGoalCollapsed || strings.Contains(view, "Check IDOR") || !strings.Contains(view, "Facts") || !strings.Contains(view, "[collapsed]") {
		t.Fatalf("goal did not collapse while keeping Facts:\n%s", view)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal == nil || m.modal.Kind != modalGraphDetail || !strings.Contains(m.modal.GraphBody, factMarker) {
		t.Fatalf("fact was not selectable while Goal collapsed: %+v", m.modal)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("g")})
	view = m.View()
	if m.graphGoalCollapsed || !strings.Contains(view, "Check IDOR") || !strings.Contains(view, "Facts") || !strings.Contains(view, "[expanded]") {
		t.Fatalf("goal did not expand:\n%s", view)
	}
}

func TestTUIGraphScrollingRevealsSelectionAndScrollbar(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 12})
	m.hasOrch = true
	intents := make([]orchestrator.Intent, 0, 25)
	for i := 0; i < 25; i++ {
		intents = append(intents, orchestrator.Intent{
			ID: fmt.Sprintf("i-%02d", i), Summary: fmt.Sprintf("Intent %02d", i), Status: "pending",
		})
	}
	m.orch = orchestrator.State{Goal: "big graph goal", Status: "running", Intents: intents}
	m.setTab(tabGraph)
	for i := 0; i < 24; i++ {
		m.Update(tea.KeyMsg{Type: tea.KeyDown})
	}
	view := m.View()
	if !strings.Contains(view, "Intent 24") {
		t.Fatalf("selected row below the fold was not revealed:\n%s", view)
	}
	if m.viewport.YOffset == 0 {
		t.Fatal("graph selection did not scroll the viewport")
	}
	if !strings.Contains(view, "█") && !strings.Contains(view, "│") {
		t.Fatalf("scrollbar not rendered:\n%s", view)
	}

	m.viewport.GotoTop()
	m.graphReveal = false
	m.refreshViewport()
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlD})
	if m.viewport.YOffset == 0 {
		t.Fatal("ctrl+d did not scroll the graph viewport")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
	m.viewport.GotoTop()
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlD})
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
	m.Update(tea.KeyMsg{Type: tea.KeyHome})
	if m.viewport.YOffset != 0 {
		t.Fatalf("home did not return to top: offset=%d", m.viewport.YOffset)
	}
}

func TestTUIFindingsScrollingRevealsSelectionAndScrollbar(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 12})
	for i := 0; i < 25; i++ {
		if _, err := h.findings.add(Finding{
			Title: fmt.Sprintf("Finding %02d", i), Severity: "low", Status: "pending",
		}); err != nil {
			t.Fatal(err)
		}
	}
	m.snapshot()
	m.setTab(tabFindings)
	for i := 0; i < 24; i++ {
		m.Update(tea.KeyMsg{Type: tea.KeyDown})
	}
	view := m.View()
	if !strings.Contains(view, "Finding 24") {
		t.Fatalf("selected finding below the fold was not revealed:\n%s", view)
	}
	if m.viewport.YOffset == 0 {
		t.Fatal("finding selection did not scroll the viewport")
	}
	if !strings.Contains(view, "█") && !strings.Contains(view, "│") {
		t.Fatalf("scrollbar not rendered:\n%s", view)
	}

	m.viewport.GotoTop()
	m.Update(tea.KeyMsg{Type: tea.KeyCtrlD})
	if m.viewport.YOffset == 0 {
		t.Fatal("ctrl+d did not scroll the findings viewport")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyHome})
	if m.viewport.YOffset != 0 {
		t.Fatalf("home did not return to top: offset=%d", m.viewport.YOffset)
	}
}

func TestTUIFindingDetailsPopupAndScroll(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	if _, err := h.findings.add(Finding{
		ID:          "f-detail",
		Title:       "Detailed IDOR",
		Severity:    "high",
		Status:      "confirmed",
		Confidence:  "high",
		VulnClass:   "idor",
		CWE:         "CWE-639",
		Asset:       "app.test",
		Endpoint:    "/api/users/2",
		File:        "internal/users.go",
		Line:        42,
		Description: "A cross-tenant object reference allows reading another tenant's user.",
		Impact:      "Sensitive user data disclosure.",
		Evidence:    "Response contains the other tenant's user record.",
		Request:     "GET /api/users/2",
		Response:    "200 OK with another tenant's data",
		Remediation: "Enforce tenant scope on object lookup.",
		References:  []string{"https://example.test/idor"},
	}); err != nil {
		t.Fatal(err)
	}
	m.snapshot()
	m.setTab(tabFindings)
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal == nil || m.modal.Kind != modalFindingDetail {
		t.Fatalf("finding popup not opened: %+v", m.modal)
	}
	view := m.View()
	for _, want := range []string{"Detailed IDOR", "CWE-639", "Description", "Evidence", "Request"} {
		if !strings.Contains(view, want) {
			t.Fatalf("finding popup missing %q:\n%s", want, view)
		}
	}
	before := m.modal.modalScroll
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if m.modal == nil || m.modal.modalScroll <= before {
		t.Fatalf("popup did not scroll: before=%d after=%+v", before, m.modal)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyPgDown})
	view = m.View()
	if !strings.Contains(view, "Remediation") {
		t.Fatalf("scroll did not reach remediation:\n%s", view)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.modal != nil {
		t.Fatal("esc did not close the finding popup")
	}
}

func TestTUIPauseAndResumeSessionByID(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	// Persist a transcript so the session can be resumed.
	for _, err := range h.sess.Prompt(context.Background(), "seed") {
		if err != nil {
			t.Fatal(err)
		}
	}
	id := h.sessionID
	m.command("/pause")
	view := strings.Join([]string{m.chat[len(m.chat)-1].Text}, "")
	if !strings.Contains(view, "idle") || !strings.Contains(view, id) {
		t.Fatalf("pause message missing session id: %q", view)
	}
	m.command("/resume " + id)
	if m.app == nil || m.app.sessionID != id {
		t.Fatalf("resume did not load session %s", id)
	}
	if m.app == h {
		t.Fatal("resume kept the old harness")
	}
	_ = m.app.Close()
}

func TestTUICodeReadCoverageTab(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	path := filepath.Join(h.cfg.WorkingDir, "a.go")
	writeCoverageFile(t, path, 10)
	h.coverage = newCoverageStoreWithStore(h.cfg.WorkingDir, "")
	h.coverage.RecordRead(path, 1, 5)

	// Tested locations come from findings, endpoint handlers and input flows.
	if _, err := h.findings.add(Finding{Title: "IDOR", Severity: "high", File: "a.go", Line: 4}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.surface.addEndpoint(Endpoint{Method: "GET", Path: "/a", File: "a.go", Line: 4}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.surface.addInput(Input{
		Name: "id", Direction: "direct", File: "a.go", Line: 7,
		SinkFile: "a.go", SinkLine: 9,
		Flow: []FlowStep{{File: "a.go", Line: 6}},
	}); err != nil {
		t.Fatal(err)
	}

	m.setTab(tabCodeRead)
	view := m.View()
	for _, want := range []string{"Code read & test coverage", "TOTAL", "read 100.0% (1/1 files)", "tested 100.0% (1/1 files)", "excluded", "TESTED%", "a.go", "By folder", "By file"} {
		if !strings.Contains(view, want) {
			t.Fatalf("code read tab missing %q:\n%s", want, view)
		}
	}
}

func TestTUIAutoInputCommandShowsInputFocusModal(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	m.autoApprove = false
	m.app.cfg.Permission = "default"
	m.command("/auto-input")
	if m.modal == nil {
		t.Fatal("expected the auto-approval confirmation modal")
	}
	if !m.modal.InputFocus {
		t.Fatalf("modal did not preserve input-focused mode: %+v", m.modal)
	}
	if !strings.Contains(strings.ToLower(m.modal.Goal), "input") {
		t.Fatalf("default input-focused goal missing: %q", m.modal.Goal)
	}
}

func TestTUIFindingDetailCopyHotkey(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	if _, err := h.findings.add(Finding{
		ID:              "f-copy",
		Title:           "Copyable finding",
		Severity:        "critical",
		Status:          "confirmed",
		Confidence:      "high",
		VulnClass:       "idor",
		CWE:             "CWE-639",
		ProofBasis:      "executed",
		SecondRole:      true,
		EvidenceRef:     "http/123.exchange.txt",
		Asset:           "app.test",
		Endpoint:        "/api/invoices/9",
		File:            "internal/invoices.go",
		Line:            42,
		Description:     "Cross-tenant invoice read.",
		Impact:          "Sensitive invoice disclosure.",
		Evidence:        "user B received user A invoice",
		CounterEvidence: "checked tenant scoping; not enforced on this route",
		Request:         "GET /api/invoices/9",
		Response:        "200 OK",
		Remediation:     "Enforce tenant scope.",
		Notes:           "confirmed with role B",
		References:      []string{"https://example.test/idor"},
	}); err != nil {
		t.Fatal(err)
	}
	m.snapshot()
	m.setTab(tabFindings)
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal == nil || m.modal.Kind != modalFindingDetail {
		t.Fatalf("finding popup not opened: %+v", m.modal)
	}
	var copied string
	m.copyText = func(text string) error {
		copied = text
		return nil
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	if m.modal == nil {
		t.Fatal("copy closed the finding popup")
	}
	if m.modal.CopyStatus == "" || !strings.Contains(m.modal.CopyStatus, "copied") {
		t.Fatalf("copy status missing: %+v", m.modal)
	}
	for _, want := range []string{
		"Copyable finding", "CWE-639", "Proof basis: executed", "Second role: yes",
		"Evidence reference: http/123.exchange.txt", "Description:", "Cross-tenant invoice read.",
		"Impact:", "Evidence:", "Counterevidence:", "Request:", "Response:", "Remediation:",
		"Status note:", "References:", "https://example.test/idor",
	} {
		if !strings.Contains(copied, want) {
			t.Fatalf("copied finding missing %q:\n%s", want, copied)
		}
	}
	view := m.View()
	if !strings.Contains(view, "c: copy full finding") || !strings.Contains(view, "copied") {
		t.Fatalf("popup footer/status missing copy hint:\n%s", view)
	}
}
