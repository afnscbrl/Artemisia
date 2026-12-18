package cli

import (
	"context"
	"encoding/json"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/afnscbrl/Artemisia/orchestrator"
	"github.com/afnscbrl/Norma/llm"
	tea "github.com/charmbracelet/bubbletea"
)

type captureProvider struct {
	*fakeProvider
	mu       sync.Mutex
	requests []llm.CompletionRequest
}

func (p *captureProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.requests = append(p.requests, req)
	p.mu.Unlock()
	return p.fakeProvider.Stream(ctx, req)
}

func (p *captureProvider) lastRequest() llm.CompletionRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.requests) == 0 {
		return llm.CompletionRequest{}
	}
	return p.requests[len(p.requests)-1]
}

func parallelChatTurn() []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SETextDelta, Text: "side answer"},
		{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		{Type: llm.SEMessageStop},
	}
}

func TestChatCommandRunsParallelWithoutSteering(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.RSIMode = "off"
	cfg.Sandbox = "off"

	turn := parallelChatTurn()
	prov := &fakeProvider{turns: [][]llm.StreamEvent{turn, turn, turn, turn}}
	h, err := newHarnessWithProvider(cfg, "chat-command", false, callbacks{}, prov)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	bridge := newTUIBridge()
	defer bridge.close()
	m := newTUIModel(h, bridge, "test", "", "")
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})

	m.autoRunning = true
	m.running = true
	h.orchMu.Lock()
	h.pendingSteer = nil
	h.orchMu.Unlock()

	m.command("/chat summarize the login flow")

	if !m.chatRunning {
		t.Fatal("/chat did not start a parallel turn")
	}
	if !m.autoRunning || !m.running {
		t.Fatal("/chat must not disturb the auto run state")
	}
	h.orchMu.Lock()
	pending := len(h.pendingSteer)
	h.orchMu.Unlock()
	if pending != 0 {
		t.Fatalf("/chat steered the planner: pendingSteer=%d", pending)
	}

	deadline := time.After(3 * time.Second)
	for m.chatRunning {
		select {
		case msg := <-bridge.events:
			m.Update(msg)
		case <-deadline:
			t.Fatal("parallel /chat turn did not finish")
		}
	}

	if !m.autoRunning || !m.running {
		t.Fatal("auto run state changed after the /chat turn")
	}
	found := false
	for _, line := range m.chat {
		if line.Role == "assistant" && strings.Contains(line.Text, "side answer") {
			found = true
		}
	}
	if !found {
		t.Fatalf("side answer was not rendered in chat: %+v", m.chat)
	}

	// The side answer must carry the /chat source tag and a distinct visual header.
	tagged := false
	for _, line := range m.chat {
		if line.Role == "assistant" && strings.Contains(line.Text, "side answer") && line.Source == "chat" {
			tagged = true
		}
	}
	if !tagged {
		t.Fatalf("side answer was not tagged as a /chat response: %+v", m.chat)
	}
	m.setTab(tabChat)
	if view := m.View(); !strings.Contains(view, "▌ chat") {
		t.Fatalf("chat view missing the /chat visual prefix:\n%s", view)
	}
}

func TestActivityShowsNewestFirst(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	m.appendActivity("older-event")
	m.appendActivity("newer-event")
	m.setTab(tabActivity)

	view := m.View()
	iNew := strings.Index(view, "newer-event")
	iOld := strings.Index(view, "older-event")
	if iNew < 0 || iOld < 0 {
		t.Fatalf("activity entries missing:\n%s", view)
	}
	if iNew > iOld {
		t.Fatalf("activity is not newest-first (new@%d old@%d):\n%s", iNew, iOld, view)
	}
}

func TestChatCommandRequiresPrompt(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	m.autoRunning = true
	m.running = true
	m.command("/chat")
	if m.chatRunning {
		t.Fatal("empty /chat should not start a turn")
	}
}

func writeOrchestrationState(t *testing.T, h *app, st orchestrator.State) {
	t.Helper()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, "orchestration.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestChatDuringAutoExposesTestSessionState(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.RSIMode = "off"
	cfg.Sandbox = "off"

	prov := &captureProvider{fakeProvider: &fakeProvider{turns: [][]llm.StreamEvent{parallelChatTurn()}}}
	h, err := newHarnessWithProvider(cfg, "chat-auto-state", false, callbacks{}, prov)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	writeOrchestrationState(t, h, orchestrator.State{
		Goal:   "audit refunds",
		Status: "running",
		Round:  2,
		Facts:  []string{"refund handler lives in billing/refund.go"},
		Intents: []orchestrator.Intent{
			{ID: "i-1-1", Summary: "Test refund IDOR", Status: "done", Result: "confirmed cross-tenant refund", FindingIDs: []string{"f-1"}},
			{ID: "i-1-2", Summary: "Check coupon replay", Status: "running"},
		},
	})

	bridge := newTUIBridge()
	defer bridge.close()
	m := newTUIModel(h, bridge, "test", "", "")
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m.autoRunning = true
	m.running = true

	m.command("/chat what have we found and which intents are running?")

	deadline := time.After(3 * time.Second)
	for m.chatRunning {
		select {
		case msg := <-bridge.events:
			m.Update(msg)
		case <-deadline:
			t.Fatal("parallel /chat turn did not finish")
		}
	}

	req := prov.lastRequest()
	var promptText strings.Builder
	for _, msg := range req.Messages {
		promptText.WriteString(msg.Text())
		promptText.WriteString("\n")
	}
	text := promptText.String()
	for _, want := range []string{"Autonomous test session", "audit refunds", "status=running", "ListIntents", "ListFindings"} {
		if !strings.Contains(text, want) {
			t.Fatalf("/chat prompt missing %q:\n%s", want, text)
		}
	}
	hasTool := false
	for _, schema := range req.Tools {
		if schema.Name == "ListIntents" {
			hasTool = true
			if !strings.Contains(schema.Description, "autonomous test run") {
				t.Fatalf("ListIntents description not about the autonomous run: %q", schema.Description)
			}
		}
	}
	if !hasTool {
		t.Fatal("/chat session is missing the ListIntents tool")
	}

	tl := newListIntentsTool(h)
	res, err := tl.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("ListIntents call failed: %v %q", err, res.Flatten())
	}
	out := res.Flatten()
	for _, want := range []string{"audit refunds", "Test refund IDOR", "Check coupon replay", "f-1", "refund handler lives"} {
		if !strings.Contains(out, want) {
			t.Fatalf("ListIntents output missing %q:\n%s", want, out)
		}
	}

	res, err = tl.Call(context.Background(), json.RawMessage(`{"status":"running"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("ListIntents filtered call failed: %v %q", err, res.Flatten())
	}
	if out := res.Flatten(); !strings.Contains(out, "Check coupon replay") || strings.Contains(out, "Test refund IDOR") {
		t.Fatalf("status filter did not isolate running intents:\n%s", out)
	}

	res, err = tl.Call(context.Background(), json.RawMessage(`{"intent_id":"i-1-1"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("ListIntents intent call failed: %v %q", err, res.Flatten())
	}
	if out := res.Flatten(); !strings.Contains(out, "Test refund IDOR") || !strings.Contains(out, "confirmed cross-tenant refund") {
		t.Fatalf("intent lookup did not return full intent:\n%s", out)
	}
}

func TestChatReminderClearsAndStatesRunIsStarting(t *testing.T) {
	_, h := newTestTUI(t)
	defer h.Close()

	if rem := h.autoRunReminder(); rem != "" {
		t.Fatalf("reminder present without an auto run: %q", rem)
	}
	tl := newListIntentsTool(h)
	res, err := tl.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("ListIntents without run failed: %v %q", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "No autonomous test run") {
		t.Fatalf("unexpected no-run message: %q", res.Flatten())
	}

	h.beginAutoRun("map the login flow", false)
	rem := h.autoRunReminder()
	if !strings.Contains(rem, "is active") || !strings.Contains(rem, "map the login flow") {
		t.Fatalf("starting auto run not reflected in reminder: %q", rem)
	}
	res, err = tl.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("ListIntents during recon failed: %v %q", err, res.Flatten())
	}
	if out := res.Flatten(); !strings.Contains(out, "map the login flow") || !strings.Contains(out, "bootstrap recon") {
		t.Fatalf("ListIntents during recon missing starting state:\n%s", out)
	}
	h.endAutoRun()

	if rem := h.autoRunReminder(); rem != "" {
		t.Fatalf("reminder present after aborted run: %q", rem)
	}
}
