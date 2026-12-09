package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/afnscbrl/Norma/llm"
	tea "github.com/charmbracelet/bubbletea"
)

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
