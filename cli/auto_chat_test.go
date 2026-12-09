package cli

import (
	"strings"
	"testing"
)

func TestChatSteersDuringAutoRun(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	m.autoRunning = true
	m.running = true
	m.setTab(tabChat)
	m.input.SetValue("prioritize refunds")
	m.submit()

	found := false
	for _, line := range m.chat {
		if line.Role == "user" && strings.Contains(line.Text, "prioritize refunds") {
			found = true
		}
	}
	if !found {
		t.Fatalf("chat did not echo the steer: %+v", m.chat)
	}

	// No orchestrator is attached in this test, so the message is buffered for
	// the planner instead of blocking or being rejected.
	h.orchMu.Lock()
	pending := len(h.pendingSteer)
	h.orchMu.Unlock()
	if pending != 1 {
		t.Fatalf("pendingSteer=%d, want 1", pending)
	}
	if !m.running || !m.autoRunning {
		t.Fatal("the auto run must keep running while the operator steers")
	}
}

func TestChatSubmitBlockedOutsideAuto(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	m.running = true // a normal chat turn in progress (not auto)
	m.setTab(tabChat)
	m.input.SetValue("hello")
	m.submit()

	for _, line := range m.chat {
		if line.Role == "user" && line.Text == "hello" {
			t.Fatalf("a normal running turn should still block a new prompt: %+v", m.chat)
		}
	}
}
