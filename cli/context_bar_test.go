package cli

import (
	"strings"
	"testing"

	"github.com/afnscbrl/Artemisia/orchestrator"
	"github.com/afnscbrl/Norma/llm"
)

func TestContextWindowBarRendersPercentAndTokens(t *testing.T) {
	bar := contextWindowBar("chat", 50000, 200000)
	if !strings.Contains(bar, "Context window · chat") {
		t.Fatalf("bar missing label: %q", bar)
	}
	if !strings.Contains(bar, "25%") || !strings.Contains(bar, "50000 / 200000 tokens") {
		t.Fatalf("bar missing usage details: %q", bar)
	}
	if clamped := contextWindowBar("chat", 400000, 200000); !strings.Contains(clamped, "100%") {
		t.Fatalf("bar should clamp at 100%%: %q", clamped)
	}
}

func TestObserveChatUsageUsesPerTurnDelta(t *testing.T) {
	m := &tuiModel{}
	m.observeChatUsage(llm.Usage{InputTokens: 1000, OutputTokens: 200})
	if m.chatContext != 1200 {
		t.Fatalf("chatContext = %d, want 1200", m.chatContext)
	}
	m.observeChatUsage(llm.Usage{InputTokens: 1800, OutputTokens: 260})
	if m.chatContext != 860 {
		t.Fatalf("chatContext = %d, want per-turn delta 860", m.chatContext)
	}
	m.observeChatUsage(llm.Usage{})
	if m.chatContext != 860 {
		t.Fatalf("duplicate usage must not reset the gauge, got %d", m.chatContext)
	}
}

func TestChatTabShowsChatGaugeOnly(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	m.setTab(tabChat)
	view := m.View()
	if !strings.Contains(view, "Context window · chat") {
		t.Fatalf("chat tab missing chat context bar:\n%s", view)
	}
	if strings.Contains(view, "Context window · planner") {
		t.Fatalf("chat tab must not show the planner context bar:\n%s", view)
	}
}

func TestGraphTabShowsPlannerGaugeOnly(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	m.hasOrch = true
	m.orch = orchestrator.State{Goal: "goal", Status: "running", PlannerContextTokens: 100000}
	m.setTab(tabGraph)
	view := m.View()
	if !strings.Contains(view, "Context window · planner") {
		t.Fatalf("graph tab missing planner context bar:\n%s", view)
	}
	if !strings.Contains(view, "25%") {
		t.Fatalf("graph tab missing planner usage percentage:\n%s", view)
	}
	if strings.Contains(view, "Context window · chat") {
		t.Fatalf("graph tab must not show the chat context bar:\n%s", view)
	}
}
