package cli

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestAgentsTabAdjustsWorkerLimit(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	start := h.AutoWorkers()
	m.setTab(tabAgents)
	if view := m.View(); !strings.Contains(view, "Workers") || !strings.Contains(view, "−/+") {
		t.Fatalf("agents view missing worker control:\n%s", view)
	}

	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("+")})
	if got := h.AutoWorkers(); got != start+1 {
		t.Fatalf("after +: workers=%d, want %d", got, start+1)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("-")})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("-")})
	if got := h.AutoWorkers(); got < 1 {
		t.Fatalf("workers went below 1: %d", got)
	}
	for i := 0; i < 20; i++ {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("-")})
	}
	if got := h.AutoWorkers(); got != 1 {
		t.Fatalf("lower clamp: workers=%d, want 1", got)
	}
	for i := 0; i < 20; i++ {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("+")})
	}
	if got := h.AutoWorkers(); got != 8 {
		t.Fatalf("upper clamp: workers=%d, want 8", got)
	}
}

func TestChatArrowsSwitchTabsAtInputEdges(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	m.setTab(tabChat)
	m.input.SetValue("")
	m.Update(tea.KeyMsg{Type: tea.KeyRight})
	if m.active != tabContext {
		t.Fatalf("right on empty input went to %d, want Context", m.active)
	}

	m.setTab(tabChat)
	m.Update(tea.KeyMsg{Type: tea.KeyLeft})
	if m.active != tabCount-1 {
		t.Fatalf("left on empty input wrapped to %d, want %d", m.active, tabCount-1)
	}

	// With text and room to move, the arrow edits instead of switching tabs.
	m.setTab(tabChat)
	m.input.SetValue("abc")
	m.input.CursorStart()
	m.Update(tea.KeyMsg{Type: tea.KeyRight})
	if m.active != tabChat {
		t.Fatalf("right inside the input should not switch tabs, got %d", m.active)
	}
	// At the end of the input, right switches tabs.
	m.input.CursorEnd()
	m.Update(tea.KeyMsg{Type: tea.KeyRight})
	if m.active != tabContext {
		t.Fatalf("right at input end should switch tabs, got %d", m.active)
	}
}
