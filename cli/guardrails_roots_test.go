package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artemisia/guardrails"
	tea "github.com/charmbracelet/bubbletea"
)

func TestGuardrailsAddRoots(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	// Tall enough that both root lists render without scrolling.
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 90})
	m.setTab(tabGuardrails)

	writeDir := t.TempDir()
	readDir := t.TempDir()

	// Add a writable root through the tab editor.
	m.guardCursor = guardKeyIndex(m, "add-write")
	if m.guardCursor < 0 {
		t.Fatal("add-write row missing")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal == nil || m.modal.Kind != modalGuardEdit {
		t.Fatalf("add-write editor did not open: %+v", m.modal)
	}
	m.modal.Editor.SetValue(writeDir)
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})

	if d := h.policy.CheckPath("Write", filepath.Join(writeDir, "x.txt"), true); d.Action != guardrails.ActionAllow {
		t.Fatalf("writable root not applied live: %+v", d)
	}

	// Add a readable root.
	m.guardCursor = guardKeyIndex(m, "add-read")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal == nil || m.modal.Kind != modalGuardEdit {
		t.Fatalf("add-read editor did not open: %+v", m.modal)
	}
	m.modal.Editor.SetValue(readDir)
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})

	if d := h.policy.CheckPath("Read", filepath.Join(readDir, "x.txt"), false); d.Action != guardrails.ActionAllow {
		t.Fatalf("readable root not applied live: %+v", d)
	}

	// The live policy carries the new roots (the tab renders them; long lists may
	// need scrolling, so assert the source of truth).
	if !hasRoot(h.policy.WritableRoots(), writeDir) {
		t.Fatalf("writable root not in policy: %v", h.policy.WritableRoots())
	}
	if !hasRoot(h.policy.ReadRoots(), readDir) {
		t.Fatalf("read root not in policy: %v", h.policy.ReadRoots())
	}
	if view := m.View(); !strings.Contains(view, "Writable roots") || !strings.Contains(view, "Read roots") {
		t.Fatalf("Guardrails tab missing the root lists:\n%s", view)
	}
}

func hasRoot(roots []string, want string) bool {
	for _, r := range roots {
		if r == want {
			return true
		}
	}
	return false
}
