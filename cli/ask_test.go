package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artemisia/guardrails"
	tea "github.com/charmbracelet/bubbletea"
)

func TestAskTabRoutesRequestAndAllows(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	resp := make(chan bool, 1)
	item := &askItem{Category: "install", Reason: "pip install requests", Created: time.Now(), Resp: resp}
	m.Update(tuiAskReq{Item: item})

	if m.active != tabAsk {
		t.Fatalf("new worker request did not switch to Ask tab, active=%d", m.active)
	}
	if len(m.asks) != 1 {
		t.Fatalf("asks=%d, want 1", len(m.asks))
	}
	if view := m.View(); !strings.Contains(view, "pip install requests") || !strings.Contains(view, "pending") {
		t.Fatalf("ask view missing request:\n%s", view)
	}

	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	select {
	case ok := <-resp:
		if !ok {
			t.Fatal("expected allow")
		}
	default:
		t.Fatal("decision was not delivered to the worker")
	}
	if len(m.asks) != 0 {
		t.Fatalf("ask not removed after answer: %d", len(m.asks))
	}
}

func TestAskTabDeniesAndNavigates(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	r1 := make(chan bool, 1)
	r2 := make(chan bool, 1)
	m.Update(tuiAskReq{Item: &askItem{Category: "install", Reason: "one", Created: time.Now(), Resp: r1}})
	m.Update(tuiAskReq{Item: &askItem{Category: "dangerous", Reason: "two", Created: time.Now(), Resp: r2}})
	if len(m.asks) != 2 || m.askCursor != 0 {
		t.Fatalf("asks=%d cursor=%d", len(m.asks), m.askCursor)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if m.askCursor != 1 {
		t.Fatalf("cursor=%d, want 1", m.askCursor)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("n")})
	select {
	case ok := <-r2:
		if ok {
			t.Fatal("expected deny")
		}
	default:
		t.Fatal("deny was not delivered")
	}
	if len(m.asks) != 1 {
		t.Fatalf("asks=%d, want 1", len(m.asks))
	}
}

func TestGuardrailsStrictEgressToggle(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	m.setTab(tabGuardrails)

	idx := -1
	for i, row := range m.guardrailRows() {
		if row.key == "strict-egress" {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatal("strict egress row missing from Guardrails tab")
	}
	m.guardCursor = idx
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !h.policy.StrictEgressMode() {
		t.Fatal("strict egress was not enabled")
	}
}

func TestWorkerPolicyRoutesAskToOperator(t *testing.T) {
	_, h := newTestTUI(t)
	defer h.Close()

	called := false
	wp := h.workerPolicy(func(_ context.Context, category, _ string) bool {
		called = true
		return category == "install"
	})
	d := wp.Decide(context.Background(), guardrails.Decision{Action: guardrails.ActionAsk, Category: "install", Reason: "pip"})
	if !called || d.Action != guardrails.ActionAllow {
		t.Fatalf("operator ask not consulted: called=%v d=%+v", called, d)
	}
}

func TestAskTabShowsFullWorkerCommand(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	token := strings.Repeat("Z", 80)
	item := &askItem{
		Category: "install",
		Reason:   "command: echo " + token + "\nreason: install via pip",
		Created:  time.Now(),
		Resp:     make(chan bool, 1),
	}
	m.Update(tuiAskReq{Item: item})
	if view := m.View(); !strings.Contains(view, token) {
		t.Fatalf("ask tab truncated the worker command:\n%s", view)
	}
}
