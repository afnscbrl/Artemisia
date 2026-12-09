package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artemisia/rsi"
	"github.com/afnscbrl/Norma/llm"
)

func TestRSITabShowsOnlySessionLessons(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.Sandbox = "off"
	cfg.RSIMode = "auto"
	cfg.RSIStore = filepath.Join(dir, "lessons.jsonl")

	h, err := newHarnessWithProvider(cfg, "sess-A", false, callbacks{}, &fakeProvider{turns: [][]llm.StreamEvent{{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// A lesson already learned globally by another session.
	if _, _, err := h.rsi.store.UpsertSession("other", rsi.KindPositive, rsi.GlobalScope, "ssrf", "Confirmed ssrf: <path>", rsi.StatusAdopted); err != nil {
		t.Fatal(err)
	}
	// A lesson learned in this session.
	h.rsi.RecordFinding(Finding{ID: "f1", Title: "IDOR on /users/1", VulnClass: "idor", Status: "confirmed"})

	session := h.rsi.SessionLessons()
	if len(session) != 1 || session[0].Cue != "idor" {
		t.Fatalf("session lessons = %+v, want only idor", session)
	}
	if all := h.rsi.All(); len(all) != 2 {
		t.Fatalf("global lessons = %d, want 2: %+v", len(all), all)
	}

	m := newTUIModel(h, newTUIBridge(), "test", "", "")
	m.snapshot()
	if len(m.lessons) != 1 {
		t.Fatalf("TUI lessons = %d, want 1 (this session only)", len(m.lessons))
	}
	m.setTab(tabRSI)
	view := m.View()
	if !strings.Contains(view, "idor") || strings.Contains(view, "ssrf") {
		t.Fatalf("RSI tab should show only session lessons:\n%s", view)
	}
}
