package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afnscbrl/Norma/llm"
)

func TestReminderListsAvailableSkills(t *testing.T) {
	dir := t.TempDir()
	skillsDir := filepath.Join(dir, "skills")
	if err := os.MkdirAll(filepath.Join(skillsDir, "codeaudit"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "---\nname: codeaudit\ndescription: white-box source audit\n---\n\n# Code audit\n"
	if err := os.WriteFile(filepath.Join(skillsDir, "codeaudit", "SKILL.md"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = skillsDir
	cfg.RSIMode = "off"
	cfg.Sandbox = "off"

	h, err := newHarnessWithProvider(cfg, "skills-reminder", false, callbacks{}, &fakeProvider{turns: [][]llm.StreamEvent{{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	rem := h.skillHub.Reminder()
	if !strings.Contains(rem, "Available skills") || !strings.Contains(rem, "codeaudit") {
		t.Fatalf("per-turn reminder missing available skills:\n%s", rem)
	}
	if !strings.Contains(rem, "white-box source audit") {
		t.Fatalf("per-turn reminder missing skill description:\n%s", rem)
	}
	if !strings.Contains(rem, "MUST invoke") {
		t.Fatalf("per-turn reminder is not imperative enough:\n%s", rem)
	}

	names := h.skillHub.Names()
	found := false
	for _, n := range names {
		if n == "codeaudit" {
			found = true
		}
	}
	if !found {
		t.Fatalf("skill names missing codeaudit: %v", names)
	}
	if hint := h.skillHub.Hint(); !strings.Contains(hint, "codeaudit") {
		t.Fatalf("skills hint missing codeaudit:\n%s", hint)
	}
}
