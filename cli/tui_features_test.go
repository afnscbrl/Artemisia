package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afnscbrl/Norma/skill"
	tea "github.com/charmbracelet/bubbletea"
)

func TestContextTabAndPersistence(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	m.setTab(tabContext)
	if view := m.View(); !strings.Contains(view, "Application context") || !strings.Contains(view, "No context set") {
		t.Fatalf("empty context view:\n%s", view)
	}

	if err := h.SetContext("Acme shop: checkout, refunds and admin order management."); err != nil {
		t.Fatal(err)
	}
	m.snapshot()
	m.refreshViewport()
	if view := m.View(); !strings.Contains(view, "Acme shop") {
		t.Fatalf("context view missing saved context:\n%s", view)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "context.md")); err != nil {
		t.Fatalf("context not persisted: %v", err)
	}
}

func TestSkillsTabEphemeralAndUsage(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	if err := h.skillHub.AddEphemeral("bizlogic", "trace multi-tenant business rules", "1. map flows\n2. test boundaries"); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.skills.Get("bizlogic"); !ok {
		t.Fatal("ephemeral skill not registered")
	}
	h.skillHub.onInvoke(skill.Skill{Name: "bizlogic"})

	m.setTab(tabSkills)
	view := m.View()
	for _, want := range []string{"Skills", "bizlogic", "ephemeral", "In use this session"} {
		if !strings.Contains(view, want) {
			t.Fatalf("skills view missing %q:\n%s", want, view)
		}
	}
	if !strings.Contains(h.skillHub.Reminder(), "bizlogic") {
		t.Fatalf("ephemeral reminder missing skill: %q", h.skillHub.Reminder())
	}
}

func TestMCPTabEmpty(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	m.setTab(tabMCP)
	if view := m.View(); !strings.Contains(view, "No MCP servers configured") {
		t.Fatalf("mcp view:\n%s", view)
	}
}

func TestLoadMCPConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcp.json")
	payload := `{"mcpServers":{"filesystem":{"command":"npx","args":["-y","server-fs","/tmp"],"env":{"A":"B"}}}}`
	if err := os.WriteFile(path, []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
	servers, err := loadMCPConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	srv, ok := servers["filesystem"]
	if !ok {
		t.Fatalf("server missing: %+v", servers)
	}
	if srv.Command != "npx" || len(srv.Args) != 3 || srv.Env["A"] != "B" {
		t.Fatalf("unexpected server: %+v", srv)
	}
}

func TestSkillsTabBlocksSpecificAndAll(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	if err := h.skillHub.AddEphemeral("alpha", "first skill", "alpha instructions"); err != nil {
		t.Fatal(err)
	}
	if err := h.skillHub.AddEphemeral("beta", "second skill", "beta instructions"); err != nil {
		t.Fatal(err)
	}
	m.setTab(tabSkills)
	// Select beta and block it specifically.
	m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("b")})
	if !h.skillHub.Blocked("beta") || h.skillHub.Blocked("alpha") {
		t.Fatalf("specific block state: alpha=%v beta=%v", h.skillHub.Blocked("alpha"), h.skillHub.Blocked("beta"))
	}
	if view := m.View(); !strings.Contains(view, "blocked") {
		t.Fatalf("skills view missing blocked state:\n%s", view)
	}
	if strings.Contains(h.skillHub.Reminder(), "beta") {
		t.Fatalf("blocked skill still in reminder: %q", h.skillHub.Reminder())
	}
	res, _ := h.skills.Tool().Call(context.Background(), []byte(`{"name":"beta"}`), nil)
	if !res.IsError {
		t.Fatal("blocked skill was invokable")
	}
	// Unblock beta, then block all.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("b")})
	if h.skillHub.Blocked("beta") {
		t.Fatal("specific unblock failed")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("B")})
	if !h.skillHub.BlockAllActive() || !h.skillHub.Blocked("alpha") || !h.skillHub.Blocked("beta") {
		t.Fatal("block-all state incomplete")
	}
	if strings.Contains(h.skillHub.Reminder(), "alpha") || strings.Contains(h.skillHub.Hint(), "alpha") {
		t.Fatal("block-all still exposes skills")
	}
	res, _ = h.skills.Tool().Call(context.Background(), []byte(`{"name":"alpha"}`), nil)
	if !res.IsError {
		t.Fatal("block-all did not block invocation")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("B")})
	if h.skillHub.BlockAllActive() || h.skillHub.Blocked("alpha") || h.skillHub.Blocked("beta") {
		t.Fatal("unblock-all did not clear all blocks")
	}
}

func TestSkillsCommandBlocksSpecificAndAll(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	if err := h.skillHub.AddEphemeral("cmdskill", "command skill", "use it"); err != nil {
		t.Fatal(err)
	}
	m.command("/skills block cmdskill")
	if !h.skillHub.Blocked("cmdskill") {
		t.Fatal("/skills block did not block the skill")
	}
	m.command("/skills unblock cmdskill")
	if h.skillHub.Blocked("cmdskill") {
		t.Fatal("/skills unblock did not unblock the skill")
	}
	m.command("/skills block all")
	if !h.skillHub.BlockAllActive() {
		t.Fatal("/skills block all did not activate")
	}
	m.command("/skills unblock all")
	if h.skillHub.BlockAllActive() {
		t.Fatal("/skills unblock all did not clear")
	}
}
