package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afnscbrl/Norma/skill"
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
