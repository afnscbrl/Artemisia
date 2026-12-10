package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/afnscbrl/Norma/tool"
	tea "github.com/charmbracelet/bubbletea"
)

func TestMCPToggleGatesToolCalls(t *testing.T) {
	calls := 0
	inner := tool.Build(tool.Spec{
		Name:        "mcp__demo__ping",
		Description: "ping the demo server",
		Schema:      map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			calls++
			return tool.Text("pong"), nil
		},
	})
	rt := &mcpRuntime{
		statuses: []mcpStatus{{Name: "demo", Command: "demo-server", Enabled: true, Tools: 1}},
		enabled:  map[string]bool{"demo": true},
		loaded:   map[string]bool{"demo": true},
	}
	gate := &mcpGateTool{CoreTool: inner, rt: rt, server: "demo"}

	if gate.Name() != "mcp__demo__ping" {
		t.Fatalf("gate changed the tool name: %q", gate.Name())
	}
	res, err := gate.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError || calls != 1 {
		t.Fatalf("enabled call: err=%v error=%v calls=%d", err, res.IsError, calls)
	}

	enabled, err := rt.Toggle("demo")
	if err != nil || enabled {
		t.Fatalf("toggle off: enabled=%v err=%v", enabled, err)
	}
	res, err = gate.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("disabled call returned a Go error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "disabled") || calls != 1 {
		t.Fatalf("disabled call not gated: error=%v calls=%d text=%q", res.IsError, calls, res.Flatten())
	}

	enabled, err = rt.Toggle("demo")
	if err != nil || !enabled {
		t.Fatalf("toggle on: enabled=%v err=%v", enabled, err)
	}
	res, err = gate.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError || calls != 2 {
		t.Fatalf("re-enabled call: err=%v error=%v calls=%d", err, res.IsError, calls)
	}
}

func TestMCPToggleRejectsUnloadedServers(t *testing.T) {
	rt := &mcpRuntime{
		statuses: []mcpStatus{{Name: "off", Command: "off-server", Enabled: false}},
		enabled:  map[string]bool{},
		loaded:   map[string]bool{},
	}
	if _, err := rt.Toggle("off"); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Fatalf("expected restart hint, got %v", err)
	}
	if _, err := rt.Toggle("missing"); err == nil {
		t.Fatal("unknown server should be rejected")
	}
}

func TestMCPTabToggle(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	h.mcp = &mcpRuntime{
		statuses: []mcpStatus{{Name: "demo", Command: "demo-server", Enabled: true, Tools: 3}},
		enabled:  map[string]bool{"demo": true},
		loaded:   map[string]bool{"demo": true},
	}
	m.setTab(tabMCP)
	view := m.View()
	for _, want := range []string{"MCP servers", "demo", "loaded", "1 configured", "1 enabled"} {
		if !strings.Contains(view, want) {
			t.Fatalf("mcp view missing %q:\n%s", want, view)
		}
	}

	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if h.mcp.Statuses()[0].Enabled {
		t.Fatal("enter did not disable the server")
	}
	if view := m.View(); !strings.Contains(view, "disabled") || !strings.Contains(view, "0 enabled") {
		t.Fatalf("disabled state not rendered:\n%s", view)
	}

	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !h.mcp.Statuses()[0].Enabled {
		t.Fatal("enter did not re-enable the server")
	}
	if view := m.View(); !strings.Contains(view, "loaded") || !strings.Contains(view, "1 enabled") {
		t.Fatalf("enabled state not rendered:\n%s", view)
	}
}
