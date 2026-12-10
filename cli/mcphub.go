package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/afnscbrl/Norma/mcp"
	"github.com/afnscbrl/Norma/tool"
)

// MCPServer is one configured Model Context Protocol server (stdio transport).
type MCPServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Enabled *bool             `json:"enabled,omitempty"`
}

func (s MCPServer) isEnabled() bool {
	return s.Enabled == nil || *s.Enabled
}

// loadMCPConfigFile reads a Claude-style MCP config file. Both "mcpServers" and
// "mcp_servers" top-level keys are accepted.
func loadMCPConfigFile(path string) (map[string]MCPServer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read mcp config %s: %w", path, err)
	}
	var doc struct {
		Camel map[string]MCPServer `json:"mcpServers"`
		Snake map[string]MCPServer `json:"mcp_servers"`
		Plain map[string]MCPServer `json:"servers"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("parse mcp config %s: %w", path, err)
	}
	out := map[string]MCPServer{}
	for _, m := range []map[string]MCPServer{doc.Camel, doc.Snake, doc.Plain} {
		for name, srv := range m {
			out[name] = srv
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("mcp config %s has no servers (expected \"mcpServers\")", path)
	}
	return out, nil
}

// mcpStatus is the operator-visible state of one configured server.
type mcpStatus struct {
	Name    string
	Command string
	Args    []string
	Enabled bool
	Tools   int
	Err     string
}

type mcpRuntime struct {
	mu       sync.Mutex
	statuses []mcpStatus
	closers  []io.Closer
	// enabled gates tool calls per loaded server; toggling it through the MCP
	// tab disables/re-enables a server for the rest of the session without
	// dropping its registered tools (the tool schemas stay advertised).
	enabled map[string]bool
	// loaded records servers whose process and tools were started at session
	// build time. Servers disabled or failing at startup cannot be enabled live
	// because new tools cannot be registered into a running agent session.
	loaded map[string]bool
}

func (r *mcpRuntime) Statuses() []mcpStatus {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]mcpStatus(nil), r.statuses...)
}

// Toggle flips the live enable state of a configured server. It returns the new
// state. Only servers loaded at startup can be toggled; a server that was
// disabled or failed at startup needs a session restart.
func (r *mcpRuntime) Toggle(name string) (bool, error) {
	if r == nil {
		return false, errors.New("MCP servers are not available")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	idx := -1
	for i := range r.statuses {
		if r.statuses[i].Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false, fmt.Errorf("unknown MCP server %q", name)
	}
	if !r.loaded[name] {
		return false, fmt.Errorf("MCP server %q was not loaded at startup; restart the session to load it", name)
	}
	r.enabled[name] = !r.enabled[name]
	r.statuses[idx].Enabled = r.enabled[name]
	if r.enabled[name] {
		r.statuses[idx].Err = ""
	}
	return r.enabled[name], nil
}

// isEnabled reports whether calls to a server's tools may proceed.
func (r *mcpRuntime) isEnabled(name string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.enabled[name]
}

func (r *mcpRuntime) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	closers := r.closers
	r.closers = nil
	r.mu.Unlock()
	for _, c := range closers {
		_ = c.Close()
	}
}

// loadMCP starts every enabled server, collects its tools, and records a status
// row for the MCP tab. A failing server is reported but never aborts the session.
// baseEnv is the scrubbed environment handed to every server.
func loadMCP(servers map[string]MCPServer, baseEnv []string) (*mcpRuntime, []tool.CoreTool) {
	rt := &mcpRuntime{enabled: map[string]bool{}, loaded: map[string]bool{}}
	if len(servers) == 0 {
		return rt, nil
	}
	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	var tools []tool.CoreTool
	for _, name := range names {
		srv := servers[name]
		st := mcpStatus{Name: name, Command: srv.Command, Args: srv.Args, Enabled: srv.isEnabled()}
		if !st.Enabled {
			st.Err = "disabled"
			rt.statuses = append(rt.statuses, st)
			continue
		}
		if strings.TrimSpace(srv.Command) == "" {
			st.Err = "missing command"
			rt.statuses = append(rt.statuses, st)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		client, err := mcp.NewStdioClientWithEnv(ctx, name, srv.Command, baseEnv, srv.Env, srv.Args...)
		if err != nil {
			cancel()
			st.Err = err.Error()
			rt.statuses = append(rt.statuses, st)
			continue
		}
		ts, err := client.Tools(ctx)
		cancel()
		if err != nil {
			_ = client.Close()
			st.Err = err.Error()
			rt.statuses = append(rt.statuses, st)
			continue
		}
		st.Tools = len(ts)
		rt.statuses = append(rt.statuses, st)
		rt.closers = append(rt.closers, client)
		rt.loaded[name] = true
		rt.enabled[name] = true
		for _, t := range ts {
			tools = append(tools, &mcpGateTool{CoreTool: t, rt: rt, server: name})
		}
	}
	return rt, tools
}

// mcpGateTool refuses calls to a server that the operator disabled in the MCP
// tab. Everything else (name, schema, permissions) delegates to the wrapped
// MCP tool so it stays discoverable and can be re-enabled instantly.
type mcpGateTool struct {
	tool.CoreTool
	rt     *mcpRuntime
	server string
}

func (g *mcpGateTool) AcceptsRawInput() bool {
	r, ok := g.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (g *mcpGateTool) Call(ctx context.Context, input json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	if !g.rt.isEnabled(g.server) {
		return tool.Errorf(fmt.Sprintf(
			"MCP server %q is disabled for this session; enable it in the MCP tab and retry", g.server)), nil
	}
	return g.CoreTool.Call(ctx, input, tc)
}
