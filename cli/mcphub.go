package cli

import (
	"context"
	"encoding/json"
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
}

func (r *mcpRuntime) Statuses() []mcpStatus {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]mcpStatus(nil), r.statuses...)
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
	rt := &mcpRuntime{}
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
		tools = append(tools, ts...)
	}
	return rt, tools
}
