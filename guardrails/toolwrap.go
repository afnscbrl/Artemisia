package guardrails

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/afnscbrl/Norma/tool"
)

// Wrap adds the policy to a tool. Bash commands are parsed and (optionally)
// sandboxed; file tools get read/write root checks; everything else delegates.
func Wrap(inner tool.CoreTool, p *Policy, s *Sandbox) tool.CoreTool {
	if inner == nil || p == nil {
		return inner
	}
	switch inner.Name() {
	case "Bash":
		return &bashGuard{CoreTool: inner, policy: p, sandbox: s}
	case "Write", "Edit", "MultiEdit":
		return &pathGuard{CoreTool: inner, policy: p, write: true}
	case "Read", "LS", "Glob", "Grep":
		return &pathGuard{CoreTool: inner, policy: p, write: false}
	case "web_search":
		return &offlineGuard{CoreTool: inner, policy: p}
	case "WebFetch":
		return &payloadGuard{CoreTool: inner, policy: p}
	default:
		return inner
	}
}

type bashGuard struct {
	tool.CoreTool
	policy  *Policy
	sandbox *Sandbox
}

func (g *bashGuard) AcceptsRawInput() bool {
	r, ok := g.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (g *bashGuard) Call(ctx context.Context, input json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	var in map[string]json.RawMessage
	if err := json.Unmarshal(input, &in); err != nil {
		return tool.Errorf("guardrail: invalid Bash input"), nil
	}
	var command string
	if raw, ok := in["command"]; ok {
		_ = json.Unmarshal(raw, &command)
	}
	if strings.TrimSpace(command) == "" {
		return g.CoreTool.Call(ctx, input, tc)
	}
	d := g.policy.CheckCommand(ctx, command)
	if d.Action != ActionAllow {
		return tool.Errorf("guardrail denied: " + d.Reason), nil
	}
	// Strict egress confines every Bash subprocess to an isolated network
	// namespace. Without bubblewrap there is no way to enforce that, so refuse
	// rather than silently running unconfined.
	if g.policy.StrictEgressMode() && (g.sandbox == nil || !g.sandbox.Enabled) {
		return tool.Errorf("guardrail denied: strict egress requires bubblewrap, but the sandbox is unavailable; use --sandbox on or --offline"), nil
	}
	if g.sandbox != nil && g.sandbox.Enabled {
		netOff := g.policy.OfflineMode() || g.policy.StrictEgressMode()
		command = g.sandbox.WrapWithRoots(g.policy.WorkDir, g.policy.SessionDir, g.policy.SandboxHome, g.policy.SandboxTmp, g.policy.WritableRoots(), command, netOff)
		if raw, err := json.Marshal(command); err == nil {
			in["command"] = raw
		}
	}
	rewritten, err := json.Marshal(in)
	if err != nil {
		return tool.Errorf("guardrail: could not rewrite Bash input"), nil
	}
	return g.CoreTool.Call(ctx, rewritten, tc)
}

type pathGuard struct {
	tool.CoreTool
	policy *Policy
	write  bool
}

func (g *pathGuard) AcceptsRawInput() bool {
	r, ok := g.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (g *pathGuard) Call(ctx context.Context, input json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Path     string `json:"path"`
		Pattern  string `json:"pattern"`
	}
	_ = json.Unmarshal(input, &in)
	for _, p := range []string{in.FilePath, in.Path} {
		if p == "" {
			continue
		}
		if d := g.policy.CheckPath(g.Name(), p, g.write); d.Action != ActionAllow {
			return tool.Errorf("guardrail denied: " + d.Reason), nil
		}
	}
	if g.Name() == "Glob" && !g.write {
		if strings.Contains(in.Pattern, "..") || strings.HasPrefix(in.Pattern, "/") {
			return tool.Errorf("guardrail denied: Glob pattern escapes the working directory"), nil
		}
	}
	return g.CoreTool.Call(ctx, input, tc)
}

type offlineGuard struct {
	tool.CoreTool
	policy *Policy
}

func (g *offlineGuard) Call(ctx context.Context, input json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	if g.policy != nil && g.policy.OfflineMode() {
		return tool.Errorf("guardrail denied: offline mode: network access is disabled"), nil
	}
	return g.CoreTool.Call(ctx, input, tc)
}

type payloadGuard struct {
	tool.CoreTool
	policy *Policy
}

func (g *payloadGuard) Call(ctx context.Context, input json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	var in struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(input, &in); err == nil && in.URL != "" {
		var d Decision
		if g.policy != nil {
			d = g.policy.CheckTargetPayload(ctx, in.URL, nil, "")
		} else {
			d = CheckTargetPayload(in.URL, nil, "")
		}
		if d.Action != ActionAllow {
			return tool.Errorf("guardrail denied: " + d.Reason), nil
		}
	}
	return g.CoreTool.Call(ctx, input, tc)
}
