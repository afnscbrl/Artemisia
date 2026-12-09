package cli

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/afnscbrl/Norma/permission"
	"github.com/afnscbrl/Norma/tool"
)

// MergeContext records a worker's understanding of the application. It never
// overwrites existing context (for example text the operator typed in the
// Context tab): when context is empty it is filled, and when it already exists
// the new material is only appended as recon notes if it is not already present.
// That keeps operator-authored context authoritative while letting the recon
// worker improve it when necessary.
func (h *app) MergeContext(text string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "no context provided", nil
	}
	text = truncateRunes(text, 20000)
	current := strings.TrimSpace(h.Context())

	switch {
	case current == "":
		if err := h.SetContext(text); err != nil {
			return "", err
		}
		return "context filled", nil
	case strings.Contains(current, text):
		return "context already contains this material; left unchanged", nil
	default:
		merged := current + "\n\n## Recon notes\n\n" + text
		if err := h.SetContext(merged); err != nil {
			return "", err
		}
		return "appended recon notes without overwriting existing context", nil
	}
}

func truncateRunes(s string, limit int) string {
	if limit <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit]) + "…"
}

// newRecordContextTool lets the bootstrap (and any worker given it) write the
// application context. It only touches a local session artifact, so it stays
// available in read-only runs.
func newRecordContextTool(h *app) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "RecordContext",
		Description: "Records or augments the application context (what the target is, its business flows and objectives) shown in the Context tab and injected into the planner. It never overwrites existing operator-provided context: it fills it when empty and otherwise appends verified missing notes.",
		Prompt:      "Provide a concise Markdown summary with sections such as What it is, Stack, Entrypoints, Business flows and Objectives. Only include facts you verified in the source. If the operator already wrote context, add only missing facts; the tool preserves their text.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"context": map[string]any{"type": "string", "description": "Markdown application context."},
			},
			"required": []any{"context"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				Context string `json:"context"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(in.Context) == "" {
				return tool.Errorf("context is required"), nil
			}
			msg, err := h.MergeContext(in.Context)
			if err != nil {
				return tool.Errorf("record context: " + err.Error()), nil
			}
			return tool.Text(msg + ". The operator can review it in the Context tab."), nil
		},
	})
}
