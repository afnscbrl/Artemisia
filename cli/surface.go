package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/afnscbrl/Norma/permission"
	"github.com/afnscbrl/Norma/tool"
)

// FlowStep is one hop of an input's path through the source code, from where it
// enters to the sink where it is used.
type FlowStep struct {
	File        string `json:"file"`
	Line        int    `json:"line,omitempty"`
	Function    string `json:"function,omitempty"`
	Description string `json:"description,omitempty"`
}

// Endpoint is one mapped entry point of the target application.
type Endpoint struct {
	ID          string   `json:"id"`
	CreatedAt   string   `json:"created_at"`
	UpdatedAt   string   `json:"updated_at,omitempty"`
	Method      string   `json:"method"`
	Asset       string   `json:"asset,omitempty"`
	Path        string   `json:"path"`
	URL         string   `json:"url,omitempty"`
	Params      []string `json:"params,omitempty"`
	Auth        string   `json:"auth,omitempty"`
	File        string   `json:"file,omitempty"`
	Line        int      `json:"line,omitempty"`
	Description string   `json:"description,omitempty"`
	Notes       string   `json:"notes,omitempty"`
}

// Input is one mapped input. Direction is "direct" (a request parameter the
// client controls) or "indirect" (data from another source such as storage,
// headers, config or a second-order value). Flow carries the source-to-sink
// trace shown in the UI.
type Input struct {
	ID          string     `json:"id"`
	CreatedAt   string     `json:"created_at"`
	UpdatedAt   string     `json:"updated_at,omitempty"`
	Name        string     `json:"name"`
	Type        string     `json:"type,omitempty"`
	Direction   string     `json:"direction"`
	Endpoint    string     `json:"endpoint,omitempty"`
	EndpointID  string     `json:"endpoint_id,omitempty"`
	File        string     `json:"file"`
	Line        int        `json:"line"`
	Sink        string     `json:"sink,omitempty"`
	SinkFile    string     `json:"sink_file,omitempty"`
	SinkLine    int        `json:"sink_line,omitempty"`
	Description string     `json:"description,omitempty"`
	Notes       string     `json:"notes,omitempty"`
	Status      string     `json:"status,omitempty"`
	Flow        []FlowStep `json:"flow,omitempty"`
}

type surfaceStore struct {
	endpointPath string
	inputPath    string
	mu           sync.Mutex
	dedupMu      sync.Mutex
}

func (s *surfaceStore) appendJSONL(path string, v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	fh, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer fh.Close()
	if _, err := fh.Write(append(line, '\n')); err != nil {
		return err
	}
	return fh.Sync()
}

func (s *surfaceStore) endpoints() ([]Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.endpointPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	latest := map[string]Endpoint{}
	var order []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec Endpoint
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if rec.ID == "" {
			rec.ID = fmt.Sprintf("legacy-e-%d", len(order))
		}
		if _, seen := latest[rec.ID]; !seen {
			order = append(order, rec.ID)
		}
		latest[rec.ID] = rec
	}
	out := make([]Endpoint, 0, len(order))
	for _, id := range order {
		out = append(out, latest[id])
	}
	return out, nil
}

func (s *surfaceStore) inputs() ([]Input, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.inputPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	latest := map[string]Input{}
	var order []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec Input
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if rec.ID == "" {
			rec.ID = fmt.Sprintf("legacy-i-%d", len(order))
		}
		if _, seen := latest[rec.ID]; !seen {
			order = append(order, rec.ID)
		}
		latest[rec.ID] = rec
	}
	out := make([]Input, 0, len(order))
	for _, id := range order {
		out = append(out, latest[id])
	}
	return out, nil
}

func (s *surfaceStore) addEndpoint(e Endpoint) (Endpoint, error) {
	s.dedupMu.Lock()
	defer s.dedupMu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if strings.TrimSpace(e.ID) == "" {
		e.ID = fmt.Sprintf("e-%d", time.Now().UnixNano())
	}
	// Fold duplicate mappings of the same method+asset+path instead of piling
	// up identical rows across planning rounds.
	if existing, err := s.endpoints(); err == nil {
		for _, prev := range existing {
			if strings.EqualFold(prev.Method, e.Method) && samePath(prev.Path, e.Path) && strings.EqualFold(prev.Asset, e.Asset) {
				e.ID = prev.ID
				e.CreatedAt = prev.CreatedAt
				break
			}
		}
	}
	if e.CreatedAt == "" {
		e.CreatedAt = now
	}
	e.UpdatedAt = now
	if e.Method == "" {
		e.Method = "GET"
	}
	if err := s.appendJSONL(s.endpointPath, e); err != nil {
		return Endpoint{}, err
	}
	return e, nil
}

func (s *surfaceStore) addInput(in Input) (Input, error) {
	s.dedupMu.Lock()
	defer s.dedupMu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if strings.TrimSpace(in.ID) == "" {
		in.ID = fmt.Sprintf("i-%d", time.Now().UnixNano())
	}
	if existing, err := s.inputs(); err == nil {
		for _, prev := range existing {
			if strings.EqualFold(prev.Name, in.Name) &&
				strings.EqualFold(prev.Direction, in.Direction) &&
				strings.EqualFold(prev.Endpoint, in.Endpoint) &&
				strings.EqualFold(prev.File, in.File) && prev.Line == in.Line {
				in.ID = prev.ID
				in.CreatedAt = prev.CreatedAt
				if strings.TrimSpace(in.Status) == "" {
					in.Status = prev.Status
				}
				if strings.TrimSpace(in.Notes) == "" {
					in.Notes = prev.Notes
				}
				break
			}
		}
	}
	if in.CreatedAt == "" {
		in.CreatedAt = now
	}
	if strings.TrimSpace(in.Status) == "" {
		if len(in.Flow) > 0 || strings.TrimSpace(in.Sink) != "" || strings.TrimSpace(in.SinkFile) != "" {
			in.Status = "flow_traced"
		} else {
			in.Status = "mapped"
		}
	}
	in.UpdatedAt = now
	if err := s.appendJSONL(s.inputPath, in); err != nil {
		return Input{}, err
	}
	return in, nil
}

// inputFlowTraced reports whether the input has a recorded source-to-sink
// trace (flow steps or at least a sink location).
func inputFlowTraced(in Input) bool {
	return len(in.Flow) > 0 || strings.TrimSpace(in.Sink) != "" || strings.TrimSpace(in.SinkFile) != ""
}

// inputTriaged reports whether the input has a final disposition for the
// input-focused run gate.
func inputTriaged(in Input) bool {
	switch strings.ToLower(strings.TrimSpace(in.Status)) {
	case "safe", "not_attackable", "vulnerable":
		return true
	}
	return false
}

func samePath(a, b string) bool {
	return strings.EqualFold(strings.TrimRight(a, "/"), strings.TrimRight(b, "/"))
}

func newRecordEndpointTool(store *surfaceStore) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "RecordEndpoint",
		Description: "Maps one HTTP endpoint/entry point of the target (method, path/host, parameters, auth) and writes it to the Endpoints tab. Use it while inventorying routes and API handlers.",
		Prompt:      "Provide method, path (or url), asset/host, comma-separated params, auth requirement, and the source file:line where the route/handler is defined. Re-recording the same method+path+host updates the existing row.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"method":      map[string]any{"type": "string", "description": "HTTP method (GET, POST, ...)."},
				"asset":       map[string]any{"type": "string", "description": "Host or application asset."},
				"path":        map[string]any{"type": "string", "description": "Route path, e.g. /api/users/{id}."},
				"url":         map[string]any{"type": "string", "description": "Full URL when known."},
				"params":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Parameter names accepted by the endpoint."},
				"auth":        map[string]any{"type": "string", "description": "Authentication/authorization requirement (none, user, admin, api-key, unknown)."},
				"file":        map[string]any{"type": "string", "description": "Source file where the route/handler is defined."},
				"line":        map[string]any{"type": "integer", "description": "1-based line number."},
				"description": map[string]any{"type": "string"},
				"notes":       map[string]any{"type": "string"},
			},
			"required": []any{"method", "path"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var rec Endpoint
			if err := json.Unmarshal(raw, &rec); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(rec.Method) == "" {
				return tool.Errorf("method is required"), nil
			}
			if strings.TrimSpace(rec.Path) == "" && strings.TrimSpace(rec.URL) == "" {
				return tool.Errorf("path or url is required"), nil
			}
			stored, err := store.addEndpoint(rec)
			if err != nil {
				return tool.Errorf("record endpoint: " + err.Error()), nil
			}
			return tool.Text(fmt.Sprintf("Mapped %s %s (id=%s, %d param(s)).", stored.Method, endpointTarget(stored), stored.ID, len(stored.Params))), nil
		},
	})
}

func newRecordInputTool(store *surfaceStore) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "RecordInput",
		Description: "Maps one input (direct request parameter or indirect data source) and its source-to-sink flow through the code. The Inputs tab opens the flow in a popup when the operator selects it.",
		Prompt:      "Provide name, type (query|body|json|form|header|cookie|path|file|graphql|deep-link|other), direction (direct|indirect), the endpoint it reaches, the source file:line where it enters, the sink file:line, and the ordered flow steps (file, line, function, description). Use direct for client-controlled request values; indirect for values from storage, other requests, config, env or second-order data.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":        map[string]any{"type": "string"},
				"type":        map[string]any{"type": "string", "enum": []any{"query", "body", "json", "form", "header", "cookie", "path", "file", "graphql", "deep-link", "other"}},
				"direction":   map[string]any{"type": "string", "enum": []any{"direct", "indirect"}},
				"endpoint":    map[string]any{"type": "string", "description": "Endpoint path/URL or the id returned by RecordEndpoint."},
				"endpoint_id": map[string]any{"type": "string"},
				"file":        map[string]any{"type": "string", "description": "Source file where the input enters."},
				"line":        map[string]any{"type": "integer", "description": "1-based line number where the input enters."},
				"sink":        map[string]any{"type": "string", "description": "Sink description (e.g. raw SQL query, exec, filesystem write)."},
				"sink_file":   map[string]any{"type": "string"},
				"sink_line":   map[string]any{"type": "integer"},
				"description": map[string]any{"type": "string"},
				"notes":       map[string]any{"type": "string"},
				"status":      map[string]any{"type": "string", "description": "Disposition: mapped|flow_traced|testing|safe|not_attackable|vulnerable|blocked."},
				"flow": map[string]any{
					"type":        "array",
					"description": "Ordered source-to-sink hops.",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"file":        map[string]any{"type": "string"},
							"line":        map[string]any{"type": "integer"},
							"function":    map[string]any{"type": "string"},
							"description": map[string]any{"type": "string"},
						},
						"required": []any{"file"},
					},
				},
			},
			"required": []any{"name", "direction", "file", "line"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var rec Input
			if err := json.Unmarshal(raw, &rec); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(rec.Name) == "" {
				return tool.Errorf("name is required"), nil
			}
			rec.Direction = strings.ToLower(strings.TrimSpace(rec.Direction))
			if rec.Direction != "direct" && rec.Direction != "indirect" {
				return tool.Errorf("direction must be direct or indirect"), nil
			}
			if strings.TrimSpace(rec.File) == "" {
				return tool.Errorf("file is required: the source file where the input enters"), nil
			}
			if rec.Line <= 0 {
				return tool.Errorf("line is required: the 1-based source line where the input enters"), nil
			}
			rec.Status = strings.ToLower(strings.TrimSpace(rec.Status))
			if rec.Status != "" {
				switch rec.Status {
				case "mapped", "flow_traced", "testing", "safe", "not_attackable", "vulnerable", "blocked":
				default:
					return tool.Errorf("status must be mapped|flow_traced|testing|safe|not_attackable|vulnerable|blocked"), nil
				}
			}
			stored, err := store.addInput(rec)
			if err != nil {
				return tool.Errorf("record input: " + err.Error()), nil
			}
			return tool.Text(fmt.Sprintf("Mapped %s input %q (id=%s, status=%s, %d flow step(s)).", stored.Direction, stored.Name, stored.ID, stored.Status, len(stored.Flow))), nil
		},
	})
}

func newUpdateInputStatusTool(store *surfaceStore) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "UpdateInputStatus",
		Description: "Sets the disposition of a mapped input after its source-to-sink flow was traced and tested. Use safe/not_attackable with a reason, or vulnerable after recording the finding. This drives the input-focused coverage gate.",
		Prompt:      "Provide id (i-...), status (mapped|flow_traced|testing|safe|not_attackable|vulnerable|blocked) and notes. safe and not_attackable require a reason in notes. Vulnerable findings must still pass the RecordFinding gates.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":     map[string]any{"type": "string"},
				"status": map[string]any{"type": "string", "enum": []any{"mapped", "flow_traced", "testing", "safe", "not_attackable", "vulnerable", "blocked"}},
				"notes":  map[string]any{"type": "string"},
			},
			"required": []any{"id", "status"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				ID     string `json:"id"`
				Status string `json:"status"`
				Notes  string `json:"notes"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			status := strings.ToLower(strings.TrimSpace(in.Status))
			switch status {
			case "mapped", "flow_traced", "testing", "safe", "not_attackable", "vulnerable", "blocked":
			default:
				return tool.Errorf("status must be mapped|flow_traced|testing|safe|not_attackable|vulnerable|blocked"), nil
			}
			if (status == "safe" || status == "not_attackable") && strings.TrimSpace(in.Notes) == "" {
				return tool.Errorf(fmt.Sprintf("%s requires a reason in notes", status)), nil
			}
			items, err := store.inputs()
			if err != nil {
				return tool.Errorf("read inputs: " + err.Error()), nil
			}
			var found *Input
			for i := range items {
				if items[i].ID == strings.TrimSpace(in.ID) {
					found = &items[i]
					break
				}
			}
			if found == nil {
				return tool.Errorf(fmt.Sprintf("unknown input id %q: use ListInputs", in.ID)), nil
			}
			found.Status = status
			if note := strings.TrimSpace(in.Notes); note != "" {
				found.Notes = note
			}
			updated, err := store.addInput(*found)
			if err != nil {
				return tool.Errorf("update input: " + err.Error()), nil
			}
			return tool.Text(fmt.Sprintf("Input %s (%s): status=%s", updated.ID, updated.Name, updated.Status)), nil
		},
	})
}

func endpointTarget(e Endpoint) string {
	if strings.TrimSpace(e.URL) != "" {
		return e.URL
	}
	if e.Asset != "" {
		return e.Asset + e.Path
	}
	return e.Path
}

// ---- list tools -------------------------------------------------------------

func newListEndpointsTool(store *surfaceStore) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "ListEndpoints",
		Description: "Lists the endpoints mapped so far in this session.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			items, err := store.endpoints()
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			if len(items) == 0 {
				return tool.Text("No endpoints mapped yet."), nil
			}
			b, err := json.MarshalIndent(items, "", "  ")
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			return tool.Text(string(b)), nil
		},
	})
}

func newListInputsTool(store *surfaceStore) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "ListInputs",
		Description: "Lists the direct and indirect inputs mapped so far in this session, including their source-to-sink flow.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			items, err := store.inputs()
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			if len(items) == 0 {
				return tool.Text("No inputs mapped yet."), nil
			}
			b, err := json.MarshalIndent(items, "", "  ")
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			return tool.Text(string(b)), nil
		},
	})
}
