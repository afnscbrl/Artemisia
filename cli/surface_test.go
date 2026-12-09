package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func newTestSurface(t *testing.T) *surfaceStore {
	t.Helper()
	dir := t.TempDir()
	return &surfaceStore{
		endpointPath: filepath.Join(dir, "endpoints.jsonl"),
		inputPath:    filepath.Join(dir, "inputs.jsonl"),
	}
}

func TestSurfaceStoreDedupAndFlow(t *testing.T) {
	s := newTestSurface(t)

	e1, err := s.addEndpoint(Endpoint{Method: "GET", Asset: "app.example.com", Path: "/api/users/{id}"})
	if err != nil {
		t.Fatal(err)
	}
	e2, err := s.addEndpoint(Endpoint{Method: "get", Asset: "app.example.com", Path: "/api/users/{id}", Params: []string{"id"}})
	if err != nil {
		t.Fatal(err)
	}
	if e1.ID != e2.ID {
		t.Fatalf("dedup failed: %s vs %s", e1.ID, e2.ID)
	}
	eps, err := s.endpoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 1 || len(eps[0].Params) != 1 {
		t.Fatalf("endpoints = %+v", eps)
	}

	in := Input{
		Name: "id", Direction: "direct", Type: "path", Endpoint: "/api/users/{id}",
		File: "handlers/users.go", Line: 42, Sink: "SQL query", SinkFile: "repositories/users.go", SinkLine: 88,
		Flow: []FlowStep{
			{File: "handlers/users.go", Line: 42, Function: "GetUser", Description: "reads the path id"},
			{File: "repositories/users.go", Line: 88, Function: "ByID", Description: "concatenates into SQL"},
		},
	}
	i1, err := s.addInput(in)
	if err != nil {
		t.Fatal(err)
	}
	i2, err := s.addInput(in)
	if err != nil {
		t.Fatal(err)
	}
	if i1.ID != i2.ID {
		t.Fatalf("input dedup failed: %s vs %s", i1.ID, i2.ID)
	}
	ins, err := s.inputs()
	if err != nil {
		t.Fatal(err)
	}
	if len(ins) != 1 || len(ins[0].Flow) != 2 {
		t.Fatalf("inputs = %+v", ins)
	}
}

func TestRecordEndpointAndInputTools(t *testing.T) {
	s := newTestSurface(t)

	epTool := newRecordEndpointTool(s)
	res, err := epTool.Call(context.Background(), json.RawMessage(`{"method":"POST","path":"/api/refunds","file":"handlers/refunds.go","line":12}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("endpoint rejected: %s", res.Flatten())
	}

	inTool := newRecordInputTool(s)
	bad, err := inTool.Call(context.Background(), json.RawMessage(`{"name":"amount","direction":"direct"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bad.IsError {
		t.Fatal("input without file/line should be rejected")
	}
	good, err := inTool.Call(context.Background(), json.RawMessage(`{"name":"amount","direction":"direct","file":"handlers/refunds.go","line":20,"flow":[{"file":"handlers/refunds.go","line":20}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if good.IsError {
		t.Fatalf("valid input rejected: %s", good.Flatten())
	}
}

func TestTUISurfaceTabsAndFlowPopup(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()

	if _, err := h.surface.addEndpoint(Endpoint{Method: "GET", Asset: "app.example.com", Path: "/api/users/{id}", File: "handlers/users.go", Line: 30}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.surface.addInput(Input{
		Name: "id", Direction: "direct", Type: "path", Endpoint: "/api/users/{id}",
		File: "handlers/users.go", Line: 42, Sink: "SQL query", SinkFile: "repositories/users.go", SinkLine: 88,
		Flow: []FlowStep{
			{File: "handlers/users.go", Line: 42, Function: "GetUser", Description: "reads the path id"},
			{File: "repositories/users.go", Line: 88, Function: "ByID", Description: "concatenates into SQL"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	m.snapshot()

	m.setTab(tabEndpoints)
	if view := m.View(); !strings.Contains(view, "/api/users/{id}") || !strings.Contains(view, "handlers/users") {
		t.Fatalf("endpoints view:\n%s", view)
	}

	m.setTab(tabInputs)
	if view := m.View(); !strings.Contains(view, "id") || !strings.Contains(view, "direct") {
		t.Fatalf("inputs view:\n%s", view)
	}
	m.inputCursor = 0
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.modal == nil || m.modal.Kind != modalInputFlow {
		t.Fatalf("input flow popup did not open: %+v", m.modal)
	}
	view := m.View()
	for _, want := range []string{"Flow (source → sink)", "handlers/users.go:42", "repositories/users.go:88"} {
		if !strings.Contains(view, want) {
			t.Fatalf("flow popup missing %q:\n%s", want, view)
		}
	}
}
