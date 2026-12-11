package cli

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/afnscbrl/Norma/tool"
)

func TestInputReportAndStatusUpdate(t *testing.T) {
	_, h := newTestTUI(t)
	defer h.Close()

	if _, err := h.surface.addInput(Input{
		Name: "id", Direction: "direct", Endpoint: "/users/{id}", File: "handlers.go", Line: 10, Status: "mapped",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.surface.addInput(Input{
		Name: "tenant", Direction: "indirect", File: "db.go", Line: 20,
		Sink: "SQL query", SinkFile: "db.go", SinkLine: 30,
		Flow: []FlowStep{{File: "db.go", Line: 20, Function: "loadTenant"}},
	}); err != nil {
		t.Fatal(err)
	}
	rep := h.inputReport(10)
	if rep.Total != 2 || rep.Direct != 1 || rep.Indirect != 1 {
		t.Fatalf("counts = %+v", rep)
	}
	if rep.FlowTraced != 1 || rep.Triaged != 0 || len(rep.Untraced) != 1 || len(rep.Untriaged) != 2 {
		t.Fatalf("report = %+v", rep)
	}
	var id string
	for _, r := range rep.All {
		if r.Name == "id" {
			id = r.ID
		}
	}
	if id == "" {
		t.Fatal("input id missing")
	}
	update := newUpdateInputStatusTool(h.surface)
	// safe/not_attackable require a reason.
	res, err := update.Call(context.Background(), json.RawMessage(`{"id":"`+id+`","status":"safe"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatal("safe status without notes was accepted")
	}
	res, err = update.Call(context.Background(), json.RawMessage(`{"id":"`+id+`","status":"safe","notes":"server enforces tenant ownership; no bypass found"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("safe status rejected: %s", res.Flatten())
	}
	rep = h.inputReport(10)
	if rep.Triaged != 1 || len(rep.Untriaged) != 1 {
		t.Fatalf("after triage = %+v", rep)
	}
}

func TestRecordInputDefaultsFlowStatus(t *testing.T) {
	store := &surfaceStore{
		endpointPath: t.TempDir() + "/endpoints.jsonl",
		inputPath:    t.TempDir() + "/inputs.jsonl",
	}
	tl := newRecordInputTool(store)
	raw, _ := json.Marshal(map[string]any{
		"name": "q", "direction": "direct", "file": "a.go", "line": 3,
		"sink": "raw SQL", "flow": []map[string]any{{"file": "a.go", "line": 3}},
	})
	res, err := tl.Call(context.Background(), raw, &tool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("record input: %s", res.Flatten())
	}
	items, err := store.inputs()
	if err != nil || len(items) != 1 {
		t.Fatalf("inputs=%d err=%v", len(items), err)
	}
	if items[0].Status != "flow_traced" {
		t.Fatalf("status = %q, want flow_traced", items[0].Status)
	}
}
