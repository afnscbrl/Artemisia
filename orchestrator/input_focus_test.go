package orchestrator

import (
	"context"
	"strings"
	"testing"
)

func TestInputFocusDefersDoneUntilInputsTriaged(t *testing.T) {
	prov := &fakeProvider{plans: []string{
		`{"done":false,"intents":[{"summary":"trace input i-1","rationale":"source-to-sink","inputs":["i-1"]}]}`,
		`{"done":true,"reason":"all inputs triaged"}`,
	}}
	inputs := func() InputReport {
		prov.mu.Lock()
		calls := prov.planCalls
		prov.mu.Unlock()
		if calls >= 2 {
			return InputReport{
				Total: 1, Direct: 1, FlowTraced: 1, Triaged: 1,
				All: []InputRef{{ID: "i-1", Name: "id", Direction: "direct", Status: "safe"}},
			}
		}
		return InputReport{
			Total: 1, Direct: 1,
			All:       []InputRef{{ID: "i-1", Name: "id", Direction: "direct", Status: "mapped"}},
			Untraced:  []InputRef{{ID: "i-1", Name: "id", Direction: "direct", Status: "mapped"}},
			Untriaged: []InputRef{{ID: "i-1", Name: "id", Direction: "direct", Status: "mapped"}},
		}
	}
	o, err := New(Options{
		Provider:          prov,
		Goal:              "map and test inputs",
		StateDir:          t.TempDir(),
		RunID:             "run-input-gate",
		MaxWorkers:        1,
		NewWorkerSession:  workerFactory(t, prov, &fakeFindings{}),
		FindingsForIntent: (&fakeFindings{}).forIntent,
		Exhaustive:        true,
		InputFocus:        true,
		Inputs:            inputs,
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := o.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != StatusDone {
		t.Fatalf("status=%s reason=%s", state.Status, state.Reason)
	}
	if state.Round != 2 {
		t.Fatalf("round=%d, want 2 (input gate should defer early done)", state.Round)
	}
	if len(state.Intents) != 1 || len(state.Intents[0].InputIDs) != 1 || state.Intents[0].InputIDs[0] != "i-1" {
		t.Fatalf("input IDs not persisted: %+v", state.Intents)
	}
	if len(prov.prompts) == 0 || !strings.Contains(prov.prompts[0], "# Input inventory") {
		t.Fatalf("planner prompt missing input inventory:\n%s", strings.Join(prov.prompts, "\n---\n"))
	}
	if !strings.Contains(prov.prompts[0], "Untraced inputs") || !strings.Contains(prov.prompts[0], "Untriaged inputs") {
		t.Fatalf("planner prompt missing input backlog:\n%s", prov.prompts[0])
	}
	if !strings.Contains(state.Reason, "inputs: 1/1 triaged") {
		t.Fatalf("done reason missing input summary: %q", state.Reason)
	}
}

func TestInputFocusAcceptsNoInputsFact(t *testing.T) {
	prov := &fakeProvider{plans: []string{
		`{"done":true,"reason":"no inputs","facts":["NO_INPUTS: target has no user-controllable inputs"]}`,
	}}
	o, err := New(Options{
		Provider:          prov,
		Goal:              "map inputs",
		StateDir:          t.TempDir(),
		RunID:             "run-no-inputs",
		MaxWorkers:        1,
		NewWorkerSession:  workerFactory(t, prov, &fakeFindings{}),
		FindingsForIntent: (&fakeFindings{}).forIntent,
		InputFocus:        true,
		Inputs:            func() InputReport { return InputReport{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := o.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != StatusDone {
		t.Fatalf("status=%s reason=%s", state.Status, state.Reason)
	}
}
