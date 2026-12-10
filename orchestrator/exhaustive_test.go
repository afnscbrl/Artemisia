package orchestrator

import (
	"context"
	"strings"
	"testing"
)

func TestExhaustiveDefersDoneUntilCoverageComplete(t *testing.T) {
	prov := &fakeProvider{plans: []string{
		`{"done":true,"reason":"early"}`,
		`{"done":true,"reason":"covered"}`,
	}}
	findings := &fakeFindings{}
	var events []Event
	coverage := func() CoverageReport {
		prov.mu.Lock()
		calls := prov.planCalls
		prov.mu.Unlock()
		read := 0
		if calls >= 2 {
			read = 1
		}
		rep := CoverageReport{
			Indexed: true, TotalFiles: 1, TotalLines: 10,
			ReadFiles: read, ReadLines: read * 10,
		}
		if read == 0 {
			rep.UnreadFiles = []string{"a.go"}
			rep.UntestedFiles = []string{"a.go"}
		}
		return rep
	}
	o, err := New(Options{
		Provider:          prov,
		Goal:              "cover the app",
		StateDir:          t.TempDir(),
		RunID:             "run-exhaustive-gate",
		MaxWorkers:        1,
		NewWorkerSession:  workerFactory(t, prov, findings),
		FindingsForIntent: findings.forIntent,
		Exhaustive:        true,
		Coverage:          coverage,
		OnEvent:           func(ev Event) { events = append(events, ev) },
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
		t.Fatalf("round=%d, want 2 (early done must be deferred)", state.Round)
	}
	if prov.planCalls != 2 {
		t.Fatalf("planner calls=%d, want 2", prov.planCalls)
	}
	if len(prov.prompts) < 2 || !strings.Contains(prov.prompts[1], "Codebase coverage") ||
		!strings.Contains(prov.prompts[1], "Unread source files") ||
		!strings.Contains(prov.prompts[1], "a.go") {
		t.Fatalf("second planner prompt missing coverage backlog:\n%s", strings.Join(prov.prompts, "\n---\n"))
	}
	deferred := false
	for _, ev := range events {
		if ev.Kind == "extend" && strings.Contains(ev.Message, "done deferred") {
			deferred = true
		}
	}
	if !deferred {
		t.Fatalf("expected a deferred-done event, got %+v", events)
	}
	if !strings.Contains(state.Reason, "coverage: 1/1 source files reviewed") {
		t.Fatalf("done reason missing coverage summary: %q", state.Reason)
	}
}

func TestExhaustiveExtendsPastHardBudgetCaps(t *testing.T) {
	prov := &fakeProvider{plans: []string{
		`{"done":false,"intents":[{"summary":"review a"}]}`,
		`{"done":false,"intents":[{"summary":"review b"}]}`,
		`{"done":false,"intents":[{"summary":"review c"}]}`,
		`{"done":true,"reason":"all covered"}`,
	}}
	findings := &fakeFindings{}
	o, err := New(Options{
		Provider:          prov,
		Goal:              "cover the app",
		StateDir:          t.TempDir(),
		RunID:             "run-exhaustive-budget",
		MaxRounds:         1,
		MaxTotalIntents:   1,
		MaxWorkers:        1,
		NewWorkerSession:  workerFactory(t, prov, findings),
		FindingsForIntent: findings.forIntent,
		Exhaustive:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if o.opts.MaxRoundsHard != exhaustiveBudgetCeiling || o.opts.MaxTotalIntentsHard != exhaustiveBudgetCeiling {
		t.Fatalf("hard caps not lifted: rounds=%d intents=%d", o.opts.MaxRoundsHard, o.opts.MaxTotalIntentsHard)
	}
	state, err := o.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != StatusDone {
		t.Fatalf("status=%s reason=%s", state.Status, state.Reason)
	}
	if len(state.Intents) != 3 {
		t.Fatalf("intents=%d, want 3 (budget must grow in exhaustive mode)", len(state.Intents))
	}
	if state.Round < 3 {
		t.Fatalf("round=%d, want >= 3", state.Round)
	}
	if state.MaxTotalIntents <= 1 {
		t.Fatalf("MaxTotalIntents=%d, want > 1", state.MaxTotalIntents)
	}
}

func TestExhaustiveStallsOutWhenPlannerCannotProgress(t *testing.T) {
	prov := &fakeProvider{plans: []string{
		`{"done":true,"reason":"early 1"}`,
		`{"done":true,"reason":"early 2"}`,
		`{"done":true,"reason":"early 3"}`,
	}}
	coverage := func() CoverageReport {
		return CoverageReport{
			Indexed: true, TotalFiles: 2, TotalLines: 10,
			UnreadFiles: []string{"a.go", "b.go"},
		}
	}
	o, err := New(Options{
		Provider:         prov,
		Goal:             "cover the app",
		StateDir:         t.TempDir(),
		RunID:            "run-exhaustive-stall",
		MaxWorkers:       1,
		NewWorkerSession: workerFactory(t, prov, &fakeFindings{}),
		Exhaustive:       true,
		Coverage:         coverage,
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := o.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != StatusBlocked {
		t.Fatalf("status=%s, want blocked after the stall limit", state.Status)
	}
	if prov.planCalls != exhaustiveStallLimit {
		t.Fatalf("planner calls=%d, want %d", prov.planCalls, exhaustiveStallLimit)
	}
	if !strings.Contains(state.Reason, "before covering the source tree") {
		t.Fatalf("blocked reason missing coverage explanation: %q", state.Reason)
	}
}
