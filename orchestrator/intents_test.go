package orchestrator

import (
	"testing"

	"github.com/afnscbrl/Norma/agentcore"
)

func newIntentOrch(t *testing.T, cap int) *Orchestrator {
	t.Helper()
	o, err := New(Options{
		Provider:           &fakeProvider{},
		Goal:               "g",
		StateDir:           t.TempDir(),
		RunID:              "run-intents",
		MaxIntentsPerRound: cap,
		NewWorkerSession:   func(Intent, string) (*agentcore.Session, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func sixIntentPlan(t *testing.T) planResponse {
	t.Helper()
	resp, err := parsePlan(`{"done":false,"intents":[
		{"summary":"a"},{"summary":"b"},{"summary":"c"},
		{"summary":"d"},{"summary":"e"},{"summary":"f"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestNoPerRoundIntentCapByDefault(t *testing.T) {
	o := newIntentOrch(t, 0)
	if o.opts.MaxIntentsPerRound != 0 {
		t.Fatalf("default cap = %d, want 0 (no per-round limit)", o.opts.MaxIntentsPerRound)
	}
	o.applyPlan(sixIntentPlan(t))
	if got := len(o.State().Intents); got != 6 {
		t.Fatalf("intents added = %d, want 6 with no per-round cap", got)
	}
}

func TestExplicitIntentCapRespected(t *testing.T) {
	o := newIntentOrch(t, 2)
	if o.opts.MaxIntentsPerRound != 2 {
		t.Fatalf("cap = %d, want 2", o.opts.MaxIntentsPerRound)
	}
	o.applyPlan(sixIntentPlan(t))
	if got := len(o.State().Intents); got != 2 {
		t.Fatalf("intents added = %d, want 2 (explicit --intents)", got)
	}
}
