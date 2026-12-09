package orchestrator

import (
	"context"
	"testing"

	"github.com/afnscbrl/Norma/agentcore"
)

func TestRoundsExtendBeyondSoftCap(t *testing.T) {
	o, err := New(Options{
		Provider:         &fakeProvider{},
		Goal:             "g",
		StateDir:         t.TempDir(),
		RunID:            "run-extend-rounds",
		MaxRounds:        1,
		MaxWorkers:       1,
		NewWorkerSession: func(Intent, string) (*agentcore.Session, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if o.opts.MaxRoundsHard <= o.opts.MaxRounds {
		t.Fatalf("hard cap %d must exceed soft %d", o.opts.MaxRoundsHard, o.opts.MaxRounds)
	}
	if !o.extendRounds() {
		t.Fatal("first extension should succeed")
	}
	if got := o.State().MaxRounds; got != 3 {
		t.Fatalf("after first extend MaxRounds=%d, want 3", got)
	}
	if !o.extendRounds() {
		t.Fatal("second extension should succeed")
	}
	if got := o.State().MaxRounds; got != o.opts.MaxRoundsHard {
		t.Fatalf("MaxRounds=%d, want hard cap %d", got, o.opts.MaxRoundsHard)
	}
	if o.extendRounds() {
		t.Fatal("extension past the hard cap should fail")
	}
}

func TestIntentBudgetExtendsForProposedWork(t *testing.T) {
	o, err := New(Options{
		Provider:         &fakeProvider{},
		Goal:             "g",
		StateDir:         t.TempDir(),
		RunID:            "run-extend-intents",
		MaxTotalIntents:  2,
		MaxWorkers:       1,
		NewWorkerSession: func(Intent, string) (*agentcore.Session, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := parsePlan(`{"done":false,"intents":[
		{"summary":"a"},{"summary":"b"},{"summary":"c"},{"summary":"d"},{"summary":"e"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	o.applyPlan(resp)
	st := o.State()
	if len(st.Intents) != 5 {
		t.Fatalf("intents added = %d, want 5 (budget extended)", len(st.Intents))
	}
	if st.MaxTotalIntents < 5 {
		t.Fatalf("MaxTotalIntents = %d, want >= 5 after extension", st.MaxTotalIntents)
	}
	if st.MaxTotalIntents > o.opts.MaxTotalIntentsHard {
		t.Fatalf("MaxTotalIntents %d exceeds hard cap %d", st.MaxTotalIntents, o.opts.MaxTotalIntentsHard)
	}
}

func TestRunExtendsRoundsInsteadOfBlockingAtSoftCap(t *testing.T) {
	prov := &fakeProvider{plans: []string{
		`{"done":false,"intents":[{"summary":"a"}]}`,
		`{"done":false,"intents":[{"summary":"b"}]}`,
		`{"done":true,"reason":"ok"}`,
	}}
	findings := &fakeFindings{}
	o, err := New(Options{
		Provider:           prov,
		Goal:               "g",
		StateDir:           t.TempDir(),
		RunID:              "run-extend",
		MaxRounds:          1,
		MaxIntentsPerRound: 0,
		MaxWorkers:         1,
		NewWorkerSession:   workerFactory(t, prov, findings),
		FindingsForIntent:  findings.forIntent,
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := o.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != StatusDone {
		t.Fatalf("status=%s reason=%s (run should extend, not stop at the soft cap)", state.Status, state.Reason)
	}
	if state.MaxRounds <= 1 {
		t.Fatalf("MaxRounds=%d, want > 1 (extended)", state.MaxRounds)
	}
}
