package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/afnscbrl/Norma/agentcore"
)

func newSteerOrch(t *testing.T, prov *fakeProvider) *Orchestrator {
	t.Helper()
	o, err := New(Options{
		Provider:         prov,
		Goal:             "g",
		StateDir:         t.TempDir(),
		RunID:            "run-steer",
		MaxRounds:        1,
		MaxWorkers:       1,
		NewWorkerSession: func(Intent, string) (*agentcore.Session, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestOperatorSteerReachesPlannerAndWorkerPrompts(t *testing.T) {
	o := newSteerOrch(t, &fakeProvider{})
	o.Steer("focus on the authorization layer")

	if in := o.plannerInput(); !strings.Contains(in, "Operator messages") || !strings.Contains(in, "focus on the authorization layer") {
		t.Fatalf("planner input missing the operator steer:\n%s", in)
	}
	if ws := o.workerSystem(Intent{Summary: "probe"}); !strings.Contains(ws, "focus on the authorization layer") {
		t.Fatalf("worker prompt missing the operator steer:\n%s", ws)
	}
}

func TestOperatorSteerIsBounded(t *testing.T) {
	o := newSteerOrch(t, &fakeProvider{})
	for i := 0; i < maxSteerNotes+5; i++ {
		o.Steer(fmt.Sprintf("note-%d", i))
	}
	notes := o.operatorNotes()
	if len(notes) != maxSteerNotes {
		t.Fatalf("notes=%d, want %d (bounded)", len(notes), maxSteerNotes)
	}
	if notes[len(notes)-1] != fmt.Sprintf("note-%d", maxSteerNotes+4) {
		t.Fatalf("newest note was lost: %v", notes)
	}
}

func TestSteerDeliveredToPlanningRound(t *testing.T) {
	prov := &fakeProvider{plans: []string{`{"done":true,"reason":"ok"}`}}
	o := newSteerOrch(t, prov)
	o.Steer("only test /login first")
	if _, err := o.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range prov.prompts {
		if strings.Contains(p, "only test /login first") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("planner never saw the operator steer; prompts=%v", prov.prompts)
	}
}
