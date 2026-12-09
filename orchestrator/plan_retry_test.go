package orchestrator

import (
	"context"
	"testing"
)

// An empty planner reply (reasoning models can spend the whole output budget on
// hidden reasoning and return empty content) must raise the output budget on the
// next attempt rather than retry with the same cap.
func TestPlannerEscalatesTokensOnEmptyReply(t *testing.T) {
	prov := &fakeProvider{plans: []string{"", `{"done":true,"reason":"recovered"}`}}
	o := newSteerOrch(t, prov)
	state, err := o.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != StatusDone {
		t.Fatalf("status=%s reason=%s", state.Status, state.Reason)
	}
	if len(prov.plannerTokens) < 2 {
		t.Fatalf("planner calls=%d, want >=2", len(prov.plannerTokens))
	}
	if prov.plannerTokens[1] <= prov.plannerTokens[0] {
		t.Fatalf("expected output budget to grow, got %v", prov.plannerTokens)
	}
	if prov.plannerTokens[1] > maxPlannerOutputTokens {
		t.Fatalf("budget exceeded cap: %v", prov.plannerTokens)
	}
}

// If every attempt comes back empty, the run stops (failed) after bounded retries
// instead of looping forever.
func TestPlannerGivesUpAfterRepeatedEmptyReplies(t *testing.T) {
	prov := &fakeProvider{plans: []string{"", "", ""}}
	o := newSteerOrch(t, prov)
	state, err := o.Run(context.Background())
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if state.Status != StatusFailed {
		t.Fatalf("status=%s, want failed", state.Status)
	}
	if len(prov.plannerTokens) != 3 {
		t.Fatalf("attempts=%d, want 3", len(prov.plannerTokens))
	}
	if prov.plannerTokens[2] <= prov.plannerTokens[0] {
		t.Fatalf("no escalation across attempts: %v", prov.plannerTokens)
	}
}
