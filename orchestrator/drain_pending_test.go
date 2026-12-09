package orchestrator

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A resumed run may carry pending intents from an earlier round. They must be
// executed BEFORE the planner is asked to plan the next round, so the planner
// sees settled results and no old work runs behind the new plan.
func TestPendingIntentsFinishBeforePlanning(t *testing.T) {
	dir := t.TempDir()
	st := State{
		RunID:           "run-drain",
		Goal:            "drain test",
		Status:          StatusRunning,
		Round:           1,
		MaxRounds:       3,
		MaxTotalIntents: 10,
		Intents: []Intent{{
			ID: "i-1", Turn: 1, Summary: "old pending work", Status: StatusPending,
		}},
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "orchestration.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}

	prov := &fakeProvider{plans: []string{`{"done":true,"reason":"ok"}`}}
	findings := &fakeFindings{}
	o, err := New(Options{
		Provider:          prov,
		Goal:              "drain test",
		StateDir:          dir,
		Resume:            true,
		MaxRounds:         3,
		MaxWorkers:        1,
		NewWorkerSession:  workerFactory(t, prov, findings),
		FindingsForIntent: findings.forIntent,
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
	if state.Intents[0].Status != StatusDone {
		t.Fatalf("pending intent status=%s, want done", state.Intents[0].Status)
	}
	if len(prov.prompts) == 0 {
		t.Fatal("planner was never called")
	}
	if first := prov.prompts[0]; !strings.Contains(first, "old pending work") || !strings.Contains(first, "done") {
		t.Fatalf("planner did not see the settled intent:\n%s", first)
	}
}
