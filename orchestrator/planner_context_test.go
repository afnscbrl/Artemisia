package orchestrator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/afnscbrl/Norma/llm"
)

func TestPlannerContextIsRecordedAndPersisted(t *testing.T) {
	dir := t.TempDir()
	o := &Orchestrator{opts: Options{StateDir: dir}, state: &State{RunID: "run", Goal: "goal"}}

	o.recordPlannerContext(llm.Usage{InputTokens: 1200, OutputTokens: 34})
	if got := o.PlannerContextTokens(); got != 1234 {
		t.Fatalf("PlannerContextTokens() = %d, want 1234", got)
	}
	if o.state.PlannerContextTokens != 1234 {
		t.Fatalf("state.PlannerContextTokens = %d, want 1234", o.state.PlannerContextTokens)
	}

	b, err := os.ReadFile(filepath.Join(dir, "orchestration.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	if st.PlannerContextTokens != 1234 {
		t.Fatalf("persisted planner tokens = %d, want 1234", st.PlannerContextTokens)
	}

	o.recordPlannerContext(llm.Usage{})
	if got := o.PlannerContextTokens(); got != 1234 {
		t.Fatalf("zero usage must not reset the gauge, got %d", got)
	}
}
