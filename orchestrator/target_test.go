package orchestrator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/afnscbrl/Norma/agentcore"
)

func writeStateForTargetTest(t *testing.T, dir string, st State) {
	t.Helper()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "orchestration.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func newResumeOrchestrator(t *testing.T, dir, workDir, scope string) *Orchestrator {
	t.Helper()
	o, err := New(Options{
		Provider:         &fakeProvider{},
		Goal:             "audit the app",
		WorkDir:          workDir,
		Scope:            scope,
		StateDir:         dir,
		Resume:           true,
		NewWorkerSession: func(Intent, string) (*agentcore.Session, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestResumeRefusesDifferentWorkDir(t *testing.T) {
	dir := t.TempDir()
	writeStateForTargetTest(t, dir, State{
		RunID: "run-old", Goal: "audit the app", Status: StatusBlocked, WorkDir: "/work/old",
		Intents: []Intent{{ID: "i-1-1", Summary: "triage old project auth", Status: StatusPending}},
	})
	o := newResumeOrchestrator(t, dir, "/work/new", "")
	got := o.State()
	if len(got.Intents) != 0 {
		t.Fatalf("stale intents resumed across targets: %+v", got.Intents)
	}
	if got.Status != StatusRunning {
		t.Fatalf("expected a fresh running state, got %s", got.Status)
	}
	want, _ := CanonicalTarget("/work/new", "")
	if got.WorkDir != want {
		t.Fatalf("WorkDir = %q, want %q", got.WorkDir, want)
	}
}

func TestResumeRefusesDifferentScope(t *testing.T) {
	dir := t.TempDir()
	writeStateForTargetTest(t, dir, State{
		RunID: "run-old", Goal: "audit the app", Status: StatusBlocked, WorkDir: "/work/app", Scope: "a.example.com",
		Intents: []Intent{{ID: "i-1-1", Summary: "old intent", Status: StatusPending}},
	})
	o := newResumeOrchestrator(t, dir, "/work/app", "b.example.com")
	if got := o.State(); len(got.Intents) != 0 {
		t.Fatalf("intents resumed after scope change: %+v", got.Intents)
	}
}

func TestResumeAcceptsMatchingTargetRegardlessOfScopeOrder(t *testing.T) {
	dir := t.TempDir()
	writeStateForTargetTest(t, dir, State{
		RunID: "run-same", Goal: "audit the app", Status: StatusBlocked, WorkDir: "/work/app", Scope: "b.example.com, a.example.com",
		Intents: []Intent{{ID: "i-1-1", Summary: "continue me", Status: StatusPending}},
	})
	o := newResumeOrchestrator(t, dir, "/work/app", "a.example.com,b.example.com")
	got := o.State()
	if len(got.Intents) != 1 || got.Intents[0].Summary != "continue me" {
		t.Fatalf("matching target should resume, got %+v", got.Intents)
	}
}

func TestResumeBackfillsLegacyStateTarget(t *testing.T) {
	dir := t.TempDir()
	writeStateForTargetTest(t, dir, State{
		RunID: "legacy", Goal: "audit the app", Status: StatusRunning,
		Intents: []Intent{{ID: "i-1-1", Summary: "legacy work", Status: StatusPending}},
	})
	o := newResumeOrchestrator(t, dir, "/work/legacy", "")
	got := o.State()
	if len(got.Intents) != 1 {
		t.Fatalf("legacy state should resume, got %+v", got.Intents)
	}
	want, _ := CanonicalTarget("/work/legacy", "")
	if got.WorkDir != want {
		t.Fatalf("legacy WorkDir not backfilled: %q", got.WorkDir)
	}
}
