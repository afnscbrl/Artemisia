package orchestrator

import (
	"context"
	"testing"

	"github.com/afnscbrl/Norma/agentcore"
)

func TestPausePersistsAndResumes(t *testing.T) {
	dir := t.TempDir()
	newOpts := func(resume bool) Options {
		return Options{
			Provider:         &fakeProvider{},
			Goal:             "pause test",
			StateDir:         dir,
			RunID:            "run-pause",
			Resume:           resume,
			Memory:           &fakeMemory{},
			NewWorkerSession: func(Intent, string) (*agentcore.Session, error) { return nil, nil },
		}
	}
	o, err := New(newOpts(false))
	if err != nil {
		t.Fatal(err)
	}
	o.Pause()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	state, err := o.finishCanceled(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != StatusPaused {
		t.Fatalf("paused state = %q, want %q", state.Status, StatusPaused)
	}
	reopened, err := New(newOpts(true))
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.State().Status; got != StatusPaused {
		t.Fatalf("resumed state = %q, want %q", got, StatusPaused)
	}
}
