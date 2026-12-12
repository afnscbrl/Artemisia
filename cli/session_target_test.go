package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/afnscbrl/Artemisia/orchestrator"
)

func TestReconcileSessionTargetArchivesOnWorkdirChange(t *testing.T) {
	dir := t.TempDir()
	oldDir := filepath.Join(dir, "old-project")
	newDir := filepath.Join(dir, "new-project")
	if err := os.MkdirAll(oldDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(newDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sessionDir := filepath.Join(dir, "session")
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range targetScopedArtifacts {
		if err := os.WriteFile(filepath.Join(sessionDir, name), []byte("stale-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if reset, err := reconcileSessionTarget(sessionDir, oldDir, "a.example.com"); err != nil || reset != nil {
		t.Fatalf("first reconcile = %+v, %v; want no reset", reset, err)
	}
	reset, err := reconcileSessionTarget(sessionDir, newDir, "a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if reset == nil {
		t.Fatal("expected a target reset when the workdir changes")
	}
	if reset.Archive == "" {
		t.Fatal("expected an archive directory")
	}
	prev, _ := orchestrator.CanonicalTarget(oldDir, "")
	if reset.Previous != prev {
		t.Fatalf("Previous = %q, want %q", reset.Previous, prev)
	}
	for _, name := range targetScopedArtifacts {
		active := filepath.Join(sessionDir, name)
		if _, err := os.Stat(active); !os.IsNotExist(err) {
			t.Fatalf("%s was not moved out of the active session", name)
		}
		archived := filepath.Join(reset.Archive, name)
		if _, err := os.Stat(archived); err != nil {
			t.Fatalf("archived %s missing: %v", name, err)
		}
	}

	same, err := reconcileSessionTarget(sessionDir, newDir, "a.example.com")
	if err != nil || same != nil {
		t.Fatalf("same-target reconcile = %+v, %v; want no reset", same, err)
	}
}

func TestReconcileSessionTargetKeepsArtifactsWhenOnlyScopeChanges(t *testing.T) {
	dir := t.TempDir()
	workDir := filepath.Join(dir, "project")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sessionDir := filepath.Join(dir, "session")
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctxPath := filepath.Join(sessionDir, "context.md")
	if err := os.WriteFile(ctxPath, []byte("same app"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcileSessionTarget(sessionDir, workDir, "a.example.com"); err != nil {
		t.Fatal(err)
	}
	reset, err := reconcileSessionTarget(sessionDir, workDir, "a.example.com,b.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if reset != nil {
		t.Fatalf("scope change alone must not archive target artifacts: %+v", reset)
	}
	if b, err := os.ReadFile(ctxPath); err != nil || string(b) != "same app" {
		t.Fatalf("context.md changed on scope-only update: %q, %v", b, err)
	}
}

func TestReusedSessionStartsWithCleanTargetState(t *testing.T) {
	root := t.TempDir()
	sessions := filepath.Join(root, "sessions")
	oldDir := filepath.Join(root, "old")
	newDir := filepath.Join(root, "new")
	for _, d := range []string{oldDir, newDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = sessions
	cfg.WorkingDir = oldDir
	cfg.SkillsDir = ""
	cfg.RSIMode = "off"
	cfg.Sandbox = "off"
	cfg.Scope = nil
	cfg.AllowEgress = nil

	h, err := newHarnessWithProvider(cfg, "reuse", false, callbacks{}, &fakeProvider{})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.SetContext("frps login cluster trust boundary"); err != nil {
		t.Fatal(err)
	}
	sessionDir := filepath.Join(sessions, "reuse")
	if err := os.WriteFile(filepath.Join(sessionDir, "inputs.jsonl"), []byte(`{"id":"i-1797","name":"q","direction":"direct"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessionDir, "orchestration.json"), []byte(`{"goal":"old","work_dir":"`+oldDir+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}

	cfg.WorkingDir = newDir
	h2, err := newHarnessWithProvider(cfg, "reuse", false, callbacks{}, &fakeProvider{})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()

	if h2.Context() != "" {
		t.Fatalf("stale application context survived the target change: %q", h2.Context())
	}
	if h2.targetReset == nil {
		t.Fatal("expected the harness to report a target reset")
	}
	if inputs, err := h2.surface.inputs(); err != nil || len(inputs) != 0 {
		t.Fatalf("stale surface inputs survived: %d, %v", len(inputs), err)
	}
	if _, err := os.Stat(filepath.Join(sessionDir, "orchestration.json")); !os.IsNotExist(err) {
		t.Fatal("stale orchestration state was not archived")
	}
	if _, err := os.Stat(filepath.Join(h2.targetReset.Archive, "context.md")); err != nil {
		t.Fatalf("context.md not archived: %v", err)
	}
}
