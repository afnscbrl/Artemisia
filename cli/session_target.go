package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/afnscbrl/Artemisia/orchestrator"
)

// sessionTarget is the persisted engagement identity of a session. The target
// tree is the primary key: a session id reused against another working
// directory must not inherit the previous project's context, surface map,
// coverage or planner state.
type sessionTarget struct {
	WorkDir   string `json:"work_dir"`
	Scope     string `json:"scope,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

// sessionTargetReset describes the archive performed when a session is opened
// against a different target tree.
type sessionTargetReset struct {
	Previous string
	Archive  string
}

// targetScopedArtifacts are the per-engagement files that must never leak from
// one target into another. They are archived (never deleted) under
// <session>/archive/<timestamp>/.
var targetScopedArtifacts = []string{
	"context.md",
	"inputs.jsonl",
	"endpoints.jsonl",
	"coverage.jsonl",
	"orchestration.json",
}

// reconcileSessionTarget records the session's current target and, when the
// working directory changed since the last run, archives the engagement state
// so the planner/workers never see stale intents, context or surface inputs.
func reconcileSessionTarget(sessionDir, workDir, scope string) (*sessionTargetReset, error) {
	sessionDir = strings.TrimSpace(sessionDir)
	if sessionDir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		return nil, err
	}
	curWork, curScope := orchestrator.CanonicalTarget(workDir, scope)
	target := sessionTarget{
		WorkDir:   curWork,
		Scope:     curScope,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	path := filepath.Join(sessionDir, "target.json")
	prev, err := readSessionTarget(path)
	if err != nil {
		return nil, err
	}

	var reset *sessionTargetReset
	if strings.TrimSpace(prev.WorkDir) != "" {
		prevWork, _ := orchestrator.CanonicalTarget(prev.WorkDir, "")
		if prevWork != curWork {
			archive, err := archiveTargetState(sessionDir)
			if err != nil {
				return nil, err
			}
			reset = &sessionTargetReset{Previous: prevWork, Archive: archive}
			log.Printf("[session] target changed from %q to %q: archived prior engagement state at %q", prevWork, curWork, archive)
		}
	}
	if err := writeSessionTarget(path, target); err != nil {
		return nil, err
	}
	return reset, nil
}

func readSessionTarget(path string) (sessionTarget, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return sessionTarget{}, nil
	}
	if err != nil {
		return sessionTarget{}, err
	}
	var t sessionTarget
	if err := json.Unmarshal(b, &t); err != nil {
		return sessionTarget{}, fmt.Errorf("read %s: %w (remove the file to start a clean session target)", path, err)
	}
	return t, nil
}

func writeSessionTarget(path string, t sessionTarget) error {
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// archiveTargetState moves the per-target artifacts into a timestamped archive
// directory and returns its path ("" when there was nothing to move).
func archiveTargetState(sessionDir string) (string, error) {
	dest := filepath.Join(sessionDir, "archive", time.Now().UTC().Format("20060102T150405.000000000Z"))
	moved := false
	for _, name := range targetScopedArtifacts {
		src := filepath.Join(sessionDir, name)
		if _, err := os.Stat(src); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", err
		}
		if !moved {
			if err := os.MkdirAll(dest, 0o700); err != nil {
				return "", err
			}
			moved = true
		}
		if err := os.Rename(src, filepath.Join(dest, name)); err != nil {
			return "", err
		}
	}
	if !moved {
		return "", nil
	}
	return dest, nil
}
