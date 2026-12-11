package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestFindingStore(t *testing.T) *findingStore {
	t.Helper()
	dir := t.TempDir()
	return &findingStore{
		path:       filepath.Join(dir, "findings.jsonl"),
		retestPath: filepath.Join(dir, "retests.jsonl"),
		reportDir:  filepath.Join(dir, "findings"),
	}
}

func TestFindingReportRewrittenOnRevalidation(t *testing.T) {
	store := newTestFindingStore(t)
	rec, err := store.add(Finding{
		Title:       "SQL injection in login",
		Severity:    "high",
		Description: "user input reaches a concatenated query",
		File:        "app/auth/login.go",
		Line:        88,
		Endpoint:    "/login",
	})
	if err != nil {
		t.Fatal(err)
	}

	path := store.reportPathFor(rec)
	report := readFile(t, path)
	if !strings.Contains(report, "app/auth/login.go:88") {
		t.Fatalf("report missing file:line:\n%s", report)
	}
	if !strings.Contains(report, "No retests recorded yet.") {
		t.Fatalf("report should start with no retests:\n%s", report)
	}

	if _, err := store.addRetest(rec.ID, "reproduced", "still returns the other tenant's row"); err != nil {
		t.Fatal(err)
	}
	report = readFile(t, path)
	if !strings.Contains(report, "reproduced") || !strings.Contains(report, "still returns the other tenant's row") {
		t.Fatalf("report missing retest verdict:\n%s", report)
	}

	if _, _, err := store.setStatus(rec.ID, "false_positive", "reviewed"); err != nil {
		t.Fatal(err)
	}
	report = readFile(t, path)
	if !strings.Contains(report, "false_positive") {
		t.Fatalf("report missing updated status:\n%s", report)
	}
}

func TestRecordFindingRequiresFileAndLine(t *testing.T) {
	store := newTestFindingStore(t)
	tl := newRecordFindingTool(store, nil)

	cases := []string{
		`{"title":"x","severity":"high","description":"d"}`,
		`{"title":"x","severity":"high","description":"d","file":"app/x.go"}`,
		`{"title":"x","severity":"high","description":"d","line":10}`,
	}
	for _, raw := range cases {
		res, err := tl.Call(context.Background(), json.RawMessage(raw), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Fatalf("expected rejection for %s, got %q", raw, res.Flatten())
		}
	}

	res, err := tl.Call(context.Background(), json.RawMessage(`{"title":"x","severity":"high","description":"d","file":"app/x.go","line":10,"evidence":"static trace","proof_basis":"static","impact":"demonstrated impact"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("valid finding rejected: %s", res.Flatten())
	}
	items, err := store.list("")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("findings = %d, want 1", len(items))
	}
	if _, err := os.Stat(store.reportPathFor(items[0])); err != nil {
		t.Fatalf("report not written: %v", err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func TestRecordFindingQualityGates(t *testing.T) {
	store := newTestFindingStore(t)
	tl := newRecordFindingTool(store, nil)
	cases := []string{
		`{"title":"x","severity":"high","description":"d","file":"a.go","line":1}`,
		`{"title":"x","severity":"high","description":"d","file":"a.go","line":1,"evidence":"e","proof_basis":"executed"}`,
		`{"title":"x","severity":"high","description":"d","file":"a.go","line":1,"evidence":"e","proof_basis":"inconclusive"}`,
	}
	for _, raw := range cases {
		res, err := tl.Call(context.Background(), json.RawMessage(raw), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Fatalf("gate accepted invalid finding: %s", raw)
		}
	}
}
