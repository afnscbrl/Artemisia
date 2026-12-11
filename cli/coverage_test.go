package cli

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afnscbrl/Norma/tool"
)

func writeCoverageFile(t *testing.T, path string, lines int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("line content\n", lines-1) + "last line"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCoverageStoreTotalFoldersAndFiles(t *testing.T) {
	dir := t.TempDir()
	writeCoverageFile(t, filepath.Join(dir, "a.go"), 10)
	writeCoverageFile(t, filepath.Join(dir, "sub", "b.go"), 20)
	writeCoverageFile(t, filepath.Join(dir, "node_modules", "ignored.js"), 10)
	writeCoverageFile(t, filepath.Join(dir, "docs", "readme.md"), 10)

	c := newCoverageStoreWithStore(dir, "")
	snap := c.Snapshot()
	if !snap.Indexed || snap.TotalLines != 30 || len(snap.Files) != 2 {
		t.Fatalf("initial snapshot = %+v", snap)
	}
	c.RecordRead(filepath.Join(dir, "a.go"), 1, 10)
	snap = c.Snapshot()
	if snap.ReadLines != 10 || math.Abs(snap.Percent-33.333) > 1 {
		t.Fatalf("after a.go = %+v", snap)
	}
	c.RecordRead("sub/b.go", 1, 5)
	snap = c.Snapshot()
	if snap.ReadLines != 15 || math.Abs(snap.Percent-50) > 0.01 {
		t.Fatalf("after partial b.go = %+v", snap)
	}
	// Overlapping range must not double count.
	c.RecordRead("a.go", 5, 20)
	if snap = c.Snapshot(); snap.ReadLines != 15 {
		t.Fatalf("overlap double counted: %+v", snap)
	}
	// Complete the second file.
	c.RecordRead("sub/b.go", 1, 20)
	snap = c.Snapshot()
	if snap.ReadLines != 30 || snap.Percent != 100 {
		t.Fatalf("complete read = %+v", snap)
	}
	var root, sub coverageDirStat
	for _, d := range snap.Dirs {
		switch d.Rel {
		case ".":
			root = d
		case "sub":
			sub = d
		}
	}
	if root.Percent != 100 || sub.Percent != 100 {
		t.Fatalf("folder coverage root=%+v sub=%+v", root, sub)
	}
}

func TestCoverageReadToolRecordsRanges(t *testing.T) {
	dir := t.TempDir()
	writeCoverageFile(t, filepath.Join(dir, "a.go"), 10)
	c := newCoverageStoreWithStore(dir, "")
	read := wrapCoverageRead(tool.NewRead(), c)
	raw, _ := json.Marshal(map[string]any{"file_path": "a.go", "offset": 1, "limit": 4})
	res, err := read.Call(context.Background(), raw, &tool.ToolContext{WorkingDir: dir})
	if err != nil || res.IsError {
		t.Fatalf("read failed: err=%v result=%s", err, res.Flatten())
	}
	snap := c.Snapshot()
	if snap.ReadLines != 4 || math.Abs(snap.Percent-40) > 0.01 {
		t.Fatalf("read wrapper coverage = %+v", snap)
	}
}

func TestCoveragePersistsAcrossResume(t *testing.T) {
	dir := t.TempDir()
	writeCoverageFile(t, filepath.Join(dir, "a.go"), 10)
	storePath := filepath.Join(t.TempDir(), "coverage.jsonl")
	first := newCoverageStoreWithStore(dir, storePath)
	first.RecordRead("a.go", 1, 5)
	if snap := first.Snapshot(); snap.ReadLines != 5 {
		t.Fatalf("first coverage = %+v", snap)
	}
	second := newCoverageStoreWithStore(dir, storePath)
	snap := second.Snapshot()
	if snap.ReadLines != 5 || math.Abs(snap.Percent-50) > 0.01 {
		t.Fatalf("reloaded coverage = %+v", snap)
	}
}

func TestCoverageSnapshotTestedLocations(t *testing.T) {
	dir := t.TempDir()
	writeCoverageFile(t, filepath.Join(dir, "a.go"), 10)
	writeCoverageFile(t, filepath.Join(dir, "sub", "b.go"), 20)
	c := newCoverageStoreWithStore(dir, "")
	c.RecordRead("a.go", 1, 10)

	snap := c.SnapshotWithTested([]coverageLocation{
		{File: "a.go", Line: 2},
		{File: filepath.Join(dir, "a.go"), Line: 2}, // duplicate, must not double count
		{File: "a.go", Line: 5},
		{File: "sub/b.go", Line: 1},
		{File: "a.go", Line: 0},       // invalid
		{File: "missing.go", Line: 1}, // unknown file
	})
	if snap.TestedLines != 3 || snap.TotalLines != 30 || math.Abs(snap.TestedPercent-10) > 0.01 {
		t.Fatalf("tested totals = %+v", snap)
	}
	if snap.ReadLines != 10 || math.Abs(snap.Percent-33.333) > 1 {
		t.Fatalf("read totals changed = %+v", snap)
	}
	var a, b coverageFileStat
	for _, f := range snap.Files {
		switch f.Rel {
		case "a.go":
			a = f
		case "sub/b.go":
			b = f
		}
	}
	if a.TestedLines != 2 || math.Abs(a.TestedPercent-20) > 0.01 {
		t.Fatalf("a.go tested = %+v", a)
	}
	if b.TestedLines != 1 || math.Abs(b.TestedPercent-5) > 0.01 {
		t.Fatalf("b.go tested = %+v", b)
	}
	var root, sub coverageDirStat
	for _, d := range snap.Dirs {
		switch d.Rel {
		case ".":
			root = d
		case "sub":
			sub = d
		}
	}
	if math.Abs(root.TestedPercent-10) > 0.01 || math.Abs(sub.TestedPercent-5) > 0.01 {
		t.Fatalf("folder tested root=%+v sub=%+v", root, sub)
	}
	if plain := c.Snapshot(); plain.TestedLines != 0 || plain.TestedPercent != 0 {
		t.Fatalf("plain snapshot should not report tested lines: %+v", plain)
	}
}

func TestAppCoverageReport(t *testing.T) {
	_, h := newTestTUI(t)
	defer h.Close()
	path := filepath.Join(h.cfg.WorkingDir, "a.go")
	writeCoverageFile(t, path, 10)
	h.coverage = newCoverageStoreWithStore(h.cfg.WorkingDir, "")

	rep := h.coverageReport(10)
	if !rep.Indexed || rep.TotalFiles != 1 || rep.ReadFiles != 0 || rep.TestedFiles != 0 {
		t.Fatalf("initial coverage report = %+v", rep)
	}
	if len(rep.UnreadFiles) != 1 || rep.UnreadFiles[0] != "a.go" {
		t.Fatalf("unread backlog = %+v", rep.UnreadFiles)
	}
	if len(rep.UntestedFiles) != 1 || rep.UntestedFiles[0] != "a.go" {
		t.Fatalf("untested backlog = %+v", rep.UntestedFiles)
	}

	h.coverage.RecordRead(path, 1, 5)
	if _, err := h.findings.add(Finding{Title: "IDOR", Severity: "low", File: "a.go", Line: 2}); err != nil {
		t.Fatal(err)
	}
	rep = h.coverageReport(10)
	if rep.ReadFiles != 1 || rep.TestedFiles != 1 || len(rep.UnreadFiles) != 0 || len(rep.UntestedFiles) != 0 {
		t.Fatalf("covered report = %+v", rep)
	}
	if rep.ReadLines != 5 || rep.TestedLines != 1 {
		t.Fatalf("line counts = %+v", rep)
	}
}
