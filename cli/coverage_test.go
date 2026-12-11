package cli

import (
	"context"
	"encoding/json"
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
	if !snap.Indexed || snap.TotalFiles != 2 || snap.TotalLines != 30 || len(snap.Files) != 2 {
		t.Fatalf("initial snapshot = %+v", snap)
	}
	c.RecordRead(filepath.Join(dir, "a.go"), 1, 10)
	snap = c.Snapshot()
	if snap.ReadFiles != 1 || snap.ReadLines != 10 || snap.Percent != 50 {
		t.Fatalf("after a.go = %+v", snap)
	}
	// File-level coverage: any successful read marks the file reviewed.
	c.RecordRead("sub/b.go", 1, 5)
	snap = c.Snapshot()
	if snap.ReadFiles != 2 || snap.ReadLines != 15 || snap.Percent != 100 {
		t.Fatalf("after partial b.go = %+v", snap)
	}
	c.RecordRead("a.go", 5, 20)
	if snap = c.Snapshot(); snap.ReadFiles != 2 || snap.ReadLines != 15 {
		t.Fatalf("overlap changed coverage: %+v", snap)
	}
	c.RecordRead("sub/b.go", 1, 20)
	snap = c.Snapshot()
	if snap.ReadFiles != 2 || snap.ReadLines != 30 || snap.Percent != 100 {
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
	if root.Percent != 100 || sub.Percent != 100 || root.Files != 2 || sub.Files != 1 {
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
	if snap.ReadFiles != 1 || snap.ReadLines != 4 || snap.Percent != 100 {
		t.Fatalf("read wrapper coverage = %+v", snap)
	}
}

func TestCoveragePersistsAcrossResume(t *testing.T) {
	dir := t.TempDir()
	writeCoverageFile(t, filepath.Join(dir, "a.go"), 10)
	storePath := filepath.Join(t.TempDir(), "coverage.jsonl")
	first := newCoverageStoreWithStore(dir, storePath)
	first.RecordRead("a.go", 1, 5)
	if snap := first.Snapshot(); snap.ReadFiles != 1 || snap.ReadLines != 5 {
		t.Fatalf("first coverage = %+v", snap)
	}
	second := newCoverageStoreWithStore(dir, storePath)
	snap := second.Snapshot()
	if snap.ReadFiles != 1 || snap.ReadLines != 5 || snap.Percent != 100 {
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
	if snap.TestedFiles != 2 || snap.TestedLines != 3 || snap.TotalFiles != 2 || snap.TestedPercent != 100 {
		t.Fatalf("tested totals = %+v", snap)
	}
	if snap.ReadFiles != 1 || snap.ReadLines != 10 || snap.Percent != 50 {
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
	if !a.Tested || a.TestedLines != 2 || a.TestedPercent != 100 {
		t.Fatalf("a.go tested = %+v", a)
	}
	if !b.Tested || b.TestedLines != 1 || b.TestedPercent != 100 {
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
	if root.TestedPercent != 100 || sub.TestedPercent != 100 {
		t.Fatalf("folder tested root=%+v sub=%+v", root, sub)
	}
	if plain := c.Snapshot(); plain.TestedFiles != 0 || plain.TestedLines != 0 || plain.TestedPercent != 0 {
		t.Fatalf("plain snapshot should not report tested files: %+v", plain)
	}
}

func TestAppCoverageReport(t *testing.T) {
	_, h := newTestTUI(t)
	defer h.Close()
	path := filepath.Join(h.cfg.WorkingDir, "a.go")
	writeCoverageFile(t, path, 10)
	writeCoverageFile(t, filepath.Join(h.cfg.WorkingDir, "a_test.go"), 10)
	h.coverage = newCoverageStoreWithStore(h.cfg.WorkingDir, "")

	rep := h.coverageReport(10)
	if !rep.Indexed || rep.TotalFiles != 1 || rep.ReadFiles != 0 || rep.TestedFiles != 0 || rep.ExcludedFiles != 1 {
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
	if rep.ReadLines != 5 || rep.TestedLines != 1 || rep.ExcludedFiles != 1 {
		t.Fatalf("line/excluded counts = %+v", rep)
	}
}

func TestCoverageExcludesNonTestableFiles(t *testing.T) {
	dir := t.TempDir()
	writeCoverageFile(t, filepath.Join(dir, "a.go"), 10)
	writeCoverageFile(t, filepath.Join(dir, "a_test.go"), 10)
	writeCoverageFile(t, filepath.Join(dir, "tests", "helper.go"), 10)
	writeCoverageFile(t, filepath.Join(dir, "custom", "skip.go"), 10)
	generated := "// Code generated by protoc. DO NOT EDIT.\npackage gen\n"
	if err := os.WriteFile(filepath.Join(dir, "gen.go"), []byte(generated), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newCoverageStoreWithStore(dir, "", "custom/**")
	snap := c.Snapshot()
	if snap.TotalFiles != 1 || len(snap.Files) != 1 || snap.Files[0].Rel != "a.go" {
		t.Fatalf("testable files = %+v", snap)
	}
	if snap.ExcludedFiles != 4 {
		t.Fatalf("excluded files = %d, want 4", snap.ExcludedFiles)
	}
	c.RecordRead("a_test.go", 1, 10)
	if got := c.Snapshot(); got.ReadFiles != 0 {
		t.Fatalf("excluded file counted as read: %+v", got)
	}
	c.RecordRead("a.go", 1, 10)
	if got := c.Snapshot(); got.ReadFiles != 1 || got.Percent != 100 {
		t.Fatalf("testable file coverage = %+v", got)
	}
}
