package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScannerStoreDedup(t *testing.T) {
	store := newScanStore(t.TempDir())
	r := ScanResult{Scanner: "semgrep", RuleID: "rule-1", Title: "x", File: "a.go", Line: 3, Severity: "high"}
	added, err := store.addAll([]ScanResult{r, r})
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 {
		t.Fatalf("added = %d, want 1", len(added))
	}
	again, err := store.addAll([]ScanResult{r})
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("dedup added %d duplicates", len(again))
	}
	items, err := store.list()
	if err != nil || len(items) != 1 {
		t.Fatalf("list = %d, err=%v", len(items), err)
	}
}

func TestRunScannerSemgrepFake(t *testing.T) {
	bin := t.TempDir()
	script := filepath.Join(bin, "semgrep")
	output := `{"results":[{"check_id":"go.lang.security.audit.x","path":"app.go","start":{"line":7},"extra":{"message":"unsafe call","severity":"ERROR","metadata":{"cwe":"CWE-78"}}}]}`
	if err := os.WriteFile(script, []byte("#!/bin/sh\ncat <<'JSON'\n"+output+"\nJSON\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	session := t.TempDir()
	tools := newScannerTools([]string{"semgrep"}, session, nil)
	if len(tools) != 3 {
		t.Fatalf("scanner tools = %d", len(tools))
	}
	var run = tools[0]
	in := map[string]any{"scanner": "semgrep", "path": session, "config": "rules.yml"}
	raw, _ := json.Marshal(in)
	res, err := run.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("scanner error: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"new": 1`) {
		t.Fatalf("candidate not stored: %s", res.Flatten())
	}
	res, err = run.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), `"new": 0`) {
		t.Fatalf("second run was not deduplicated: %s", res.Flatten())
	}
}

func TestImportScanSARIF(t *testing.T) {
	dir := t.TempDir()
	sarif := `{"runs":[{"tool":{"driver":{"name":"CodeQL"}},"results":[{"ruleId":"js/xss","level":"error","message":{"text":"DOM XSS"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"web/app.js"},"region":{"startLine":12}}}]}]}]}`
	path := filepath.Join(dir, "scan.sarif")
	if err := os.WriteFile(path, []byte(sarif), 0o600); err != nil {
		t.Fatal(err)
	}
	tools := newScannerTools([]string{"semgrep"}, dir, nil)
	var imp = tools[1]
	raw, _ := json.Marshal(map[string]any{"path": path})
	res, err := imp.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("import error: %s", res.Flatten())
	}
	items, err := newScanStore(dir).list()
	if err != nil || len(items) != 1 {
		t.Fatalf("imported = %d, err=%v", len(items), err)
	}
	if items[0].Scanner != "codeql" || items[0].File != "web/app.js" || items[0].Line != 12 {
		t.Fatalf("unexpected imported result: %+v", items[0])
	}
}
