package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResumableSession(t *testing.T) {
	dir := t.TempDir()
	if resumableSession(dir, "missing") {
		t.Fatal("missing session reported as resumable")
	}
	path := filepath.Join(dir, "existing.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !resumableSession(dir, "existing") {
		t.Fatal("existing transcript not detected")
	}
	if resumableSession(dir, "") {
		t.Fatal("empty id reported as resumable")
	}
}
