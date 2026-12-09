package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectSourceAndDirective(t *testing.T) {
	empty := t.TempDir()
	if p := detectSource(empty); p.Available {
		t.Fatalf("empty dir detected as source: %+v", p)
	}
	if d := sourceDirective(empty); !strings.Contains(d, "No source tree") {
		t.Fatalf("empty directive = %q", d)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/target\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := detectSource(dir)
	if !p.Available || !strings.Contains(p.Kind, "Go") {
		t.Fatalf("source profile = %+v", p)
	}
	d := sourceDirective(dir)
	if !strings.Contains(d, "SOURCE-FIRST") || !strings.Contains(d, dir) {
		t.Fatalf("source directive = %q", d)
	}
}

func TestEnvironmentBlockCarriesSourceFirst(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	cfg.WorkingDir = dir
	cfg.Model = "test"
	block := environmentBlock(cfg, "s1")
	if !strings.Contains(block, "SOURCE-FIRST") {
		t.Fatalf("environment block missing source-first:\n%s", block)
	}
}
