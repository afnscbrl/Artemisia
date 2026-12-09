package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultFindingsDirUnderArtifactsRoot(t *testing.T) {
	dir := t.TempDir()
	want := filepath.Join(dir, "artemisia", "findings")
	if got := defaultFindingsDir(dir); got != want {
		t.Fatalf("defaultFindingsDir = %q, want %q", got, want)
	}
}

func TestEnsureArtifactsDirCreatesSelfIgnoringFolder(t *testing.T) {
	dir := t.TempDir()
	if err := ensureArtifactsDir(dir); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "artemisia")
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		t.Fatalf("artifacts folder not created: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(root, ".gitignore"))
	if err != nil {
		t.Fatalf(".gitignore: %v", err)
	}
	if !strings.Contains(string(raw), "*") {
		t.Fatalf(".gitignore does not ignore the artifacts: %q", string(raw))
	}
	if err := os.MkdirAll(filepath.Join(root, "findings"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "findings", "f.md"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureArtifactsDir(dir); err != nil {
		t.Fatalf("ensure is not idempotent: %v", err)
	}
}

func TestEnsureArtifactsDirKeepsExistingGitignore(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "artemisia")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	custom := "findings/\n"
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte(custom), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensureArtifactsDir(dir); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != custom {
		t.Fatalf(".gitignore was overwritten: %q", string(raw))
	}
}

func TestArtifactsRootFallsBackWhenNameIsAFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "artemisia"), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, want := artifactsRoot(dir), filepath.Join(dir, ".artemisia"); got != want {
		t.Fatalf("artifactsRoot = %q, want %q", got, want)
	}
}
