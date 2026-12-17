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

func TestArtifactsFolderExcludedFromSourceScanning(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("main.go", "package main\nfunc main() {}\n")
	write("go.mod", "module example.test/app\n")
	write("artemisia/findings/report.go", "package findings\nfunc generated() {}\n")
	write(".artemisia/hidden.go", "package hidden\nfunc hidden() {}\n")

	if p := scanRepo(dir); p.SourceFiles != 1 {
		t.Fatalf("scanRepo counted artifacts: %+v", p)
	}
	if p := detectSource(dir); !p.Available {
		t.Fatalf("detectSource did not find project source: %+v", p)
	}
	c := newCoverageStoreWithStore(dir, "")
	if _, ok := c.files[filepath.Join(dir, "main.go")]; !ok {
		t.Fatal("coverage store did not index project source")
	}
	for path := range c.files {
		if pathInArtifactsRoots(path, dir) {
			t.Fatalf("coverage store indexed artifacts file: %s", path)
		}
	}
}

func TestArtifactsFolderIgnoredByProjectTools(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("main.go", "package main\n// needle\n")
	write("README.md", "# project\n")
	write("artemisia/findings/report.md", "needle\n")
	write("artemisia/findings/secret.go", "package generated\n")
	write(".artemisia/findings/report.md", "needle\n")

	ctx := context.Background()
	tc := &tool.ToolContext{WorkingDir: dir}
	call := func(inner tool.CoreTool, input string) tool.Result {
		t.Helper()
		res, err := wrapIgnoreArtifacts(inner, dir).Call(ctx, json.RawMessage(input), tc)
		if err != nil {
			t.Fatalf("%s call: %v", inner.Name(), err)
		}
		return res
	}

	ls := call(tool.NewLS(), `{}`).Flatten()
	if !strings.Contains(ls, "main.go") {
		t.Fatalf("LS missing project file:\n%s", ls)
	}
	if strings.Contains(ls, "artemisia/") {
		t.Fatalf("LS listed artifacts folder:\n%s", ls)
	}
	if got := call(tool.NewLS(), `{"path":"artemisia"}`).Flatten(); got != "(empty directory)" {
		t.Fatalf("LS of artifacts = %q", got)
	}

	glob := call(tool.NewGlob(), `{"pattern":"**/*.md"}`).Flatten()
	if !strings.Contains(glob, "README.md") {
		t.Fatalf("Glob missing project file:\n%s", glob)
	}
	if strings.Contains(glob, "artemisia") {
		t.Fatalf("Glob included artifacts:\n%s", glob)
	}
	glob = call(tool.NewGlob(), `{"pattern":"**/*.go"}`).Flatten()
	if !strings.Contains(glob, "main.go") || strings.Contains(glob, "secret.go") {
		t.Fatalf("Glob included generated artifacts:\n%s", glob)
	}

	grep := call(tool.NewGrep(), `{"pattern":"needle","output_mode":"files_with_matches"}`).Flatten()
	if !strings.Contains(grep, "main.go") {
		t.Fatalf("Grep missing project match:\n%s", grep)
	}
	if strings.Contains(grep, "artemisia") {
		t.Fatalf("Grep searched artifacts:\n%s", grep)
	}
	if got := call(tool.NewGrep(), `{"pattern":"needle","path":"artemisia"}`).Flatten(); got != "No matches found" {
		t.Fatalf("Grep in artifacts = %q", got)
	}

	read := call(tool.NewRead(), `{"file_path":"artemisia/findings/report.md"}`)
	if !read.IsError {
		t.Fatalf("Read of artifacts was not rejected: %s", read.Flatten())
	}
}
