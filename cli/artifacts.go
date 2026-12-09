package cli

import (
	"os"
	"path/filepath"
)

// artifactsDirName is the folder Artemisia creates inside the target working
// tree for everything it writes there (per-finding reports and any future
// derived files). Grouping artifacts under a single folder keeps the target
// repository clean.
const artifactsDirName = "artemisia"

// artifactsRoot returns the folder Artemisia uses for its artifacts inside the
// target working tree. The literal "artemisia" name is preferred; a hidden
// ".artemisia" fallback is used only when that path is already taken by a file
// (for example the artemisia binary when testing Artemisia itself).
func artifactsRoot(workDir string) string {
	dir := filepath.Join(workDir, artifactsDirName)
	if info, err := os.Stat(dir); err == nil && !info.IsDir() {
		return filepath.Join(workDir, "."+artifactsDirName)
	}
	return dir
}

// defaultFindingsDir returns the default location for the per-finding Markdown
// reports: <workdir>/artemisia/findings.
func defaultFindingsDir(workDir string) string {
	return filepath.Join(artifactsRoot(workDir), "findings")
}

// ensureArtifactsDir creates the artifacts folder and, when missing, a
// self-ignoring .gitignore inside it so the target repository's git status is
// never polluted by Artemisia's files.
func ensureArtifactsDir(workDir string) error {
	dir := artifactsRoot(workDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	ignore := filepath.Join(dir, ".gitignore")
	if _, err := os.Stat(ignore); err == nil {
		return nil
	}
	return os.WriteFile(ignore, []byte("# Artemisia engagement artifacts (auto-generated)\n*\n"), 0o644)
}
