package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/afnscbrl/Norma/tool"
)

// artifactsIgnoredRoots returns the artifact folders Artemisia may create
// inside the target working tree. They hold harness output (finding reports),
// never target source, so repository-facing tools must always ignore them.
func artifactsIgnoredRoots(workDir string) []string {
	if strings.TrimSpace(workDir) == "" {
		return nil
	}
	abs, err := filepath.Abs(workDir)
	if err != nil {
		abs = filepath.Clean(workDir)
	}
	return []string{
		filepath.Join(abs, artifactsDirName),
		filepath.Join(abs, "."+artifactsDirName),
	}
}

func pathInArtifactsRoots(absPath, workDir string) bool {
	if strings.TrimSpace(absPath) == "" {
		return false
	}
	clean := filepath.Clean(absPath)
	for _, root := range artifactsIgnoredRoots(workDir) {
		rel, err := filepath.Rel(root, clean)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

type ignoreArtifactsTool struct {
	tool.CoreTool
	workDir string
}

func (t *ignoreArtifactsTool) AcceptsRawInput() bool {
	r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func wrapIgnoreArtifacts(inner tool.CoreTool, workDir string) tool.CoreTool {
	if inner == nil || strings.TrimSpace(workDir) == "" {
		return inner
	}
	switch inner.Name() {
	case "Read", "LS", "Glob", "Grep":
	default:
		return inner
	}
	return &ignoreArtifactsTool{CoreTool: inner, workDir: workDir}
}

func (t *ignoreArtifactsTool) resolve(p string, tc *tool.ToolContext) string {
	if strings.TrimSpace(p) == "" {
		p = "."
	}
	if !filepath.IsAbs(p) {
		base := t.workDir
		if tc != nil && strings.TrimSpace(tc.WorkingDir) != "" {
			base = tc.WorkingDir
		}
		p = filepath.Join(base, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	return abs
}

func (t *ignoreArtifactsTool) Call(ctx context.Context, input json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Path     string `json:"path"`
	}
	_ = json.Unmarshal(input, &in)
	switch t.Name() {
	case "Read":
		p := in.FilePath
		if strings.TrimSpace(p) == "" {
			p = in.Path
		}
		if pathInArtifactsRoots(t.resolve(p, tc), t.workDir) {
			return tool.Errorf("artemisia artifacts folder is not part of the target project"), nil
		}
		return t.CoreTool.Call(ctx, input, tc)
	case "LS":
		target := t.resolve(in.Path, tc)
		if pathInArtifactsRoots(target, t.workDir) {
			return tool.Text("(empty directory)"), nil
		}
		res, err := t.CoreTool.Call(ctx, input, tc)
		if err != nil || res.IsError {
			return res, err
		}
		return filterLSArtifacts(res, target, t.workDir), nil
	case "Glob":
		root := t.resolve(in.Path, tc)
		if pathInArtifactsRoots(root, t.workDir) {
			return tool.Text("No files found"), nil
		}
		res, err := t.CoreTool.Call(ctx, input, tc)
		if err != nil || res.IsError {
			return res, err
		}
		return filterGlobArtifacts(res, t.workDir), nil
	case "Grep":
		root := t.resolve(in.Path, tc)
		if pathInArtifactsRoots(root, t.workDir) {
			return tool.Text("No matches found"), nil
		}
		res, err := t.CoreTool.Call(ctx, input, tc)
		if err != nil || res.IsError {
			return res, err
		}
		return filterGrepArtifacts(res, root, t.workDir), nil
	}
	return t.CoreTool.Call(ctx, input, tc)
}

func sameAbsPath(a, b string) bool {
	aa, errA := filepath.Abs(a)
	bb, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return filepath.Clean(a) == filepath.Clean(b)
	}
	return filepath.Clean(aa) == filepath.Clean(bb)
}

func filterLSArtifacts(res tool.Result, dir, workDir string) tool.Result {
	if !sameAbsPath(dir, workDir) {
		return res
	}
	raw := strings.TrimSuffix(res.Flatten(), "\n")
	if strings.TrimSpace(raw) == "" {
		return res
	}
	lines := strings.Split(raw, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		name := line
		if i := strings.IndexAny(line, "/\t"); i >= 0 {
			name = line[:i]
		}
		if strings.HasSuffix(line, "/") && (name == artifactsDirName || name == "."+artifactsDirName) {
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		return tool.Text("(empty directory)")
	}
	return tool.Text(strings.Join(kept, "\n"))
}

func filterGlobArtifacts(res tool.Result, workDir string) tool.Result {
	raw := strings.TrimSuffix(res.Flatten(), "\n")
	if strings.TrimSpace(raw) == "" || raw == "No files found" {
		return res
	}
	lines := strings.Split(raw, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			abs = filepath.Clean(trimmed)
		}
		if pathInArtifactsRoots(abs, workDir) {
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		return tool.Text("No files found")
	}
	return tool.Text(strings.Join(kept, "\n"))
}

func filterGrepArtifacts(res tool.Result, root, workDir string) tool.Result {
	prefixes := grepArtifactPrefixes(root, workDir)
	if len(prefixes) == 0 {
		return res
	}
	raw := strings.TrimSuffix(res.Flatten(), "\n")
	if strings.TrimSpace(raw) == "" || raw == "No matches found" {
		return res
	}
	lines := strings.Split(raw, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if lineUnderAnyPrefix(line, prefixes) {
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		return tool.Text("No matches found")
	}
	return tool.Text(strings.Join(kept, "\n"))
}

func grepArtifactPrefixes(root, workDir string) []string {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = filepath.Clean(root)
	}
	var out []string
	for _, art := range artifactsIgnoredRoots(workDir) {
		rel, err := filepath.Rel(absRoot, art)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
			continue
		}
		out = append(out, rel)
	}
	return out
}

func lineUnderAnyPrefix(line string, prefixes []string) bool {
	clean := strings.TrimPrefix(filepath.ToSlash(line), "./")
	for _, p := range prefixes {
		if clean == p || strings.HasPrefix(clean, p+"/") {
			return true
		}
	}
	return false
}
