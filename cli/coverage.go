package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/afnscbrl/Norma/tool"
)

// coverageExtensions is the source surface included in the code-read coverage
// tab. It extends the source-first detection set with common code/config files.
var coverageExtensions = map[string]bool{
	".go": true, ".py": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true,
	".mjs": true, ".cjs": true, ".java": true, ".kt": true, ".kts": true, ".cs": true,
	".rb": true, ".php": true, ".rs": true, ".swift": true, ".m": true, ".mm": true,
	".c": true, ".cc": true, ".cpp": true, ".h": true, ".hpp": true, ".dart": true,
	".scala": true, ".ex": true, ".exs": true, ".vb": true, ".fs": true, ".pl": true,
	".lua": true, ".sh": true, ".sql": true, ".graphql": true, ".gql": true,
	".proto": true, ".html": true, ".htm": true, ".xml": true, ".yaml": true,
	".yml": true, ".tf": true, ".hcl": true, ".vue": true, ".svelte": true,
}

const (
	maxCoverageFiles = 5000
	maxCoverageBytes = 64 << 20
	maxCoverageFile  = 4 << 20
)

type coverageFile struct {
	rel            string
	abs            string
	dir            string
	lines          int
	testable       bool
	excludedReason string
}

type lineRange struct {
	start int
	end   int
}

type coverageStore struct {
	mu        sync.RWMutex
	workDir   string
	storePath string

	files      map[string]*coverageFile
	order      []string
	readRanges map[string][]lineRange
	excludes   []*regexp.Regexp
	indexed    bool
	truncated  bool
}

func newCoverageStoreWithStore(workDir, storePath string, excludePatterns ...string) *coverageStore {
	if strings.TrimSpace(workDir) == "" {
		workDir = mustCwd()
	}
	abs, err := filepath.Abs(workDir)
	if err == nil {
		workDir = abs
	}
	c := &coverageStore{
		workDir:    filepath.Clean(workDir),
		storePath:  strings.TrimSpace(storePath),
		files:      map[string]*coverageFile{},
		readRanges: map[string][]lineRange{},
	}
	for _, raw := range excludePatterns {
		if re := compileCoverageGlob(raw); re != nil {
			c.excludes = append(c.excludes, re)
		}
	}
	c.build()
	c.loadEvents()
	return c
}

func (c *coverageStore) build() {
	if c == nil || c.workDir == "" {
		return
	}
	var usedBytes int64
	visited := 0
	_ = filepath.WalkDir(c.workDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		visited++
		if visited > 20000 || len(c.order) >= maxCoverageFiles || usedBytes >= maxCoverageBytes {
			c.truncated = true
			return fs.SkipAll
		}
		if d.IsDir() {
			if path != c.workDir {
				name := strings.ToLower(d.Name())
				if skipSourceDirs[name] || strings.HasPrefix(name, ".") {
					return fs.SkipDir
				}
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		name := strings.ToLower(d.Name())
		if !coverageExtensions[strings.ToLower(filepath.Ext(name))] {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxCoverageFile || usedBytes+info.Size() > maxCoverageBytes {
			c.truncated = true
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			c.truncated = true
			return nil
		}
		usedBytes += int64(len(raw))
		lines := 0
		if len(raw) > 0 {
			lines = bytes.Count(raw, []byte{'\n'}) + 1
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil
		}
		abs = filepath.Clean(abs)
		rel, err := filepath.Rel(c.workDir, abs)
		if err != nil {
			rel = abs
		}
		relSlash := filepath.ToSlash(rel)
		testable, excludedReason := c.classifyFile(relSlash, name, raw)
		c.files[abs] = &coverageFile{
			rel:            relSlash,
			abs:            abs,
			dir:            filepath.ToSlash(filepath.Dir(rel)),
			lines:          lines,
			testable:       testable,
			excludedReason: excludedReason,
		}
		c.order = append(c.order, abs)
		return nil
	})
	sort.Strings(c.order)
	c.indexed = true
}

var coverageExcludedDirs = map[string]bool{
	"test": true, "tests": true, "testdata": true, "__tests__": true,
	"spec": true, "specs": true, "fixtures": true, "fixture": true,
	"mocks": true, "mock": true, "e2e": true, "integration_tests": true,
	"cypress": true, "playwright": true, "testutil": true, "testutils": true,
	"testing": true, "docs": true, "doc": true, "third_party": true,
	"3rdparty": true, "generated": true, "gen": true,
}

// classifyFile decides whether a source file belongs in the test-coverage
// denominator. Tests, generated/vendored/docs code, minified assets and
// operator-provided globs are excluded; coverage is file-level, so a file that
// is not expected to be attacked never lowers the percentage.
func (c *coverageStore) classifyFile(rel, base string, raw []byte) (bool, string) {
	lowerRel := strings.ToLower(rel)
	lowerBase := strings.ToLower(base)
	for _, seg := range strings.Split(lowerRel, "/") {
		if coverageExcludedDirs[seg] {
			return false, "non-testable directory"
		}
	}
	switch {
	case strings.HasSuffix(lowerBase, "_test.go"),
		strings.HasSuffix(lowerBase, "_test.py"),
		strings.HasSuffix(lowerBase, "_test.js"), strings.HasSuffix(lowerBase, "_test.ts"),
		strings.HasSuffix(lowerBase, "_test.jsx"), strings.HasSuffix(lowerBase, "_test.tsx"),
		strings.HasSuffix(lowerBase, "_spec.rb"),
		strings.Contains(lowerBase, ".test."), strings.Contains(lowerBase, ".spec."),
		strings.HasPrefix(lowerBase, "test_"),
		strings.Contains(lowerBase, ".min."),
		strings.HasSuffix(lowerBase, ".map"),
		strings.Contains(lowerBase, "_generated."),
		strings.HasSuffix(lowerBase, ".pb.go"), strings.HasSuffix(lowerBase, ".pb.gw.go"),
		strings.HasSuffix(lowerBase, ".g.dart"), strings.HasSuffix(lowerBase, ".freezed.dart"),
		strings.HasSuffix(lowerBase, ".mapper.dart"), strings.HasSuffix(lowerBase, ".snap"),
		strings.HasPrefix(lowerBase, "mock_"), strings.Contains(lowerBase, "_mock."):
		return false, "test/generated/minified file"
	}
	for _, re := range c.excludes {
		if re.MatchString(rel) || re.MatchString(base) {
			return false, "coverage-exclude pattern"
		}
	}
	head := raw
	if len(head) > 2048 {
		head = head[:2048]
	}
	if bytes.Contains(head, []byte("@generated")) ||
		(bytes.Contains(head, []byte("Code generated")) && bytes.Contains(head, []byte("DO NOT EDIT"))) {
		return false, "generated file header"
	}
	return true, ""
}

// compileCoverageGlob supports shell-style patterns against the slash-relative
// path and the file name. ** matches across directories, * stays inside one
// path segment and ? matches one non-separator character.
func compileCoverageGlob(raw string) *regexp.Regexp {
	pat := strings.TrimSpace(filepath.ToSlash(raw))
	if pat == "" {
		return nil
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pat); i++ {
		switch pat[i] {
		case '*':
			if i+1 < len(pat) && pat[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '.', '+', '(', ')', '|', '^', '$', '{', '}', '[', ']', '\\':
			b.WriteByte('\\')
			b.WriteByte(pat[i])
		default:
			b.WriteByte(pat[i])
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

type coverageEvent struct {
	File  string `json:"file"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

func (c *coverageStore) loadEvents() {
	if c == nil || c.storePath == "" {
		return
	}
	f, err := os.Open(c.storePath)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var ev coverageEvent
		if json.Unmarshal(sc.Bytes(), &ev) != nil || ev.File == "" || ev.End < ev.Start {
			continue
		}
		abs := c.resolve(ev.File)
		if abs == "" || c.files[abs] == nil || !c.files[abs].testable {
			continue
		}
		c.addRangeLocked(abs, ev.Start, ev.End)
	}
}

func (c *coverageStore) addRangeLocked(abs string, start, end int) {
	f := c.files[abs]
	if f == nil || f.lines <= 0 {
		return
	}
	if start < 1 {
		start = 1
	}
	if end > f.lines {
		end = f.lines
	}
	if start > f.lines || end < start {
		return
	}
	c.readRanges[abs] = mergeLineRanges(c.readRanges[abs], start, end)
}

// mergeLineRanges adds one range and returns the sorted, non-overlapping union.
func mergeLineRanges(ranges []lineRange, start, end int) []lineRange {
	if start < 1 {
		start = 1
	}
	if end < start {
		return ranges
	}
	ranges = append(ranges, lineRange{start: start, end: end})
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	merged := ranges[:0]
	for _, r := range ranges {
		if len(merged) == 0 || r.start > merged[len(merged)-1].end+1 {
			merged = append(merged, r)
			continue
		}
		if r.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = r.end
		}
	}
	return merged
}

func (c *coverageStore) resolve(path string) string {
	if c == nil || strings.TrimSpace(path) == "" {
		return ""
	}
	p := strings.TrimSpace(path)
	if !filepath.IsAbs(p) {
		p = filepath.Join(c.workDir, p)
	}
	p, err := filepath.Abs(p)
	if err != nil {
		return ""
	}
	p = filepath.Clean(p)
	if _, ok := c.files[p]; ok {
		return p
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		resolved = filepath.Clean(resolved)
		if _, ok := c.files[resolved]; ok {
			return resolved
		}
	}
	return p
}

// RecordRead records the line range the Read tool just returned. offset is
// 1-based; limit 0 means the tool default of 2000 lines.
func (c *coverageStore) RecordRead(path string, offset, limit int) {
	if c == nil {
		return
	}
	abs := c.resolve(path)
	if abs == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	f := c.files[abs]
	if f == nil || f.lines <= 0 || !f.testable {
		return
	}
	start := offset
	if start <= 0 {
		start = 1
	}
	if limit <= 0 {
		limit = 2000
	}
	end := start + limit - 1
	if end > f.lines {
		end = f.lines
	}
	if start > f.lines || end < start {
		return
	}
	c.addRangeLocked(abs, start, end)
	if c.storePath != "" {
		c.appendEventLocked(f.rel, start, end)
	}
}

func (c *coverageStore) appendEventLocked(file string, start, end int) {
	if err := os.MkdirAll(filepath.Dir(c.storePath), 0o700); err != nil {
		return
	}
	b, err := json.Marshal(coverageEvent{File: file, Start: start, End: end})
	if err != nil {
		return
	}
	fh, err := os.OpenFile(c.storePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer fh.Close()
	_, _ = fh.Write(append(b, '\n'))
}

// coverageLocation is a source location that was tested/assessed (a finding, an
// endpoint handler or a step of an input flow).
type coverageLocation struct {
	File string
	Line int
}

// testedCoverageLocations gathers the source locations the session actually
// tested or assessed: verified findings, mapped endpoint handlers and input
// flows. A testable file is marked tested when any of its locations is cited.
func (h *app) testedCoverageLocations() []coverageLocation {
	if h == nil {
		return nil
	}
	var locs []coverageLocation
	if h.findings != nil {
		if items, err := h.findings.list(""); err == nil {
			for _, f := range items {
				locs = append(locs, coverageLocation{File: f.File, Line: f.Line})
			}
		}
	}
	if h.surface != nil {
		if items, err := h.surface.endpoints(); err == nil {
			for _, e := range items {
				locs = append(locs, coverageLocation{File: e.File, Line: e.Line})
			}
		}
		if items, err := h.surface.inputs(); err == nil {
			for _, in := range items {
				locs = append(locs, coverageLocation{File: in.File, Line: in.Line})
				locs = append(locs, coverageLocation{File: in.SinkFile, Line: in.SinkLine})
				for _, step := range in.Flow {
					locs = append(locs, coverageLocation{File: step.File, Line: step.Line})
				}
			}
		}
	}
	return locs
}

type coverageFileStat struct {
	Rel           string
	Dir           string
	Lines         int
	ReadLines     int
	TestedLines   int
	Read          bool
	Tested        bool
	Percent       float64 // file-level: 100 when read, 0 otherwise
	TestedPercent float64 // file-level: 100 when tested, 0 otherwise
}

type coverageDirStat struct {
	Rel           string
	Files         int
	ReadFiles     int
	TestedFiles   int
	Lines         int
	ReadLines     int
	TestedLines   int
	Percent       float64
	TestedPercent float64
}

type coverageSnapshot struct {
	Indexed       bool
	Truncated     bool
	WorkDir       string
	TotalFiles    int
	ReadFiles     int
	TestedFiles   int
	ExcludedFiles int
	TotalLines    int
	ReadLines     int
	TestedLines   int
	Percent       float64
	TestedPercent float64
	Files         []coverageFileStat
	Dirs          []coverageDirStat
}

func coveragePercent(n, total int) float64 {
	if total <= 0 {
		return 0
	}
	return 100 * float64(n) / float64(total)
}

func (c *coverageStore) Snapshot() coverageSnapshot {
	return c.SnapshotWithTested(nil)
}

// SnapshotWithTested is Snapshot plus file-level tested coverage derived from
// the given source locations (recorded findings, endpoints and input flows).
func (c *coverageStore) SnapshotWithTested(locations []coverageLocation) coverageSnapshot {
	if c == nil {
		return coverageSnapshot{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	snap := coverageSnapshot{Indexed: c.indexed, Truncated: c.truncated, WorkDir: c.workDir}
	testedByFile := map[string][]lineRange{}
	for _, loc := range locations {
		if loc.Line < 1 || strings.TrimSpace(loc.File) == "" {
			continue
		}
		abs := c.resolve(loc.File)
		f := c.files[abs]
		if abs == "" || f == nil || f.lines <= 0 || loc.Line > f.lines {
			continue
		}
		testedByFile[abs] = mergeLineRanges(testedByFile[abs], loc.Line, loc.Line)
	}
	files := append([]string(nil), c.order...)
	sort.Strings(files)
	dirTotals := map[string]*coverageDirStat{}
	for _, abs := range files {
		f := c.files[abs]
		if f == nil {
			continue
		}
		if !f.testable {
			snap.ExcludedFiles++
			continue
		}
		readLines := 0
		for _, r := range c.readRanges[abs] {
			readLines += r.end - r.start + 1
		}
		if readLines > f.lines {
			readLines = f.lines
		}
		testedLines := 0
		for _, r := range testedByFile[abs] {
			testedLines += r.end - r.start + 1
		}
		if testedLines > f.lines {
			testedLines = f.lines
		}
		read := readLines > 0
		tested := testedLines > 0
		snap.TotalFiles++
		snap.TotalLines += f.lines
		snap.ReadLines += readLines
		snap.TestedLines += testedLines
		readPct, testedPct := 0.0, 0.0
		if read {
			snap.ReadFiles++
			readPct = 100
		}
		if tested {
			snap.TestedFiles++
			testedPct = 100
		}
		snap.Files = append(snap.Files, coverageFileStat{
			Rel: f.rel, Dir: f.dir, Lines: f.lines, ReadLines: readLines, TestedLines: testedLines,
			Read: read, Tested: tested, Percent: readPct, TestedPercent: testedPct,
		})
		dir := f.dir
		for {
			d := dirTotals[dir]
			if d == nil {
				d = &coverageDirStat{Rel: dir}
				dirTotals[dir] = d
			}
			d.Files++
			d.Lines += f.lines
			d.ReadLines += readLines
			d.TestedLines += testedLines
			if read {
				d.ReadFiles++
			}
			if tested {
				d.TestedFiles++
			}
			if dir == "." || dir == "" || dir == "/" {
				break
			}
			parent := filepath.ToSlash(filepath.Dir(dir))
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	snap.Percent = coveragePercent(snap.ReadFiles, snap.TotalFiles)
	snap.TestedPercent = coveragePercent(snap.TestedFiles, snap.TotalFiles)
	for _, d := range dirTotals {
		d.Percent = coveragePercent(d.ReadFiles, d.Files)
		d.TestedPercent = coveragePercent(d.TestedFiles, d.Files)
		snap.Dirs = append(snap.Dirs, *d)
	}
	sort.Slice(snap.Dirs, func(i, j int) bool { return snap.Dirs[i].Rel < snap.Dirs[j].Rel })
	return snap
}

type coverageReadTool struct {
	tool.CoreTool
	coverage *coverageStore
}

func (t *coverageReadTool) AcceptsRawInput() bool {
	r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (t *coverageReadTool) Call(ctx context.Context, input json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	res, err := t.CoreTool.Call(ctx, input, tc)
	if err == nil && !res.IsError {
		var in struct {
			FilePath string `json:"file_path"`
			Offset   int    `json:"offset"`
			Limit    int    `json:"limit"`
		}
		if json.Unmarshal(input, &in) == nil && strings.TrimSpace(in.FilePath) != "" {
			t.coverage.RecordRead(in.FilePath, in.Offset, in.Limit)
		}
	}
	return res, err
}

func wrapCoverageRead(t tool.CoreTool, coverage *coverageStore) tool.CoreTool {
	if t == nil || t.Name() != "Read" || coverage == nil {
		return t
	}
	return &coverageReadTool{CoreTool: t, coverage: coverage}
}
