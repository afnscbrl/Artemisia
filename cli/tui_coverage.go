package cli

import (
	"fmt"
	"strings"
)

// testedLocations gathers the source locations the session actually tested or
// assessed: verified findings, mapped endpoint handlers and input flows.
func (m *tuiModel) testedLocations() []coverageLocation {
	if m == nil || m.app == nil {
		return nil
	}
	return m.app.testedCoverageLocations()
}

func (m *tuiModel) renderCodeRead() string {
	var b strings.Builder
	b.WriteString(stHeading.Render("Code read & test coverage") + "  " + stMuted.Render("(Read tool · findings/endpoints/input flows · source files)") + "\n\n")
	if m.app == nil || m.app.coverage == nil {
		return b.String() + stMuted.Render("Coverage store unavailable.")
	}
	snap := m.app.coverage.SnapshotWithTested(m.testedLocations())
	if !snap.Indexed {
		return b.String() + stMuted.Render("No source tree detected in "+snap.WorkDir+". Point --dir at the target source.")
	}
	if snap.TotalFiles == 0 {
		return b.String() + stMuted.Render(fmt.Sprintf("No testable source files in %s (%d non-testable files excluded).", snap.WorkDir, snap.ExcludedFiles))
	}
	fmt.Fprintf(&b, "TOTAL  read %s (%d/%d files) · tested %s (%d/%d files) · %d excluded\n\n",
		coveragePct(snap.Percent), snap.ReadFiles, snap.TotalFiles,
		coveragePct(snap.TestedPercent), snap.TestedFiles, snap.TotalFiles, snap.ExcludedFiles)
	if snap.Truncated {
		b.WriteString(stWarn.Render("Index truncated to a bounded sample of the source tree.") + "\n\n")
	}

	b.WriteString(stHeading.Render("By folder") + "\n")
	fmt.Fprintf(&b, "%-42s %6s %6s %7s %6s %8s\n", "FOLDER", "FILES", "READ", "READ%", "TESTED", "TESTED%")
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	for _, d := range snap.Dirs {
		name := d.Rel
		if name == "." || name == "" {
			name = "(root)"
		}
		fmt.Fprintf(&b, "%-42s %6d %6d %7s %6d %8s\n",
			truncate(name, 42), d.Files, d.ReadFiles, coveragePct(d.Percent), d.TestedFiles, coveragePct(d.TestedPercent))
	}

	b.WriteString("\n" + stHeading.Render("By file") + "\n")
	fmt.Fprintf(&b, "%-6s %-6s %8s %s\n", "READ", "TESTED", "LINES", "FILE")
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	for _, f := range snap.Files {
		fmt.Fprintf(&b, "%-6s %-6s %8d %s\n",
			boolWord(f.Read), boolWord(f.Tested), f.Lines,
			truncate(f.Rel, maxInt(20, m.viewport.Width-26)))
	}
	b.WriteString("\n" + stMuted.Render("Coverage percentages are file-based: a file is READ after any successful Read and TESTED when a finding, endpoint or input flow cites it. Tests/generated/docs/vendor and --coverage-exclude matches are excluded. Line counts are informational only."))
	return b.String()
}

func coveragePct(v float64) string {
	return fmt.Sprintf("%.1f%%", v)
}

func boolWord(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
