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
	var locs []coverageLocation
	if m.app.findings != nil {
		if items, err := m.app.findings.list(""); err == nil {
			for _, f := range items {
				locs = append(locs, coverageLocation{File: f.File, Line: f.Line})
			}
		}
	}
	if m.app.surface != nil {
		if items, err := m.app.surface.endpoints(); err == nil {
			for _, e := range items {
				locs = append(locs, coverageLocation{File: e.File, Line: e.Line})
			}
		}
		if items, err := m.app.surface.inputs(); err == nil {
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

func (m *tuiModel) renderCodeRead() string {
	var b strings.Builder
	b.WriteString(stHeading.Render("Code read & test coverage") + "  " + stMuted.Render("(Read tool · findings/endpoints/input flows · source files)") + "\n\n")
	if m.app == nil || m.app.coverage == nil {
		return b.String() + stMuted.Render("Coverage store unavailable.")
	}
	snap := m.app.coverage.SnapshotWithTested(m.testedLocations())
	if !snap.Indexed || len(snap.Files) == 0 {
		return b.String() + stMuted.Render("No source tree detected in "+snap.WorkDir+". Point --dir at the target source.")
	}
	fmt.Fprintf(&b, "TOTAL  read %s (%d/%d lines) · tested %s (%d lines) · %d files\n\n",
		coveragePct(snap.Percent), snap.ReadLines, snap.TotalLines,
		coveragePct(snap.TestedPercent), snap.TestedLines, len(snap.Files))
	if snap.Truncated {
		b.WriteString(stWarn.Render("Index truncated to a bounded sample of the source tree.") + "\n\n")
	}

	b.WriteString(stHeading.Render("By folder") + "\n")
	fmt.Fprintf(&b, "%-42s %8s %8s %7s %8s\n", "FOLDER", "LINES", "READ", "READ%", "TESTED%")
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	for _, d := range snap.Dirs {
		name := d.Rel
		if name == "." || name == "" {
			name = "(root)"
		}
		fmt.Fprintf(&b, "%-42s %8d %8d %7s %8s\n",
			truncate(name, 42), d.Lines, d.ReadLines, coveragePct(d.Percent), coveragePct(d.TestedPercent))
	}

	b.WriteString("\n" + stHeading.Render("By file") + "\n")
	fmt.Fprintf(&b, "%-7s %-8s %8s %s\n", "READ%", "TESTED%", "LINES", "FILE")
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	for _, f := range snap.Files {
		fmt.Fprintf(&b, "%-7s %-8s %8d %s\n",
			coveragePct(f.Percent), coveragePct(f.TestedPercent), f.Lines,
			truncate(f.Rel, maxInt(20, m.viewport.Width-26)))
	}
	b.WriteString("\n" + stMuted.Render("READ counts successful Read calls (including offset/limit ranges); TESTED counts source lines cited by recorded findings, endpoints and input flows. Grep/Bash reads are not counted."))
	return b.String()
}

func coveragePct(v float64) string {
	return fmt.Sprintf("%.1f%%", v)
}
