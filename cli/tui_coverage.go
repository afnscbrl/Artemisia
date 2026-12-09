package cli

import (
	"fmt"
	"strings"
)

func (m *tuiModel) renderCodeRead() string {
	var b strings.Builder
	b.WriteString(stHeading.Render("Code read coverage") + "  " + stMuted.Render("(Read tool · source files)") + "\n\n")
	if m.app == nil || m.app.coverage == nil {
		return b.String() + stMuted.Render("Coverage store unavailable.")
	}
	snap := m.app.coverage.Snapshot()
	if !snap.Indexed || len(snap.Files) == 0 {
		return b.String() + stMuted.Render("No source tree detected in "+snap.WorkDir+". Point --dir at the target source.")
	}
	fmt.Fprintf(&b, "TOTAL  %s  %d/%d lines  %d files\n\n",
		coveragePct(snap.Percent), snap.ReadLines, snap.TotalLines, len(snap.Files))
	if snap.Truncated {
		b.WriteString(stWarn.Render("Index truncated to a bounded sample of the source tree.") + "\n\n")
	}

	b.WriteString(stHeading.Render("By folder") + "\n")
	fmt.Fprintf(&b, "%-42s %8s %8s %7s\n", "FOLDER", "LINES", "READ", "%")
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	for _, d := range snap.Dirs {
		name := d.Rel
		if name == "." || name == "" {
			name = "(root)"
		}
		fmt.Fprintf(&b, "%-42s %8d %8d %7s\n",
			truncate(name, 42), d.Lines, d.ReadLines, coveragePct(d.Percent))
	}

	b.WriteString("\n" + stHeading.Render("By file") + "\n")
	fmt.Fprintf(&b, "%-7s %8s %s\n", "READ", "LINES", "FILE")
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	for _, f := range snap.Files {
		fmt.Fprintf(&b, "%-7s %8d %s\n", coveragePct(f.Percent), f.Lines, truncate(f.Rel, maxInt(20, m.viewport.Width-18)))
	}
	b.WriteString("\n" + stMuted.Render("Counts successful Read calls (including offset/limit ranges). Grep/Bash reads are not counted."))
	return b.String()
}

func coveragePct(v float64) string {
	return fmt.Sprintf("%.1f%%", v)
}
