package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/afnscbrl/Artemisia/orchestrator"
)

// graphRow is one selectable row in the Graph tab: an intent or a fact. The
// order matches the rendered tree (intents first, then facts).
type graphRow struct {
	kind   string // intent|fact
	intent orchestrator.Intent
	fact   string
}

func (m *tuiModel) graphRows() []graphRow {
	if m == nil || !m.hasOrch {
		return nil
	}
	rows := make([]graphRow, 0, len(m.orch.Intents)+len(m.orch.Facts))
	if !m.graphGoalCollapsed {
		for _, in := range m.orch.Intents {
			rows = append(rows, graphRow{kind: "intent", intent: in})
		}
	}
	for _, f := range m.orch.Facts {
		rows = append(rows, graphRow{kind: "fact", fact: f})
	}
	return rows
}

func (m *tuiModel) clampGraphCursor() []graphRow {
	rows := m.graphRows()
	if len(rows) == 0 {
		m.graphCursor = 0
		return rows
	}
	if m.graphCursor < 0 {
		m.graphCursor = 0
	}
	if m.graphCursor >= len(rows) {
		m.graphCursor = len(rows) - 1
	}
	return rows
}

func graphSelectedLine(content string) int {
	marker := stAccent.Render("› ")
	for i, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, marker) {
			return i
		}
	}
	return -1
}

func (m *tuiModel) moveGraphCursor(delta int) {
	rows := m.clampGraphCursor()
	if len(rows) == 0 {
		return
	}
	m.graphCursor += delta
	if m.graphCursor < 0 {
		m.graphCursor = 0
	}
	if m.graphCursor >= len(rows) {
		m.graphCursor = len(rows) - 1
	}
}

func (m *tuiModel) openGraphDetail() {
	rows := m.clampGraphCursor()
	if len(rows) == 0 {
		return
	}
	row := rows[m.graphCursor]
	var title, body string
	switch row.kind {
	case "intent":
		title, body = graphIntentDetail(row.intent)
	case "fact":
		title, body = graphFactDetail(row.fact)
	default:
		return
	}
	m.modal = &modalState{Kind: modalGraphDetail, Title: title, GraphBody: body}
}

func graphIntentDetail(in orchestrator.Intent) (string, string) {
	var b strings.Builder
	fmt.Fprintf(&b, "ID: %s\n", in.ID)
	fmt.Fprintf(&b, "Status: %s\n", orNone(in.Status))
	fmt.Fprintf(&b, "Attempts: %d\n", in.Attempts)
	if len(in.InputIDs) > 0 {
		fmt.Fprintf(&b, "Inputs: %s\n", strings.Join(in.InputIDs, ", "))
	}
	if len(in.FindingIDs) > 0 {
		fmt.Fprintf(&b, "Findings: %s\n", strings.Join(in.FindingIDs, ", "))
	}
	if !in.CreatedAt.IsZero() {
		fmt.Fprintf(&b, "Created: %s\n", in.CreatedAt.UTC().Format(time.RFC3339))
	}
	if !in.UpdatedAt.IsZero() {
		fmt.Fprintf(&b, "Updated: %s\n", in.UpdatedAt.UTC().Format(time.RFC3339))
	}
	section := func(title, body string) {
		body = strings.TrimSpace(body)
		if body == "" {
			return
		}
		fmt.Fprintf(&b, "\n%s:\n%s\n", title, body)
	}
	section("Summary", in.Summary)
	section("Rationale", in.Rationale)
	section("Result", in.Result)
	section("Error", in.Error)
	return "Intent " + in.ID, strings.TrimSpace(b.String())
}

func graphFactDetail(fact string) (string, string) {
	return "Fact", strings.TrimSpace(fact)
}

func (m *tuiModel) renderGraphDetail(md *modalState, width int) string {
	lines := []string{}
	for _, line := range strings.Split(md.GraphBody, "\n") {
		if line == "" {
			lines = append(lines, "")
			continue
		}
		lines = append(lines, strings.Split(wrapText(line, width-8), "\n")...)
	}
	visible := maxInt(5, m.height-16)
	scroll := md.modalScroll
	if len(lines) > visible {
		maxScroll := len(lines) - visible
		if scroll > maxScroll {
			scroll = maxScroll
		}
	}
	if scroll < 0 {
		scroll = 0
	}
	end := scroll + visible
	if end > len(lines) {
		end = len(lines)
	}
	out := strings.Join(lines[scroll:end], "\n")
	if len(lines) > visible {
		out += fmt.Sprintf("\n\n%s", stMuted.Render(fmt.Sprintf("lines %d-%d of %d", scroll+1, end, len(lines))))
	}
	return out
}
