package cli

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/afnscbrl/Norma/llm"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/reflow/wordwrap"
)

var (
	stTitle     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("213"))
	stMuted     = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	stAccent    = lipgloss.NewStyle().Foreground(lipgloss.Color("81"))
	stUser      = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("75"))
	stAssistant = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("213"))
	stTool      = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	stError     = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	stOK        = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	stWarn      = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	stCritical  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196"))
	stHigh      = lipgloss.NewStyle().Foreground(lipgloss.Color("208"))
	stMedium    = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	stLow       = lipgloss.NewStyle().Foreground(lipgloss.Color("39"))
	stInfo      = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	stTab       = lipgloss.NewStyle().Padding(0, 1).Foreground(lipgloss.Color("244"))
	stTabActive = lipgloss.NewStyle().Padding(0, 1).Bold(true).Foreground(lipgloss.Color("231")).Background(lipgloss.Color("57"))
	stPrompt    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("213"))
	stChat      = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("45"))
	stChatTag   = lipgloss.NewStyle().Foreground(lipgloss.Color("45"))
	stHeading   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("81"))
	stBox       = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("57")).Padding(1, 2)
)

func lipglossPlace(w, h int, s string) string {
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, s)
}

func (m *tuiModel) renderHeader() string {
	spinner := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}[m.spinner%10]
	state := "ready"
	if m.autoRunning {
		state = spinner + " autonomous"
	} else if m.running {
		state = spinner + " running"
	}
	left := stTitle.Render("ARTEMISIA") + stMuted.Render(" "+m.version)
	usage := m.totalUsage()
	total := usage.InputTokens + usage.OutputTokens
	right := stMuted.Render(fmt.Sprintf("%s · %s · %s · tokens %d", modelName(m.app.cfg), state, shortID(m.app.sessionID), total))
	return left + "  " + right
}

func (m *tuiModel) renderTabs() string {
	labels := make([]string, tabCount)
	for i := 0; i < tabCount; i++ {
		label := tabNames[i]
		switch i {
		case tabAgents:
			if n := len(m.agentOrder); n > 0 {
				label = fmt.Sprintf("%s (%d)", label, n)
			}
		case tabFindings:
			if n := len(m.findings); n > 0 {
				label = fmt.Sprintf("%s (%d)", label, n)
			}
		case tabRSI:
			if n := len(m.lessons); n > 0 {
				label = fmt.Sprintf("%s (%d)", label, n)
			}
		case tabAsk:
			if n := len(m.asks); n > 0 {
				label = fmt.Sprintf("%s (%d)", label, n)
			}
		case tabResolve:
			if n := len(m.blockedIntents()); n > 0 {
				label = fmt.Sprintf("%s (%d)", label, n)
			}
		}
		if i == m.active {
			labels[i] = stTabActive.Render(label)
		} else {
			labels[i] = stTab.Render(label)
		}
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, labels...)
}

func (m *tuiModel) renderInput() string {
	if m.active == tabChat {
		return stPrompt.Render("› ") + m.input.View()
	}
	if m.active == tabGraph && m.hasOrch {
		return stMuted.Render("↑/↓: select · enter: open · g: collapse · ctrl+u/d: scroll · tab: next · q: quit")
	}
	return stMuted.Render("tab: next · 1-9/0: jump · ←/→: tabs · ↑/↓: scroll · ctrl+u/d: page · q: quit · ctrl+c: quit")
}

func (m *tuiModel) renderViewport() string {
	view := m.viewport.View()
	height := m.viewport.Height
	total := m.viewport.TotalLineCount()
	if height <= 0 || total <= height {
		return view
	}
	lines := strings.Split(view, "\n")
	if len(lines) > height {
		lines = lines[:height]
	}
	for len(lines) < height {
		lines = append(lines, "")
	}
	thumbSize := maxInt(1, height*height/total)
	if thumbSize > height {
		thumbSize = height
	}
	maxTop := height - thumbSize
	maxScroll := total - height
	top := 0
	if maxScroll > 0 {
		top = m.viewport.YOffset * maxTop / maxScroll
		if top < 0 {
			top = 0
		}
		if top > maxTop {
			top = maxTop
		}
	}
	track := stMuted.Render("│")
	thumb := stAccent.Render("█")
	var b strings.Builder
	for i := 0; i < height; i++ {
		glyph := track
		if i >= top && i < top+thumbSize {
			glyph = thumb
		}
		b.WriteString(lines[i])
		b.WriteString(" ")
		b.WriteString(glyph)
		if i < height-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func (m *tuiModel) totalUsage() llm.Usage {
	if m == nil || m.app == nil {
		return llm.Usage{}
	}
	return m.app.TotalUsage()
}

func (m *tuiModel) stateLabel() string {
	if m.autoRunning {
		return "autonomous"
	}
	if m.running {
		return "running"
	}
	return "ready"
}

func (m *tuiModel) renderStatus() string {
	state := "ready"
	if m.autoRunning {
		state = "autonomous run"
	} else if m.running {
		state = "running"
	}
	parts := []string{state}
	usage := m.totalUsage()
	if total := usage.InputTokens + usage.OutputTokens; total > 0 {
		parts = append(parts, fmt.Sprintf("tokens %d", total))
	}
	if m.hasOrch {
		parts = append(parts, fmt.Sprintf("round %d/%d", m.orch.Round, m.orch.MaxRounds))
		parts = append(parts, fmt.Sprintf("intents %d", len(m.orch.Intents)))
	}
	return stMuted.Render(strings.Join(parts, " · "))
}

func (m *tuiModel) renderChat() string {
	width := maxInt(20, m.viewport.Width-4)
	var b strings.Builder
	if len(m.chat) == 0 {
		b.WriteString(strings.Join([]string{
			stHeading.Render("ARTEMISIA harness"),
			stMuted.Render("Authorized web/mobile AppSec · source-first · guardrailed"),
			"",
			stMuted.Render("Type a message and press enter."),
			stMuted.Render("/auto <goal> starts the planner/worker loop."),
			stMuted.Render("/findings, /rsi, /policy switch tabs."),
			stMuted.Render("Tab cycles tabs · pgup/pgdn or ctrl+u/ctrl+d scrolls · esc cancels · ctrl+c quits."),
		}, "\n"))
	} else {
		for _, line := range m.chat {
			text := wrapText(line.Text, width)
			chat := line.Source == "chat"
			tag := ""
			if chat {
				tag = stChatTag.Render("[chat] ")
			}
			inner := maxInt(10, width-4-len("[chat] "))
			switch line.Role {
			case "user":
				who := stUser.Render("▌ you")
				if chat {
					who = stChat.Render("▌ you · /chat")
				}
				fmt.Fprintf(&b, "%s\n%s\n\n", who, text)
			case "assistant":
				who := stAssistant.Render("▌ artemisia")
				if chat {
					who = stChat.Render("▌ chat")
				}
				fmt.Fprintf(&b, "%s\n%s\n\n", who, text)
			case "tool":
				fmt.Fprintf(&b, "%s\n", stTool.Render("  · ")+tag+stTool.Render(wrapText(text, inner)))
			case "result":
				if strings.HasPrefix(text, "error") {
					fmt.Fprintf(&b, "%s%s%s\n", stError.Render("  ↳ "), tag, stError.Render(wrapText(text, inner)))
				} else {
					fmt.Fprintf(&b, "%s%s%s\n", stMuted.Render("  ↳ "), tag, stMuted.Render(wrapText(text, inner)))
				}
			case "thinking":
				fmt.Fprintf(&b, "%s\n", stMuted.Render("  ~ ")+tag+stMuted.Render(wrapText(text, inner)))
			default:
				fmt.Fprintf(&b, "%s\n", stMuted.Render("  » ")+tag+stMuted.Render(wrapText(text, inner)))
			}
		}
	}
	// The chat gauge rides at the end of the content so it stays visible: the
	// Chat viewport auto-scrolls to the bottom. It only ever reflects the main
	// conversation session, never the planner (whose gauge lives in Graph).
	b.WriteString("\n" + m.chatContextBar() + "\n")
	return b.String()
}

func (m *tuiModel) chatContextBar() string {
	limit := 0
	if m.app != nil {
		limit = m.app.cfg.ContextWindow
	}
	return contextWindowBar("chat", m.chatContext, limit)
}

// contextWindowBar renders a compact occupancy gauge for one context window.
// Callers pass the usage of exactly one consumer so gauges are never mixed.
func contextWindowBar(label string, used, limit int) string {
	if limit <= 0 {
		limit = 200000
	}
	if used < 0 {
		used = 0
	}
	pct := float64(used) / float64(limit)
	if pct > 1 {
		pct = 1
	}
	const width = 24
	filled := int(pct*float64(width) + 0.5)
	if filled > width {
		filled = width
	}
	style := stOK
	switch {
	case pct >= 0.85:
		style = stCritical
	case pct >= 0.6:
		style = stWarn
	}
	bar := style.Render(strings.Repeat("━", filled)) + stMuted.Render(strings.Repeat("─", width-filled))
	detail := fmt.Sprintf("%d%% · %d / %d tokens", int(pct*100+0.5), used, limit)
	return fmt.Sprintf("%s %s %s",
		stHeading.Render("Context window · "+label), bar, stMuted.Render("["+detail+"]"))
}

func (m *tuiModel) renderAgents() string {
	var b strings.Builder
	b.WriteString(stHeading.Render("Agents") + "\n")
	running := 0
	for _, in := range m.orch.Intents {
		if in.Status == "running" {
			running++
		}
	}
	if !m.hasOrch {
		status := "idle"
		if m.running {
			status = "running"
		}
		fmt.Fprintf(&b, "%s  max %d · running %d · −/+ change\n\n", stHeading.Render("Workers"), m.app.AutoWorkers(), running)
		b.WriteString(fmt.Sprintf("%-10s %-10s %-8s %s\n", "ID", "STATUS", "FINDINGS", "SUMMARY"))
		b.WriteString(fmt.Sprintf("%-10s %-10s %-8d %s\n", "main", statusStyle(status).Render(status), len(m.findings), shortID(m.app.sessionID)))
		b.WriteString("\n" + stMuted.Render("No orchestration yet. Use /auto <goal> to start the planner/worker loop."))
		return b.String()
	}
	done, total := 0, len(m.orch.Intents)
	for _, in := range m.orch.Intents {
		if in.Status == "done" {
			done++
		}
	}
	fmt.Fprintf(&b, "%s  %s  %s\n\n", stHeading.Render("Goal"), m.orch.Goal, statusStyle(m.orch.Status).Render("["+m.orch.Status+"]"))
	fmt.Fprintf(&b, "%s  max %d · running %d · −/+ change\n\n", stHeading.Render("Workers"), m.app.AutoWorkers(), running)
	fmt.Fprintf(&b, "%s  round %d/%d · intents %d/%d done\n\n", stHeading.Render("Planner"), m.orch.Round, m.orch.MaxRounds, done, total)
	b.WriteString(fmt.Sprintf("%-12s %-9s %-8s %-9s %s\n", "ID", "STATUS", "FINDINGS", "TOOL", "SUMMARY"))
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	b.WriteString(fmt.Sprintf("%-12s %-9s %-8s %-9s %s\n",
		"planner", statusStyle(m.planner.Status).Render(m.planner.Status), "-", "-", truncate(m.orch.Reason, 50)))
	for _, in := range m.orch.Intents {
		row := m.agents[in.ID]
		tool := "-"
		if row != nil && row.Tool != "" {
			tool = truncate(strings.TrimPrefix(row.Tool, in.Summary+" · "), 14)
		}
		fmt.Fprintf(&b, "%-12s %-9s %-8d %-9s %s\n",
			truncate(in.ID, 12), statusStyle(in.Status).Render(in.Status), len(in.FindingIDs), tool, truncate(in.Summary, 60))
		if in.Result != "" {
			b.WriteString(stMuted.Render("  ↳ "+wrapText(truncate(in.Result, 220), m.viewport.Width-6)) + "\n")
		}
	}
	return b.String()
}

func (m *tuiModel) renderGraph() string {
	var b strings.Builder
	b.WriteString(stHeading.Render("Coverage / Graph") + "\n")
	b.WriteString(severityBar(m.findings) + "\n")
	if m.hasOrch || m.autoRunning {
		limit := 0
		if m.app != nil {
			limit = m.app.cfg.ContextWindow
		}
		b.WriteString(contextWindowBar("planner", m.orch.PlannerContextTokens, limit) + "\n")
	}
	if m.hasOrch {
		if m.graphGoalCollapsed {
			hint := "g: expand intents · ctrl+u/d: scroll"
			if len(m.orch.Facts) > 0 {
				hint = "↑/↓: select fact · enter: open · g: expand intents · ctrl+u/d: scroll"
			}
			b.WriteString(stMuted.Render(hint) + "\n\n")
		} else {
			b.WriteString(stMuted.Render("↑/↓: select · enter: open intent/fact · g: collapse intents · ctrl+u/d: scroll") + "\n\n")
		}
		goalState := "expanded"
		if m.graphGoalCollapsed {
			goalState = "collapsed"
		}
		fmt.Fprintf(&b, "%s %s %s %s\n", stAccent.Render("GOAL"), m.orch.Goal,
			statusStyle(m.orch.Status).Render("["+m.orch.Status+"]"), stMuted.Render("["+goalState+"]"))
		rows := m.clampGraphCursor()
		cursor := m.graphCursor
		rowIndex := 0
		if !m.graphGoalCollapsed {
			for i, in := range m.orch.Intents {
				branch := "├─"
				if i == len(m.orch.Intents)-1 {
					branch = "└─"
				}
				selected := rowIndex == cursor
				marker := "  "
				if selected {
					marker = stAccent.Render("› ")
				}
				line := fmt.Sprintf("%s %s %s %s", branch, stMuted.Render(in.ID), statusStyle(in.Status).Render("["+in.Status+"]"), truncate(in.Summary, 70))
				if len(in.FindingIDs) > 0 {
					line += " " + stMuted.Render(fmt.Sprintf("(%d finding(s))", len(in.FindingIDs)))
				}
				if selected {
					b.WriteString(marker + stAccent.Render(line) + "\n")
				} else {
					b.WriteString(marker + line + "\n")
				}
				rowIndex++
			}
		}
		// Facts are a separate segment: collapsing the Goal does not hide them.
		if len(m.orch.Facts) > 0 {
			b.WriteString("\n" + stHeading.Render("Facts") + "\n")
			for _, fact := range m.orch.Facts {
				selected := rowIndex == cursor
				marker := "  "
				if selected {
					marker = stAccent.Render("› ")
				}
				line := "  · " + truncate(fact, 120)
				if selected {
					b.WriteString(marker + stAccent.Render(line) + "\n")
				} else {
					b.WriteString(marker + line + "\n")
				}
				rowIndex++
			}
		}
		if !m.graphGoalCollapsed && len(rows) == 0 {
			b.WriteString("└─ " + stMuted.Render("no intents or facts yet") + "\n")
		}
		return b.String()
	}
	fmt.Fprintf(&b, "%s %s %s\n", stAccent.Render("SESSION"), shortID(m.app.sessionID), stMuted.Render("["+m.stateLabel()+"]"))
	limit := len(m.chat)
	if limit > 24 {
		limit = 24
	}
	for _, line := range m.chat[len(m.chat)-limit:] {
		switch line.Role {
		case "user":
			fmt.Fprintf(&b, "├─ %s %s\n", stUser.Render("USER"), truncate(line.Text, 90))
		case "assistant":
			fmt.Fprintf(&b, "├─ %s %s\n", stAssistant.Render("AGENT"), truncate(line.Text, 90))
		case "tool":
			fmt.Fprintf(&b, "│  ├─ %s %s\n", stTool.Render("TOOL"), truncate(line.Text, 80))
		case "result":
			fmt.Fprintf(&b, "│  └─ %s %s\n", stMuted.Render("RESULT"), truncate(line.Text, 80))
		}
	}
	if len(m.findings) > 0 {
		b.WriteString("└─ " + stHeading.Render("Findings") + "\n")
		for _, f := range m.findings {
			fmt.Fprintf(&b, "   ├─ %s %s\n", sevStyle(f.Severity).Render("["+strings.ToUpper(f.Severity)+"]"), truncate(f.Title, 60))
		}
	}
	return b.String()
}

func (m *tuiModel) findingsList() []Finding {
	items := append([]Finding(nil), m.findings...)
	sortFindings(items)
	return items
}

func (m *tuiModel) renderFindings() string {
	var b strings.Builder
	items := m.findingsList()
	b.WriteString(stHeading.Render("Vulnerabilities") + "  " + severityBar(items) + "\n\n")
	if len(items) == 0 {
		return b.String() + stMuted.Render("No findings yet. The RecordFinding tool writes them here.")
	}
	cursor := m.findingCursor
	if cursor >= len(items) {
		cursor = len(items) - 1
	}
	if cursor < 0 {
		cursor = 0
	}
	b.WriteString(fmt.Sprintf("%-9s %-15s %-9s %-38s %-30s %s\n", "SEVERITY", "STATUS", "INTENT", "TITLE", "LOCATION", "ENDPOINT"))
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	for i, f := range items {
		line := fmt.Sprintf("%-9s %-15s %-9s %-38s %-30s %s",
			sevStyle(f.Severity).Render(strings.ToUpper(f.Severity)),
			truncate(f.Status, 15), truncate(f.IntentID, 9), truncate(f.Title, 38), truncate(findingLocation(f), 30), truncate(f.Endpoint, 40))
		if i == cursor {
			b.WriteString(stAccent.Render("› ") + stAccent.Render(line) + "\n")
		} else {
			b.WriteString("  " + line + "\n")
		}
	}
	b.WriteString("\n" + stMuted.Render("↑/↓: select · enter: view details"))
	return b.String()
}

func (m *tuiModel) renderRSI() string {
	var b strings.Builder
	b.WriteString(stHeading.Render("RSI memory") + "  " + stMuted.Render("(lessons learned in this session)") + "\n")
	fmt.Fprintf(&b, "%s mode=%s scope=%s\n", stMuted.Render("state"), m.app.rsi.Mode(), m.app.rsi.Scope())
	fmt.Fprintf(&b, "%s %s\n\n", stMuted.Render("store"), m.app.rsi.StorePath())
	if len(m.lessons) == 0 {
		return b.String() + stMuted.Render("No lessons learned in this session yet. Global lessons are still injected into prompts.")
	}
	b.WriteString(fmt.Sprintf("%-12s %-10s %-8s %-30s %s\n", "ID", "KIND", "SUPPORT", "CUE", "ACTION"))
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	for _, l := range m.lessons {
		fmt.Fprintf(&b, "%-12s %-10s %-8d %-30s %s\n",
			truncate(l.ID, 12), statusStyle(l.Status).Render(l.Kind), l.Support,
			truncate(l.Cue, 30), truncate(l.Action, 70))
	}
	return b.String()
}

func (m *tuiModel) renderGuardrails() string {
	p := m.app.policy
	if p == nil {
		return stMuted.Render("Guardrails unavailable.")
	}
	var b strings.Builder
	b.WriteString(stHeading.Render("Guardrails") + "\n\n")
	fmt.Fprintf(&b, "  sandbox      %s  (mode %s)\n", m.app.sandbox.SandboxInfo(), m.app.cfg.Sandbox)
	fmt.Fprintf(&b, "  noise        %s\n", m.app.cfg.Noise)
	fmt.Fprintf(&b, "  egress gate  %s\n\n", p.ProxyURL)
	if !m.app.sandbox.Enabled && strings.ToLower(strings.TrimSpace(m.app.cfg.Sandbox)) != "off" {
		b.WriteString(stWarn.Render("  ! bubblewrap unavailable: Bash filesystem and network confinement are NOT active") + "\n\n")
	}

	b.WriteString(stHeading.Render("Editable") + stMuted.Render("  ↑/↓ select · enter edit/toggle/add") + "\n")
	rows := m.guardrailRows()
	cursor := m.guardCursor
	if cursor >= len(rows) {
		cursor = len(rows) - 1
	}
	if cursor < 0 {
		cursor = 0
	}
	prevGroup := ""
	for i, row := range rows {
		if row.group != prevGroup {
			if i > 0 {
				b.WriteString("\n")
			}
			b.WriteString(stMuted.Render("["+row.group+"]") + "\n")
			prevGroup = row.group
		}
		line := fmt.Sprintf("%-22s %s", row.label, row.value)
		if i == cursor {
			b.WriteString(stAccent.Render("› ") + stAccent.Render(line) + "\n")
			continue
		}
		b.WriteString("  " + line + "\n")
	}

	b.WriteString("\n" + stHeading.Render("Writable roots") + "\n")
	for _, root := range p.WritableRoots() {
		b.WriteString("  · " + root + "\n")
	}
	b.WriteString("\n" + stHeading.Render("Read roots") + "\n")
	for _, root := range p.ReadRoots() {
		b.WriteString("  · " + root + "\n")
	}
	return b.String()
}

func (m *tuiModel) renderActivity() string {
	var b strings.Builder
	b.WriteString(stHeading.Render("Activity") + "\n\n")
	if len(m.activity) == 0 {
		return b.String() + stMuted.Render("No activity yet.")
	}
	start := 0
	if len(m.activity) > 250 {
		start = len(m.activity) - 250
	}
	// Newest first: the most recent activity sits at the top and older entries
	// roll toward the bottom.
	lines := m.activity[start:]
	for i := len(lines) - 1; i >= 0; i-- {
		b.WriteString(stMuted.Render(lines[i]) + "\n")
	}
	return b.String()
}

func (m *tuiModel) renderAsk() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s\n\n", stHeading.Render("Worker requests"),
		stMuted.Render(fmt.Sprintf("%d pending", len(m.asks))))
	b.WriteString(stMuted.Render("Autonomous workers stay blocked on a request until you answer it (no timeout).") + "\n\n")
	if len(m.asks) == 0 {
		return b.String() + stMuted.Render("No pending requests. When a worker needs approval it appears here and switches to this tab.")
	}
	cursor := m.askCursor
	if cursor >= len(m.asks) {
		cursor = len(m.asks) - 1
	}
	if cursor < 0 {
		cursor = 0
	}
	fmt.Fprintf(&b, "%-14s %-8s %s\n", "CATEGORY", "AGE", "REQUEST (full command)")
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	width := maxInt(20, m.viewport.Width-6)
	for i, it := range m.asks {
		age := time.Since(it.Created).Round(time.Second)
		header := fmt.Sprintf("%-14s %-8s", truncate(it.Category, 14), age.String())
		if i == cursor {
			b.WriteString(stAccent.Render("› ") + stAccent.Render(header) + "\n")
		} else {
			b.WriteString("  " + header + "\n")
		}
		for _, line := range strings.Split(wrapText(it.Reason, width), "\n") {
			if i == cursor {
				b.WriteString(stAccent.Render("    "+line) + "\n")
			} else {
				b.WriteString("    " + line + "\n")
			}
		}
		b.WriteString("\n")
	}
	b.WriteString("\n" + stMuted.Render("↑/↓: select · y/enter: allow · n/d: deny"))
	return b.String()
}

func (m *tuiModel) renderResolve() string {
	var b strings.Builder
	items := m.blockedIntents()
	fmt.Fprintf(&b, "%s  %s\n\n", stHeading.Render("Blocked intents"),
		stMuted.Render(fmt.Sprintf("%d to resolve", len(items))))
	if len(items) == 0 {
		return b.String() + stMuted.Render("No blocked or failed intents. A worker that stops early or fails appears here with its reason.")
	}
	b.WriteString(stMuted.Render("↑/↓: select · enter/r: retry · a: accept as done") + "\n\n")
	cursor := m.resolveCursor
	if cursor >= len(items) {
		cursor = len(items) - 1
	}
	if cursor < 0 {
		cursor = 0
	}
	width := maxInt(20, m.viewport.Width-2)
	for i, in := range items {
		line := fmt.Sprintf("%-10s %-9s %s", truncate(in.ID, 10), in.Status, truncate(in.Summary, maxInt(20, width-24)))
		if i == cursor {
			b.WriteString(stAccent.Render("› ") + stAccent.Render(line) + "\n")
		} else {
			b.WriteString("  " + line + "\n")
		}
		detail := in.Error
		if strings.TrimSpace(detail) == "" {
			detail = in.Result
		}
		if strings.TrimSpace(detail) != "" {
			flat := strings.Join(strings.Fields(detail), " ")
			b.WriteString(stMuted.Render("    ↳ "+truncate(flat, maxInt(20, width-8))) + "\n")
		}
	}
	return b.String()
}

func (m *tuiModel) renderModal() string {
	md := m.modal
	if md == nil {
		return ""
	}
	width := minInt(76, maxInt(40, m.width-4))
	var b strings.Builder
	b.WriteString(stTitle.Render(md.Title) + "\n\n")
	switch md.Kind {
	case modalPermission:
		fmt.Fprintf(&b, "%s %s\n", stMuted.Render("tool:"), md.Name)
		fmt.Fprintf(&b, "%s %s\n\n", stMuted.Render("input:"), summarize(md.Input, width-12))
		b.WriteString("[y] allow once   [a] always allow " + md.Name + "   [n] deny")
	case modalQuestion:
		b.WriteString(wrapText(md.Question.Question, width-8) + "\n\n")
		for i, opt := range md.Question.Options {
			mark := "[ ]"
			if i < len(md.Option) && md.Option[i] {
				mark = "[x]"
			}
			fmt.Fprintf(&b, "%s %d) %s", mark, i+1, opt.Label)
			if opt.Description != "" {
				fmt.Fprintf(&b, " — %s", opt.Description)
			}
			b.WriteString("\n")
		}
		if md.Multi {
			b.WriteString("\nnumber: toggle · enter: submit · esc: cancel")
		} else {
			b.WriteString("\nnumber/enter: choose · esc: cancel")
		}
	case modalGuard:
		fmt.Fprintf(&b, "%s %s\n\n", stMuted.Render("category:"), md.Name)
		b.WriteString(wrapText(md.Body, width-8) + "\n\n")
		b.WriteString("[y] allow   [n] deny")
	case modalGuardEdit:
		b.WriteString(wrapText(md.Body, width-8) + "\n\n")
		b.WriteString(md.Editor.View() + "\n\n")
		b.WriteString(stMuted.Render("enter: apply · esc: cancel"))
	case modalContextEdit:
		b.WriteString(wrapText(md.Body, width-8) + "\n\n")
		b.WriteString(md.Area.View() + "\n\n")
		b.WriteString(stMuted.Render("ctrl+s: save · esc: cancel"))
	case modalSkillAdd:
		mark := func(n int) string {
			if md.SkillFocus == n {
				return stAccent.Render("› ") + "  "
			}
			return "  "
		}
		b.WriteString(mark(0) + stMuted.Render("name") + "\n")
		b.WriteString("  " + md.SkillName.View() + "\n\n")
		b.WriteString(mark(1) + stMuted.Render("description") + "\n")
		b.WriteString("  " + md.SkillDesc.View() + "\n\n")
		b.WriteString(mark(2) + stMuted.Render("instructions") + "\n")
		b.WriteString(md.SkillBody.View() + "\n\n")
		b.WriteString(stMuted.Render("tab: next · ctrl+s: save · esc: cancel"))
	case modalInputFlow:
		b.WriteString(m.renderInputFlow(md.InputDetail))
		b.WriteString("\n\n" + stMuted.Render("esc/enter: close"))
	case modalGraphDetail:
		b.WriteString(m.renderGraphDetail(md, width))
		b.WriteString("\n\n" + stMuted.Render("↑/↓: scroll · ctrl+u/d: page · esc/enter: close"))
	case modalFindingDetail:
		b.WriteString(m.renderFindingDetail(md.FindingDetail, md.modalScroll, width))
		b.WriteString("\n\n" + stMuted.Render("↑/↓: scroll · ctrl+u/d: page · c: copy full finding · esc/enter: close"))
		if md.CopyStatus != "" {
			b.WriteString("\n" + stMuted.Render(md.CopyStatus))
		}
	case modalModels:
		b.WriteString(m.renderModelChoices(md, width))
	case modalConfirmAuto:
		b.WriteString(wrapText(md.Body, width-8) + "\n\n")
		fmt.Fprintf(&b, "%s %s\n\n", stMuted.Render("goal:"), truncate(md.Goal, width-12))
		b.WriteString("[y] run autonomously   [n] cancel")
	}
	return stBox.Width(width).Render(b.String())
}

func (m *tuiModel) renderFindingDetail(f *Finding, scroll, width int) string {
	if f == nil {
		return ""
	}
	lines := findingDetailLines(*f, maxInt(20, width-8))
	visible := maxInt(5, m.height-16)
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
	if scroll > len(lines) {
		scroll = len(lines)
	}
	out := strings.Join(lines[scroll:end], "\n")
	if len(lines) > visible {
		out += fmt.Sprintf("\n\n%s", stMuted.Render(fmt.Sprintf("lines %d-%d of %d", scroll+1, end, len(lines))))
	}
	return out
}

// findingDetailText renders the full finding for the detail popup and for the
// "c" clipboard hotkey. It is deliberately independent of the viewport: copying
// must not depend on which lines are currently visible.
func findingDetailText(f Finding) string {
	var b strings.Builder
	title := fmt.Sprintf("[%s] %s", strings.ToUpper(orDefault(f.Severity, "info")), orDefault(f.Title, "Untitled finding"))
	b.WriteString(title + "\n\n")
	fmt.Fprintf(&b, "ID: %s · Status: %s · Confidence: %s\n", f.ID, orDefault(f.Status, "confirmed"), orDefault(f.Confidence, "medium"))
	fmt.Fprintf(&b, "Class: %s · CWE: %s\n", orNone(f.VulnClass), orNone(f.CWE))
	if f.ProofBasis != "" {
		fmt.Fprintf(&b, "Proof basis: %s\n", f.ProofBasis)
	}
	if f.SecondRole {
		b.WriteString("Second role: yes\n")
	}
	if f.EvidenceRef != "" {
		fmt.Fprintf(&b, "Evidence reference: %s\n", f.EvidenceRef)
	}
	if f.IntentID != "" {
		fmt.Fprintf(&b, "Intent: %s\n", f.IntentID)
	}
	fmt.Fprintf(&b, "Location: %s\n", findingLocation(f))
	if f.Asset != "" || f.Endpoint != "" {
		fmt.Fprintf(&b, "Asset: %s · Endpoint: %s\n", orNone(f.Asset), orNone(f.Endpoint))
	}
	fmt.Fprintf(&b, "Created: %s · Updated: %s\n", orNone(f.CreatedAt), orNone(f.UpdatedAt))

	section := func(title, body string) {
		body = strings.TrimSpace(body)
		if body == "" {
			return
		}
		fmt.Fprintf(&b, "\n%s:\n%s\n", title, body)
	}
	section("Description", f.Description)
	section("Impact", f.Impact)
	section("Evidence", f.Evidence)
	section("Counterevidence", f.CounterEvidence)
	section("Proof of Concept", derivePoC(f))
	section("Request", f.Request)
	section("Response", f.Response)
	section("Remediation", f.Remediation)
	section("Status note", f.Notes)
	if len(f.References) > 0 {
		b.WriteString("\nReferences:\n")
		for _, ref := range f.References {
			if ref = strings.TrimSpace(ref); ref != "" {
				fmt.Fprintf(&b, "- %s\n", ref)
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func findingDetailLines(f Finding, width int) []string {
	text := findingDetailText(f)
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			lines = append(lines, "")
			continue
		}
		lines = append(lines, strings.Split(wrapText(line, width), "\n")...)
	}
	return lines
}

func severityBar(findings []Finding) string {
	counts := map[string]int{}
	for _, f := range findings {
		counts[strings.ToLower(f.Severity)]++
	}
	order := []string{"critical", "high", "medium", "low", "info"}
	var parts []string
	for _, sev := range order {
		label := strings.ToUpper(sev[:1]) + sev[1:]
		parts = append(parts, fmt.Sprintf("%s %d", sevStyle(sev).Render(label), counts[sev]))
	}
	return strings.Join(parts, " · ")
}

func sevStyle(sev string) lipgloss.Style {
	switch strings.ToLower(sev) {
	case "critical":
		return stCritical
	case "high":
		return stHigh
	case "medium":
		return stMedium
	case "low":
		return stLow
	default:
		return stInfo
	}
}

func statusStyle(status string) lipgloss.Style {
	switch strings.ToLower(status) {
	case "done", "completed", "ready", "adopted":
		return stOK
	case "running", "planning", "planned", "resumed", "paused":
		return stWarn
	case "blocked", "failed", "retired", "error":
		return stError
	default:
		return stMuted
	}
}

func sortFindings(findings []Finding) {
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := rank[strings.ToLower(findings[i].Severity)], rank[strings.ToLower(findings[j].Severity)]
		if ri != rj {
			return ri < rj
		}
		return findings[i].CreatedAt > findings[j].CreatedAt
	})
}

func wrapText(s string, width int) string {
	if width <= 0 {
		return s
	}
	return wordwrap.String(s, width)
}

func shortID(id string) string {
	if len(id) <= 10 {
		return id
	}
	return id[:10]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
