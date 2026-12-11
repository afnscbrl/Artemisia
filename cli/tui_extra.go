package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/afnscbrl/Artemisia/orchestrator"
	"github.com/afnscbrl/Norma/llm"
	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/textinput"
)

func (m *tuiModel) renderContext() string {
	var b strings.Builder
	b.WriteString(stHeading.Render("Application context") + "\n\n")
	b.WriteString(stMuted.Render("What the target is, its main business flows and business objectives. The planner uses this to guide business-logic hypotheses.") + "\n\n")
	ctx := strings.TrimSpace(m.app.Context())
	if ctx == "" {
		b.WriteString(stMuted.Render("No context set yet. Press enter to describe the application."))
	} else {
		b.WriteString(ctx)
	}
	b.WriteString("\n\n" + stMuted.Render("enter/e: edit · ctrl+s in the editor: save"))
	return b.String()
}

func (m *tuiModel) renderSkills() string {
	hub := m.app.skillHub
	all := hub.List()
	var b strings.Builder
	blockedCount := 0
	for _, s := range all {
		if hub.Blocked(s.Name) {
			blockedCount++
		}
	}
	state := fmt.Sprintf("%d loaded · %d blocked", len(all), blockedCount)
	if hub.BlockAllActive() {
		state = fmt.Sprintf("%d loaded · ALL BLOCKED", len(all))
	}
	fmt.Fprintf(&b, "%s  %s\n\n", stHeading.Render("Skills"), stMuted.Render(state))
	if len(all) == 0 {
		b.WriteString(stMuted.Render("No skills loaded. Set --skills to a skills directory."))
	} else {
		cursor := m.skillCursor
		if cursor >= len(all) {
			cursor = len(all) - 1
		}
		if cursor < 0 {
			cursor = 0
		}
		fmt.Fprintf(&b, "%-28s %-16s %-6s %-14s %s\n", "NAME", "SOURCE", "USES", "STATE", "DESCRIPTION")
		b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
		for i, s := range all {
			source := "file"
			if hub.IsEphemeral(s.Name) {
				source = "ephemeral"
			}
			desc := s.Description
			if desc == "" {
				desc = s.WhenToUse
			}
			skillState := "available"
			if hub.Blocked(s.Name) {
				skillState = "blocked"
			}
			line := fmt.Sprintf("%-28s %-16s %-6d %-14s %s",
				truncate(s.Name, 28), source, hub.Uses(s.Name), skillState, truncate(desc, 80))
			if i == cursor {
				b.WriteString(stAccent.Render("› ") + stAccent.Render(line) + "\n")
			} else {
				b.WriteString("  " + line + "\n")
			}
		}
	}

	b.WriteString("\n" + stHeading.Render("In use this session") + "\n")
	used := hub.Used()
	if len(used) == 0 {
		b.WriteString(stMuted.Render("No skill has been invoked yet.") + "\n")
	} else {
		for _, u := range used {
			fmt.Fprintf(&b, "  %-28s %2d×  last %s\n", truncate(u.Name, 28), u.Count, u.Last.Format("15:04:05"))
		}
	}
	b.WriteString("\n" + stMuted.Render("↑/↓: select · b: block/unblock selected · B: block/unblock all · a: add ephemeral skill"))
	return b.String()
}

func (m *tuiModel) skillCommand(args string) {
	hub := m.app.skillHub
	if hub == nil {
		m.appendChat("system", "Skills unavailable.")
		return
	}
	fields := strings.Fields(args)
	if len(fields) == 0 {
		m.setTab(tabSkills)
		return
	}
	action := strings.ToLower(fields[0])
	if (action != "block" && action != "unblock") || len(fields) < 2 {
		m.appendChat("system", "usage: /skills [block|unblock <name|all>]")
		m.refreshViewport()
		return
	}
	target := fields[1]
	if target == "all" {
		if action == "block" {
			hub.BlockAll()
			m.appendChat("system", "all skills blocked for this session")
		} else {
			hub.UnblockAll()
			m.appendChat("system", "all skills unblocked for this session")
		}
	} else if action == "block" {
		hub.Block(target)
		m.appendChat("system", "skill blocked: "+target)
	} else if hub.BlockAllActive() {
		m.appendChat("system", "all skills are blocked; use /skills unblock all first")
	} else {
		hub.Unblock(target)
		m.appendChat("system", "skill unblocked: "+target)
	}
	m.snapshot()
	m.refreshViewport()
}

func (m *tuiModel) renderMCP() string {
	var b strings.Builder
	statuses := m.app.mcp.Statuses()
	enabled := 0
	for _, st := range statuses {
		if st.Enabled {
			enabled++
		}
	}
	fmt.Fprintf(&b, "%s  %s\n\n", stHeading.Render("MCP servers"), stMuted.Render(fmt.Sprintf("%d configured · %d enabled", len(statuses), enabled)))
	if len(statuses) == 0 {
		b.WriteString(stMuted.Render("No MCP servers configured. Add \"mcp_servers\" to artemisia.json or pass --mcp-config <file>."))
		return b.String()
	}
	cursor := m.mcpCursor
	if cursor >= len(statuses) {
		cursor = len(statuses) - 1
	}
	if cursor < 0 {
		cursor = 0
	}
	fmt.Fprintf(&b, "  %-20s %-10s %-6s %s\n", "NAME", "STATUS", "TOOLS", "COMMAND")
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	for i, st := range statuses {
		status := "loaded"
		if !st.Enabled {
			status = "disabled"
		} else if st.Err != "" {
			status = "error"
		}
		cmd := strings.TrimSpace(st.Command + " " + strings.Join(st.Args, " "))
		line := fmt.Sprintf("%-20s %-10s %-6d %s",
			truncate(st.Name, 20), status, st.Tools, truncate(cmd, 60))
		if i == cursor {
			b.WriteString(stAccent.Render("› ") + stAccent.Render(line) + "\n")
		} else {
			b.WriteString("  " + line + "\n")
		}
		if st.Err != "" && st.Err != "disabled" {
			fmt.Fprintf(&b, "  %s\n", stMuted.Render(truncate(st.Err, m.viewport.Width-4)))
		}
	}
	b.WriteString("\n" + stMuted.Render("↑/↓: select · enter/space: enable/disable for this session · servers disabled at startup need a session restart"))
	return b.String()
}

func (m *tuiModel) openContextEditor() {
	ta := textarea.New()
	ta.SetValue(m.app.Context())
	ta.SetWidth(maxInt(40, m.width-10))
	ta.SetHeight(maxInt(8, m.height-14))
	ta.Focus()
	m.modal = &modalState{
		Kind:  modalContextEdit,
		Title: "Application context",
		Body:  "Describe what the target is, its main business flows and business objectives.",
		Area:  ta,
	}
	m.refreshViewport()
}

func (m *tuiModel) openSkillEditor() {
	name := textinput.New()
	name.Placeholder = "skill-name (no spaces)"
	name.CharLimit = 80
	name.Focus()

	desc := textinput.New()
	desc.Placeholder = "one-line description of when to use it"
	desc.CharLimit = 300
	desc.Blur()

	body := textarea.New()
	body.Placeholder = "Step-by-step instructions for the agent..."
	body.SetWidth(maxInt(40, m.width-10))
	body.SetHeight(maxInt(6, m.height-18))
	body.Blur()

	m.modal = &modalState{
		Kind:      modalSkillAdd,
		Title:     "Add ephemeral skill",
		SkillName: name,
		SkillDesc: desc,
		SkillBody: body,
	}
	m.refreshViewport()
}

func (m *tuiModel) focusSkillField(md *modalState) {
	md.SkillName.Blur()
	md.SkillDesc.Blur()
	md.SkillBody.Blur()
	switch md.SkillFocus {
	case 0:
		md.SkillName.Focus()
	case 1:
		md.SkillDesc.Focus()
	default:
		md.SkillBody.Focus()
	}
}

func (m *tuiModel) submitSkillForm(md *modalState) {
	name := strings.TrimSpace(md.SkillName.Value())
	desc := strings.TrimSpace(md.SkillDesc.Value())
	body := strings.TrimSpace(md.SkillBody.Value())
	if err := m.app.skillHub.AddEphemeral(name, desc, body); err != nil {
		m.appendActivity("skill: " + err.Error())
		m.refreshViewport()
		return
	}
	m.modal = nil
	m.appendActivity("skill added: " + name)
	m.refreshViewport()
}

func (m *tuiModel) sessionInfo() {
	m.appendChat("system", fmt.Sprintf("session: %s · artifacts: %s · transcript: %s",
		m.app.sessionID, m.app.dir, filepath.Join(m.app.cfg.SessionsDir, m.app.sessionID+".jsonl")))
	m.refreshViewport()
}

func (m *tuiModel) listSessions() {
	entries, err := os.ReadDir(m.app.cfg.SessionsDir)
	if err != nil {
		m.appendChat("system", "sessions: "+err.Error())
		return
	}
	type sessionEntry struct {
		id   string
		when int64
	}
	var items []sessionEntry
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		items = append(items, sessionEntry{
			id:   strings.TrimSuffix(e.Name(), ".jsonl"),
			when: info.ModTime().UnixNano(),
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].when > items[j].when })
	if len(items) == 0 {
		m.appendChat("system", "No sessions yet.")
		return
	}
	m.appendChat("system", "sessions (newest first):")
	for _, it := range items {
		m.appendChat("system", "  "+it.id)
	}
	m.refreshViewport()
}

func (m *tuiModel) pauseSession() {
	paused := false
	if m.autoRunning {
		m.app.PauseOrchestrator()
		paused = true
	}
	if m.running && m.cancel != nil {
		m.cancel()
		paused = true
	}
	if m.chatRunning && m.chatCancel != nil {
		m.chatCancel()
		paused = true
	}
	id := m.app.sessionID
	if paused {
		m.appendChat("system", "session pause requested: "+id+" · resume with /resume "+id)
	} else {
		m.appendChat("system", "session is idle: "+id+" · resume later with /resume "+id)
	}
	m.appendActivity("session pause: " + id)
	m.refreshViewport()
}

func (m *tuiModel) resumeSession(id string) {
	id = strings.TrimSpace(id)
	if id == "" {
		m.appendChat("system", "usage: /resume <session-id> (use /sessions to list ids)")
		m.refreshViewport()
		return
	}
	if m.running || m.autoRunning || m.chatRunning {
		m.appendChat("system", "finish or pause the current run before resuming another session")
		m.refreshViewport()
		return
	}
	next, err := newHarness(m.app.cfg, "", id, m.bridge.callbacks())
	if err != nil {
		m.appendChat("system", "resume: "+err.Error())
		m.refreshViewport()
		return
	}
	old := m.app
	m.app = next
	_ = old.Close()

	m.chat = nil
	m.streaming = false
	m.activity = nil
	m.agents = map[string]*agentRow{}
	m.agentOrder = nil
	m.planner = agentRow{ID: "planner", Status: "idle"}
	m.findings = nil
	m.lessons = nil
	m.endpoints = nil
	m.inputs = nil
	m.asks = nil
	m.hasOrch = false
	m.orch = orchestrator.State{}
	m.inputCursor = 0
	m.findingCursor = 0
	m.askCursor = 0
	m.resolveCursor = 0
	m.skillCursor = 0
	m.graphResultsExpanded = false
	m.graphFactsExpanded = false
	m.modal = nil
	m.usage = llm.Usage{}
	m.status = "ready"
	m.cancel = nil
	m.chatCancel = nil
	m.input.SetValue("")
	m.appendChat("system", "resumed session: "+id)
	m.appendActivity("session resumed: " + id)
	m.snapshot()
	m.setTab(tabChat)
	if m.hasOrch && strings.TrimSpace(m.orch.Goal) != "" &&
		(m.orch.Status == orchestrator.StatusPaused || m.orch.Status == orchestrator.StatusRunning) {
		m.appendChat("system", "paused autonomous run found; resuming: "+m.orch.Goal)
		m.requestAuto(m.orch.Goal, m.orch.InputFocus)
	}
}
