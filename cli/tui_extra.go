package cli

import (
	"fmt"
	"strings"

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
	fmt.Fprintf(&b, "%s  %s\n\n", stHeading.Render("MCP servers"), stMuted.Render(fmt.Sprintf("%d configured", len(statuses))))
	if len(statuses) == 0 {
		b.WriteString(stMuted.Render("No MCP servers configured. Add \"mcp_servers\" to artemisia.json or pass --mcp-config <file>."))
		return b.String()
	}
	fmt.Fprintf(&b, "%-20s %-10s %-6s %s\n", "NAME", "STATUS", "TOOLS", "COMMAND")
	b.WriteString(stMuted.Render(strings.Repeat("─", maxInt(20, m.viewport.Width-2))) + "\n")
	for _, st := range statuses {
		status := "loaded"
		if !st.Enabled {
			status = "disabled"
		} else if st.Err != "" {
			status = "error"
		}
		cmd := strings.TrimSpace(st.Command + " " + strings.Join(st.Args, " "))
		fmt.Fprintf(&b, "%-20s %-10s %-6d %s\n",
			truncate(st.Name, 20), status, st.Tools, truncate(cmd, 60))
		if st.Err != "" {
			fmt.Fprintf(&b, "  %s\n", stMuted.Render(truncate(st.Err, m.viewport.Width-4)))
		}
	}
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
