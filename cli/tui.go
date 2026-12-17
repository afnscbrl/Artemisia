package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/afnscbrl/Artemisia/orchestrator"
	"github.com/afnscbrl/Artemisia/rsi"
	"github.com/afnscbrl/Norma/harness"
	"github.com/afnscbrl/Norma/llm"
	"github.com/afnscbrl/Norma/permission"
	"github.com/afnscbrl/Norma/tool"
	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
)

const (
	tabChat = iota
	tabContext
	tabAgents
	tabGraph
	tabEndpoints
	tabInputs
	tabFindings
	tabGuardrails
	tabSkills
	tabMCP
	tabRSI
	tabActivity
	tabAsk
	tabResolve
	tabCodeRead
	tabCount
)

var tabNames = []string{"Chat", "Context", "Agents", "Graph", "Endpoints", "Inputs", "Findings", "Guardrails", "Skills", "MCP", "RSI", "Activity", "Ask", "Resolve", "Code Read"}

// ---- bridge -----------------------------------------------------------------

type tuiBridge struct {
	events chan tea.Msg
	done   chan struct{}
	once   sync.Once
}

func newTUIBridge() *tuiBridge {
	return &tuiBridge{events: make(chan tea.Msg, 1024), done: make(chan struct{})}
}

func (b *tuiBridge) send(msg tea.Msg) {
	select {
	case b.events <- msg:
	case <-b.done:
	}
}

func (b *tuiBridge) close() {
	b.once.Do(func() { close(b.done) })
}

func (b *tuiBridge) callbacks() callbacks {
	return callbacks{canUse: b.askPermission, ask: b.askQuestion, approve: b.approve}
}

func (b *tuiBridge) askPermission(ctx context.Context, name string, input json.RawMessage, _ permission.Context) permission.Decision {
	resp := make(chan permission.Decision, 1)
	b.send(tuiPermissionReq{Name: name, Input: input, Resp: resp})
	select {
	case d := <-resp:
		return d
	case <-ctx.Done():
		return permission.Denied("canceled")
	case <-b.done:
		return permission.Denied("closed")
	}
}

func (b *tuiBridge) askQuestion(ctx context.Context, q tool.Question) tool.Answer {
	resp := make(chan tool.Answer, 1)
	b.send(tuiQuestionReq{Question: q, Resp: resp})
	select {
	case a := <-resp:
		return a
	case <-ctx.Done():
		return tool.Answer{}
	case <-b.done:
		return tool.Answer{}
	}
}

func (b *tuiBridge) approve(ctx context.Context, category, reason string) bool {
	resp := make(chan bool, 1)
	b.send(tuiGuardReq{Category: category, Reason: reason, Resp: resp})
	select {
	case ok := <-resp:
		return ok
	case <-ctx.Done():
		return false
	case <-b.done:
		return false
	}
}

// ask routes an autonomous worker's approval request to the Ask tab. The caller
// blocks until the operator answers or the run is canceled; there is deliberately
// no timeout, so a pending worker waits indefinitely.
func (b *tuiBridge) ask(ctx context.Context, category, reason string) bool {
	item := &askItem{Category: category, Reason: reason, Created: time.Now(), Resp: make(chan bool, 1)}
	b.send(tuiAskReq{Item: item})
	select {
	case ok := <-item.Resp:
		return ok
	case <-ctx.Done():
		return false
	case <-b.done:
		return false
	}
}

type tuiPermissionReq struct {
	Name  string
	Input json.RawMessage
	Resp  chan permission.Decision
}

type tuiQuestionReq struct {
	Question tool.Question
	Resp     chan tool.Answer
}

type tuiGuardReq struct {
	Category string
	Reason   string
	Resp     chan bool
}

// askItem is one worker request awaiting an operator decision in the Ask tab.
type askItem struct {
	Category string
	Reason   string
	Created  time.Time
	Resp     chan bool
}

type tuiAskReq struct{ Item *askItem }

type tuiAgentEvent struct {
	Ev  harness.Event
	Err error
}

type tuiChatDone struct {
	Err      error
	Usage    llm.Usage
	Adopted  []rsi.Lesson
	Parallel bool // a /chat side turn running alongside /auto
}

type tuiModelsMsg struct {
	Choices  []ModelChoice
	Warnings []string
	Err      error
	Filter   string
}

type tuiOrchEvent struct{ Ev orchestrator.Event }

type tuiAutoDone struct {
	State orchestrator.State
	Err   error
}

type tuiTickMsg struct{}

type tuiStartupMsg struct{}

type tuiClosedMsg struct{}

func waitTUIEvent(b *tuiBridge) tea.Cmd {
	return func() tea.Msg {
		select {
		case msg := <-b.events:
			return msg
		case <-b.done:
			return tuiClosedMsg{}
		}
	}
}

func tickTUI() tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return tuiTickMsg{} })
}

// ---- model ------------------------------------------------------------------

type chatLine struct {
	Role   string // user | assistant | tool | result | system | thinking
	Source string // "" for the main/planner chat, "chat" for a /chat side turn
	Text   string
}

type agentRow struct {
	ID       string
	Summary  string
	Status   string
	Tool     string
	Result   string
	Findings int
	Updated  time.Time
}

type modalKind int

const (
	modalNone modalKind = iota
	modalPermission
	modalQuestion
	modalGuard
	modalGuardEdit
	modalContextEdit
	modalSkillAdd
	modalInputFlow
	modalFindingDetail
	modalGraphDetail
	modalModels
	modalConfirmAuto
)

type modalState struct {
	Kind modalKind

	Title      string
	Body       string
	Name       string
	Input      json.RawMessage
	Goal       string
	InputFocus bool
	Multi      bool
	Option     []bool

	Editor   textinput.Model
	OnSubmit func(string)

	Area textarea.Model

	SkillName  textinput.Model
	SkillDesc  textinput.Model
	SkillBody  textarea.Model
	SkillFocus int

	InputDetail *Input

	FindingDetail *Finding
	CopyStatus    string
	GraphBody     string
	modalScroll   int
	ModelChoices  []ModelChoice
	ModelCursor   int

	Question       tool.Question
	RespPermission chan permission.Decision
	RespAnswer     chan tool.Answer
	RespBool       chan bool
}

type tuiModel struct {
	app     *app
	bridge  *tuiBridge
	version string

	width, height int
	active        int

	input    textinput.Model
	viewport viewport.Model

	chat      []chatLine
	streaming bool
	activity  []string

	agents     map[string]*agentRow
	agentOrder []string
	planner    agentRow

	findings      []Finding
	findingCursor int
	findingReveal bool
	lessons       []rsi.Lesson
	orch          orchestrator.State
	hasOrch       bool

	// Graph tab: collapse the whole Goal tree and select one intent/fact to open.
	graphGoalCollapsed bool
	graphCursor        int
	graphReveal        bool

	endpoints   []Endpoint
	inputs      []Input
	inputCursor int
	skillCursor int
	mcpCursor   int

	asks      []*askItem
	askCursor int

	resolveCursor int

	running     bool
	autoRunning bool
	status      string
	spinner     int
	modal       *modalState
	copyText    func(string) error

	// Context-window gauges. The manual chat session and the autonomous planner
	// are tracked independently so the two windows are never mixed: chatContext
	// comes from the main session's usage deltas, while the planner's gauge is
	// read from the orchestration state (PlannerContextTokens).
	chatContext   int
	chatUsagePrev llm.Usage

	always      map[string]bool
	autoApprove bool
	cancel      context.CancelFunc

	// Parallel /chat turn: the main agent runs alongside /auto without touching
	// the autonomous loop's running/cancel state.
	chatRunning bool
	chatCancel  context.CancelFunc

	guardCursor int

	startupPrompt string
	startupGoal   string
}

func newTUIModel(h *app, bridge *tuiBridge, version, startupPrompt, startupGoal string) *tuiModel {
	ti := textinput.New()
	ti.Placeholder = "Message, /auto <goal>, /help"
	ti.CharLimit = 8000
	ti.Width = 80
	ti.Focus()
	vp := viewport.New(80, 20)
	m := &tuiModel{
		app:           h,
		bridge:        bridge,
		version:       version,
		width:         100,
		height:        30,
		input:         ti,
		viewport:      vp,
		agents:        map[string]*agentRow{},
		always:        map[string]bool{},
		copyText:      copyToClipboard,
		status:        "idle",
		startupPrompt: startupPrompt,
		startupGoal:   startupGoal,
	}
	if h != nil && h.sess != nil {
		// Resumed sessions restore cumulative usage; seed the baseline so the
		// first KindUsage delta is per-turn, and show an initial estimate until
		// the provider reports the real prompt size.
		m.chatUsagePrev = h.sess.Usage()
		m.chatContext = h.ChatContextTokens()
	}
	if h != nil && h.targetReset != nil {
		note := "session target changed: previous engagement state (context, surface map and planner state) was archived"
		if h.targetReset.Archive != "" {
			note += " at " + h.targetReset.Archive
		}
		m.chat = append(m.chat, chatLine{Role: "system", Text: note})
	}
	if h != nil && strings.TrimSpace(h.cfg.Model) == "" {
		m.chat = append(m.chat, chatLine{Role: "system", Text: "no model selected: run /models to choose one from a connected provider"})
	}
	m.planner = agentRow{ID: "planner", Status: "idle"}
	m.resize()
	return m
}

func (m *tuiModel) Init() tea.Cmd {
	m.snapshot()
	cmds := []tea.Cmd{waitTUIEvent(m.bridge), tickTUI(), textinput.Blink}
	if m.startupPrompt != "" || m.startupGoal != "" {
		cmds = append(cmds, func() tea.Msg { return tuiStartupMsg{} })
	}
	return tea.Batch(cmds...)
}

func (m *tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.resize()
		m.refreshViewport()
		return m, nil

	case tuiClosedMsg:
		return m, tea.Quit

	case tuiStartupMsg:
		startupPrompt, startupGoal := m.startupPrompt, m.startupGoal
		m.startupGoal, m.startupPrompt = "", ""
		if startupGoal != "" {
			m.requestAuto(startupGoal, false)
			return m, waitTUIEvent(m.bridge)
		}
		if startupPrompt != "" {
			m.input.SetValue(startupPrompt)
			cmd := m.submit()
			return m, tea.Batch(waitTUIEvent(m.bridge), cmd)
		}
		return m, waitTUIEvent(m.bridge)

	case tuiTickMsg:
		m.snapshot()
		m.spinner++
		m.refreshViewport()
		return m, tickTUI()

	case tuiPermissionReq:
		if m.always[msg.Name] {
			msg.Resp <- permission.Allowed()
			return m, waitTUIEvent(m.bridge)
		}
		m.modal = &modalState{Kind: modalPermission, Title: "Tool approval", Name: msg.Name, Input: msg.Input, RespPermission: msg.Resp}
		m.refreshViewport()
		return m, waitTUIEvent(m.bridge)

	case tuiQuestionReq:
		m.modal = &modalState{
			Kind: modalQuestion, Title: "Question", Question: msg.Question, RespAnswer: msg.Resp,
			Multi: msg.Question.MultiSelect, Option: make([]bool, len(msg.Question.Options)),
		}
		m.refreshViewport()
		return m, waitTUIEvent(m.bridge)

	case tuiGuardReq:
		m.modal = &modalState{Kind: modalGuard, Title: "Guardrail", Name: msg.Category, Body: msg.Reason, RespBool: msg.Resp}
		m.refreshViewport()
		return m, waitTUIEvent(m.bridge)

	case tuiAskReq:
		if msg.Item != nil {
			m.asks = append(m.asks, msg.Item)
			m.appendActivity("worker request: " + msg.Item.Category + " — " + msg.Item.Reason)
			if m.modal == nil {
				m.setTab(tabAsk)
			}
			m.refreshViewport()
		}
		return m, waitTUIEvent(m.bridge)

	case tuiAgentEvent:
		m.handleAgentEvent(msg)
		m.refreshViewport()
		return m, waitTUIEvent(m.bridge)

	case tuiChatDone:
		if msg.Parallel {
			// A /chat side turn finished; the autonomous loop is untouched.
			m.chatRunning = false
			m.chatCancel = nil
			if msg.Err != nil {
				m.appendChat("system", "chat error: "+msg.Err.Error())
			}
			m.snapshot()
			m.refreshViewport()
			return m, waitTUIEvent(m.bridge)
		}
		m.running = false
		m.cancel = nil
		if msg.Err != nil {
			m.appendChat("system", "error: "+msg.Err.Error())
		}
		for _, l := range msg.Adopted {
			m.appendActivity(fmt.Sprintf("rsi adopted caution: %s", l.Cue))
		}
		m.snapshot()
		m.refreshViewport()
		return m, waitTUIEvent(m.bridge)

	case tuiOrchEvent:
		m.handleOrchEvent(msg.Ev)
		m.refreshViewport()
		return m, waitTUIEvent(m.bridge)

	case tuiAutoDone:
		m.running = false
		m.autoRunning = false
		m.cancel = nil
		m.asks = nil
		m.askCursor = 0
		if msg.Err != nil {
			m.appendChat("system", "auto error: "+msg.Err.Error())
		}
		m.appendActivity(fmt.Sprintf("auto %s: %s", strings.ToUpper(msg.State.Status), msg.State.Reason))
		m.appendChat("system", fmt.Sprintf("auto %s: %s", strings.ToUpper(msg.State.Status), msg.State.Reason))
		m.snapshot()
		m.refreshViewport()
		return m, waitTUIEvent(m.bridge)

	case tuiModelsMsg:
		if msg.Err != nil {
			m.appendChat("system", "models: "+msg.Err.Error())
		} else {
			choices := filterModelChoices(msg.Choices, msg.Filter)
			if len(choices) == 0 {
				if strings.TrimSpace(msg.Filter) != "" {
					m.appendChat("system", fmt.Sprintf("models: no match for %q", msg.Filter))
				} else {
					m.appendChat("system", "models: no models available from connected providers")
				}
			} else {
				m.modal = &modalState{
					Kind:         modalModels,
					Title:        "Models",
					Body:         strings.Join(msg.Warnings, " · "),
					ModelChoices: choices,
					ModelCursor:  currentModelChoiceIndex(choices, m.app.cfg),
				}
			}
		}
		m.snapshot()
		m.refreshViewport()
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}

	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

func (m *tuiModel) View() string {
	if m.width <= 0 {
		m.width = 100
	}
	if m.height <= 0 {
		m.height = 30
	}
	header := m.renderHeader()
	tabs := m.renderTabs()
	if m.modal != nil {
		body := lipglossPlace(m.width, maxInt(3, m.height-2), m.renderModal())
		return strings.Join([]string{header, tabs, body}, "\n")
	}
	content := m.renderViewport()
	status := m.renderStatus()
	input := m.renderInput()
	return strings.Join([]string{header, tabs, content, status, input}, "\n")
}

func (m *tuiModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if m.modal != nil {
		return m.handleModalKey(msg)
	}
	switch key {
	case "ctrl+c":
		m.shutdown()
		return m, tea.Quit
	case "esc":
		if m.chatRunning && m.chatCancel != nil {
			m.chatCancel()
			m.appendChat("system", "/chat turn canceled")
			return m, nil
		}
		if m.running && m.cancel != nil {
			m.cancel()
			m.appendChat("system", "canceled")
		}
		return m, nil
	case "tab":
		m.setTab((m.active + 1) % tabCount)
		return m, nil
	case "shift+tab":
		m.setTab((m.active - 1 + tabCount) % tabCount)
		return m, nil
	case "pgup":
		m.viewport.ScrollUp(maxInt(1, m.viewport.Height/2))
		return m, nil
	case "pgdown":
		m.viewport.ScrollDown(maxInt(1, m.viewport.Height/2))
		return m, nil
	case "ctrl+u", "alt+up":
		if m.active != tabChat {
			m.viewport.ScrollUp(maxInt(1, m.viewport.Height/2))
			return m, nil
		}
	case "ctrl+d", "alt+down":
		if m.active != tabChat {
			m.viewport.ScrollDown(maxInt(1, m.viewport.Height/2))
			return m, nil
		}
	case "home":
		if m.active != tabChat {
			m.viewport.GotoTop()
			return m, nil
		}
	case "end":
		if m.active != tabChat {
			m.viewport.GotoBottom()
			return m, nil
		}
	}

	// In Chat, the side arrows move the prompt cursor while there is room, but
	// at the start/end of the input they switch tabs. This keeps tab navigation
	// working from the default tab without breaking text editing.
	if m.active == tabChat && (key == "left" || key == "right") {
		pos := m.input.Position()
		end := len([]rune(m.input.Value()))
		if key == "left" && pos == 0 {
			m.setTab((m.active - 1 + tabCount) % tabCount)
			return m, nil
		}
		if key == "right" && pos >= end {
			m.setTab((m.active + 1) % tabCount)
			return m, nil
		}
	}

	if m.active == tabAgents {
		switch key {
		case "-", "_":
			n := m.app.SetAutoWorkers(m.app.AutoWorkers() - 1)
			m.appendActivity(fmt.Sprintf("workers: max %d", n))
			m.refreshViewport()
			return m, nil
		case "+", "=":
			n := m.app.SetAutoWorkers(m.app.AutoWorkers() + 1)
			m.appendActivity(fmt.Sprintf("workers: max %d", n))
			m.refreshViewport()
			return m, nil
		}
	}

	if m.active == tabInputs {
		switch key {
		case "up", "k":
			if m.inputCursor > 0 {
				m.inputCursor--
			}
			m.refreshViewport()
			return m, nil
		case "down", "j":
			if m.inputCursor < len(m.inputs)-1 {
				m.inputCursor++
			}
			m.refreshViewport()
			return m, nil
		case "enter":
			if m.inputCursor >= 0 && m.inputCursor < len(m.inputs) {
				in := m.inputs[m.inputCursor]
				m.modal = &modalState{Kind: modalInputFlow, Title: "Input flow", InputDetail: &in}
				m.refreshViewport()
			}
			return m, nil
		}
	}

	if m.active == tabAsk {
		switch key {
		case "up", "k":
			if m.askCursor > 0 {
				m.askCursor--
			}
			m.refreshViewport()
			return m, nil
		case "down", "j":
			if m.askCursor < len(m.asks)-1 {
				m.askCursor++
			}
			m.refreshViewport()
			return m, nil
		case "y", "a", "enter":
			m.resolveAsk(true)
			return m, nil
		case "n", "d":
			m.resolveAsk(false)
			return m, nil
		}
	}

	if m.active == tabResolve {
		switch key {
		case "up", "k":
			if m.resolveCursor > 0 {
				m.resolveCursor--
			}
			m.refreshViewport()
			return m, nil
		case "down", "j":
			if m.resolveCursor < len(m.blockedIntents())-1 {
				m.resolveCursor++
			}
			m.refreshViewport()
			return m, nil
		case "enter", "r":
			m.resolveRetry()
			return m, nil
		case "a":
			m.resolveAccept()
			return m, nil
		}
	}

	if m.active == tabContext {
		if key == "enter" || key == "e" {
			m.openContextEditor()
			return m, nil
		}
	}

	if m.active == tabFindings {
		items := m.findingsList()
		switch key {
		case "up", "k":
			if m.findingCursor > 0 {
				m.findingCursor--
			}
			m.findingReveal = true
			m.refreshViewport()
			return m, nil
		case "down", "j":
			if m.findingCursor < len(items)-1 {
				m.findingCursor++
			}
			m.findingReveal = true
			m.refreshViewport()
			return m, nil
		case "enter":
			if len(items) > 0 {
				if m.findingCursor >= len(items) {
					m.findingCursor = len(items) - 1
				}
				if m.findingCursor < 0 {
					m.findingCursor = 0
				}
				f := items[m.findingCursor]
				m.modal = &modalState{Kind: modalFindingDetail, Title: "Finding details", FindingDetail: &f}
				m.refreshViewport()
			}
			return m, nil
		}
	}

	if m.active == tabSkills {
		skills := m.app.skillHub.List()
		switch key {
		case "up", "k":
			if m.skillCursor > 0 {
				m.skillCursor--
			}
			m.refreshViewport()
			return m, nil
		case "down", "j":
			if m.skillCursor < len(skills)-1 {
				m.skillCursor++
			}
			m.refreshViewport()
			return m, nil
		case "b":
			if len(skills) > 0 {
				if m.skillCursor >= len(skills) {
					m.skillCursor = len(skills) - 1
				}
				if m.skillCursor < 0 {
					m.skillCursor = 0
				}
				name := skills[m.skillCursor].Name
				before := m.app.skillHub.Blocked(name)
				m.app.skillHub.ToggleBlock(name)
				after := m.app.skillHub.Blocked(name)
				switch {
				case before == after && after:
					m.appendActivity("skill " + name + " remains blocked by the all-skills block")
				case after:
					m.appendActivity("skill blocked: " + name)
				default:
					m.appendActivity("skill unblocked: " + name)
				}
				m.refreshViewport()
			}
			return m, nil
		case "B":
			all := m.app.skillHub.ToggleBlockAll()
			if all {
				m.appendActivity("all skills blocked for this session")
			} else {
				m.appendActivity("all skills unblocked for this session")
			}
			m.refreshViewport()
			return m, nil
		case "a":
			m.openSkillEditor()
			return m, nil
		}
	}

	if m.active == tabMCP {
		statuses := m.app.mcp.Statuses()
		switch key {
		case "up", "k":
			if m.mcpCursor > 0 {
				m.mcpCursor--
			}
			m.refreshViewport()
			return m, nil
		case "down", "j":
			if m.mcpCursor < len(statuses)-1 {
				m.mcpCursor++
			}
			m.refreshViewport()
			return m, nil
		case "enter", " ", "t":
			if len(statuses) > 0 {
				if m.mcpCursor >= len(statuses) {
					m.mcpCursor = len(statuses) - 1
				}
				if m.mcpCursor < 0 {
					m.mcpCursor = 0
				}
				name := statuses[m.mcpCursor].Name
				enabled, err := m.app.ToggleMCP(name)
				switch {
				case err != nil:
					m.appendActivity("mcp: " + err.Error())
				case enabled:
					m.appendActivity("mcp enabled: " + name)
				default:
					m.appendActivity("mcp disabled: " + name)
				}
				m.refreshViewport()
			}
			return m, nil
		}
	}

	if m.active == tabGraph && m.hasOrch {
		switch key {
		case "g":
			m.graphGoalCollapsed = !m.graphGoalCollapsed
			m.clampGraphCursor()
			m.graphReveal = true
			m.refreshViewport()
			return m, nil
		case "up", "k":
			m.moveGraphCursor(-1)
			m.graphReveal = true
			m.refreshViewport()
			return m, nil
		case "down", "j":
			m.moveGraphCursor(1)
			m.graphReveal = true
			m.refreshViewport()
			return m, nil
		case "enter":
			m.openGraphDetail()
			m.refreshViewport()
			return m, nil
		}
	}

	if m.active == tabGuardrails {
		rows := m.guardrailRows()
		switch key {
		case "up", "k":
			if m.guardCursor > 0 {
				m.guardCursor--
			}
			m.refreshViewport()
			return m, nil
		case "down", "j":
			if m.guardCursor < len(rows)-1 {
				m.guardCursor++
			}
			m.refreshViewport()
			return m, nil
		case "enter":
			m.editGuardrail()
			m.refreshViewport()
			return m, nil
		}
	}

	if m.active != tabChat {
		switch key {
		case "q":
			m.shutdown()
			return m, tea.Quit
		case "up", "k":
			m.viewport.ScrollUp(1)
		case "down", "j":
			m.viewport.ScrollDown(1)
		case "left":
			m.setTab((m.active - 1 + tabCount) % tabCount)
		case "right":
			m.setTab((m.active + 1) % tabCount)
		default:
			if key == "0" {
				m.setTab(9)
				return m, nil
			}
			if len(key) == 1 && key[0] >= '1' && key[0] <= '9' {
				n := int(key[0] - '0')
				if n >= 1 && n <= tabCount {
					m.setTab(n - 1)
				}
			}
		}
		return m, nil
	}

	if key == "enter" {
		return m, m.submit()
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

func (m *tuiModel) handleModalKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	md := m.modal
	if md == nil {
		return m, nil
	}
	key := msg.String()
	if key == "ctrl+c" {
		switch md.Kind {
		case modalPermission:
			md.RespPermission <- permission.Denied("quit")
		case modalQuestion:
			md.RespAnswer <- tool.Answer{}
		case modalGuard:
			md.RespBool <- false
		}
		m.shutdown()
		return m, tea.Quit
	}
	switch md.Kind {
	case modalPermission:
		switch key {
		case "y", "enter":
			md.RespPermission <- permission.Allowed()
			m.modal = nil
		case "a":
			m.always[md.Name] = true
			md.RespPermission <- permission.Allowed()
			m.modal = nil
		case "n", "esc":
			md.RespPermission <- permission.Denied("denied by operator")
			m.modal = nil
		}
	case modalQuestion:
		switch key {
		case "esc":
			md.RespAnswer <- tool.Answer{}
			m.modal = nil
		case "enter":
			var selected []string
			for i, on := range md.Option {
				if on && i < len(md.Question.Options) {
					selected = append(selected, md.Question.Options[i].Label)
				}
			}
			if !md.Multi && len(selected) == 0 {
				for i, on := range md.Option {
					if on && i < len(md.Question.Options) {
						selected = append(selected, md.Question.Options[i].Label)
					}
				}
			}
			md.RespAnswer <- tool.Answer{Selected: selected}
			m.modal = nil
		default:
			if n, err := strconv.Atoi(key); err == nil && n >= 1 && n <= len(md.Option) {
				if md.Multi {
					md.Option[n-1] = !md.Option[n-1]
				} else {
					for i := range md.Option {
						md.Option[i] = i == n-1
					}
				}
			}
		}
	case modalGuard:
		switch key {
		case "y", "enter":
			md.RespBool <- true
			m.modal = nil
		case "n", "esc":
			md.RespBool <- false
			m.modal = nil
		}
	case modalGuardEdit:
		switch key {
		case "esc":
			m.modal = nil
		case "enter":
			value := strings.TrimSpace(md.Editor.Value())
			submit := md.OnSubmit
			m.modal = nil
			if submit != nil {
				submit(value)
			}
		default:
			var cmd tea.Cmd
			md.Editor, cmd = md.Editor.Update(msg)
			m.refreshViewport()
			return m, cmd
		}
	case modalContextEdit:
		switch key {
		case "esc":
			m.modal = nil
		case "ctrl+s":
			value := md.Area.Value()
			m.modal = nil
			if err := m.app.SetContext(strings.TrimSpace(value)); err != nil {
				m.appendActivity("context: " + err.Error())
			} else {
				m.appendActivity("context: saved")
			}
		default:
			var cmd tea.Cmd
			md.Area, cmd = md.Area.Update(msg)
			m.refreshViewport()
			return m, cmd
		}
	case modalSkillAdd:
		switch key {
		case "esc":
			m.modal = nil
		case "ctrl+s":
			m.submitSkillForm(md)
			return m, nil
		case "tab", "shift+tab":
			if key == "tab" {
				md.SkillFocus = (md.SkillFocus + 1) % 3
			} else {
				md.SkillFocus = (md.SkillFocus + 2) % 3
			}
			m.focusSkillField(md)
			m.refreshViewport()
			return m, nil
		case "enter":
			if md.SkillFocus < 2 {
				md.SkillFocus++
				m.focusSkillField(md)
				m.refreshViewport()
				return m, nil
			}
			var cmd tea.Cmd
			md.SkillBody, cmd = md.SkillBody.Update(msg)
			m.refreshViewport()
			return m, cmd
		default:
			var cmd tea.Cmd
			switch md.SkillFocus {
			case 0:
				md.SkillName, cmd = md.SkillName.Update(msg)
			case 1:
				md.SkillDesc, cmd = md.SkillDesc.Update(msg)
			default:
				md.SkillBody, cmd = md.SkillBody.Update(msg)
			}
			m.refreshViewport()
			return m, cmd
		}
	case modalInputFlow:
		switch key {
		case "esc", "enter", "q":
			m.modal = nil
		}
	case modalGraphDetail:
		switch key {
		case "esc", "enter", "q":
			m.modal = nil
		case "up", "k":
			if md.modalScroll > 0 {
				md.modalScroll--
			}
		case "down", "j":
			md.modalScroll++
		case "pgup", "ctrl+u", "alt+up":
			md.modalScroll -= maxInt(1, m.height/2)
			if md.modalScroll < 0 {
				md.modalScroll = 0
			}
		case "pgdown", "ctrl+d", "alt+down":
			md.modalScroll += maxInt(1, m.height/2)
		}
	case modalFindingDetail:
		switch key {
		case "esc", "enter", "q":
			m.modal = nil
		case "c":
			if md.FindingDetail == nil {
				break
			}
			text := findingDetailText(*md.FindingDetail)
			copyFn := m.copyText
			if copyFn == nil {
				copyFn = copyToClipboard
			}
			if err := copyFn(text); err != nil {
				md.CopyStatus = "copy failed: " + err.Error()
			} else {
				md.CopyStatus = fmt.Sprintf("copied %d bytes to clipboard", len(text))
			}
			m.appendActivity("finding: " + md.CopyStatus)
		case "up", "k":
			if md.modalScroll > 0 {
				md.modalScroll--
			}
		case "down", "j":
			md.modalScroll++
		case "pgup", "ctrl+u", "alt+up":
			md.modalScroll -= maxInt(1, m.height/2)
			if md.modalScroll < 0 {
				md.modalScroll = 0
			}
		case "pgdown", "ctrl+d", "alt+down":
			md.modalScroll += maxInt(1, m.height/2)
		}
	case modalModels:
		switch key {
		case "esc", "q":
			m.modal = nil
		case "enter":
			var choice ModelChoice
			ok := len(md.ModelChoices) > 0
			if ok {
				if md.ModelCursor < 0 {
					md.ModelCursor = 0
				}
				if md.ModelCursor >= len(md.ModelChoices) {
					md.ModelCursor = len(md.ModelChoices) - 1
				}
				choice = md.ModelChoices[md.ModelCursor]
			}
			m.modal = nil
			if ok {
				if err := m.app.SelectModelChoice(choice); err != nil {
					m.appendChat("system", "model: "+err.Error())
				} else {
					m.appendChat("system", fmt.Sprintf("model -> %s (%s)", m.app.cfg.Model, providerLabel(m.app.cfg)))
					m.appendActivity("model: " + m.app.cfg.Model + " [" + targetDisplayName(choice.Profile) + "]")
				}
			}
		case "up", "k":
			if md.ModelCursor > 0 {
				md.ModelCursor--
			}
		case "down", "j":
			if md.ModelCursor < len(md.ModelChoices)-1 {
				md.ModelCursor++
			}
		case "home":
			md.ModelCursor = 0
		case "end":
			if len(md.ModelChoices) > 0 {
				md.ModelCursor = len(md.ModelChoices) - 1
			}
		case "pgup":
			md.ModelCursor = maxInt(0, md.ModelCursor-maxInt(1, m.modelChoiceVisibleRows()))
		case "pgdown":
			if len(md.ModelChoices) > 0 {
				md.ModelCursor = minInt(len(md.ModelChoices)-1, md.ModelCursor+maxInt(1, m.modelChoiceVisibleRows()))
			}
		}
	case modalConfirmAuto:
		switch key {
		case "y", "enter":
			goal := md.Goal
			m.modal = nil
			m.autoApprove = true
			m.startAuto(goal, permission.ModeBypass, md.InputFocus)
		case "n", "esc":
			m.modal = nil
			m.appendChat("system", "autonomous run canceled")
		}
	}
	m.refreshViewport()
	return m, nil
}

// resolveAsk answers the selected worker request and unblocks its worker.
func (m *tuiModel) resolveAsk(allow bool) {
	if len(m.asks) == 0 {
		return
	}
	if m.askCursor < 0 {
		m.askCursor = 0
	}
	if m.askCursor >= len(m.asks) {
		m.askCursor = len(m.asks) - 1
	}
	item := m.asks[m.askCursor]
	m.asks = append(m.asks[:m.askCursor], m.asks[m.askCursor+1:]...)
	select {
	case item.Resp <- allow:
	default:
	}
	if m.askCursor >= len(m.asks) {
		m.askCursor = maxInt(0, len(m.asks)-1)
	}
	verdict := "denied"
	if allow {
		verdict = "allowed"
	}
	m.appendActivity("worker request " + verdict + ": " + item.Category)
	m.refreshViewport()
}

// blockedIntents returns the intents currently blocked or failed, for the
// Resolve tab.
func (m *tuiModel) blockedIntents() []orchestrator.Intent {
	var out []orchestrator.Intent
	for _, in := range m.orch.Intents {
		if in.Status == orchestrator.StatusBlocked || in.Status == orchestrator.StatusFailed {
			out = append(out, in)
		}
	}
	return out
}

func (m *tuiModel) resolveRetry() {
	items := m.blockedIntents()
	if len(items) == 0 {
		return
	}
	if m.resolveCursor >= len(items) {
		m.resolveCursor = len(items) - 1
	}
	if m.resolveCursor < 0 {
		m.resolveCursor = 0
	}
	in := items[m.resolveCursor]
	if m.app.RetryIntent(in.ID) {
		m.appendActivity("intent retry queued: " + in.ID)
		m.appendChat("system", "intent "+in.ID+" re-queued for retry")
	} else {
		m.appendActivity("retry failed: no active run for " + in.ID)
		m.appendChat("system", "cannot retry "+in.ID+": no active autonomous run (start /auto to resume)")
	}
	m.snapshot()
	m.refreshViewport()
}

func (m *tuiModel) resolveAccept() {
	items := m.blockedIntents()
	if len(items) == 0 {
		return
	}
	if m.resolveCursor >= len(items) {
		m.resolveCursor = len(items) - 1
	}
	if m.resolveCursor < 0 {
		m.resolveCursor = 0
	}
	in := items[m.resolveCursor]
	if m.app.ResolveIntent(in.ID, orchestrator.StatusDone) {
		m.appendActivity("intent accepted as done: " + in.ID)
		m.appendChat("system", "intent "+in.ID+" marked done")
	} else {
		m.appendActivity("resolve failed: no active run for " + in.ID)
		m.appendChat("system", "cannot resolve "+in.ID+": no active autonomous run")
	}
	m.snapshot()
	m.refreshViewport()
}

func (m *tuiModel) shutdown() {
	if m.chatCancel != nil {
		m.chatCancel()
	}
	if m.cancel != nil {
		m.cancel()
	}
	m.asks = nil
	m.bridge.close()
}

func (m *tuiModel) submit() tea.Cmd {
	text := strings.TrimSpace(m.input.Value())
	m.input.SetValue("")
	if text == "" {
		return nil
	}
	if strings.HasPrefix(text, "/") {
		return m.command(text)
	}
	// In autonomous mode the chat is an interface to the planner: the operator's
	// message steers the running loop instead of starting a blocking turn.
	if m.autoRunning {
		m.steerPlanner(text)
		return nil
	}
	m.startPrompt(text)
	return nil
}

// steerPlanner sends an operator message to the running planner and echoes it in
// the chat so the exchange stays visible.
func (m *tuiModel) steerPlanner(text string) {
	m.appendChat("user", text)
	delivered := m.app.SteerOrchestrator(text)
	if delivered {
		m.appendChat("system", "→ sent to planner")
		m.appendActivity("you → planner: " + truncate(text, 160))
	} else {
		m.appendChat("system", "→ queued for the planner (starting up)")
		m.appendActivity("you → planner (queued): " + truncate(text, 160))
	}
	m.refreshViewport()
}

func (m *tuiModel) command(text string) tea.Cmd {
	fields := strings.Fields(text)
	cmd := strings.ToLower(fields[0])
	switch {
	case cmd == "/quit" || cmd == "/exit":
		m.shutdown()
		return tea.Quit
	case cmd == "/help":
		m.appendChat("system", "commands: /auto <goal>, /auto-input [goal] (input-focused), /chat <prompt> (parallel main agent), /models [filter], /model [id], /provider [name], /context, /endpoints, /inputs, /skills [block|unblock <name|all>], /mcp, /findings, /rsi, /policy, /agents, /graph, /activity, /ask, /resolve, /coverage, /session, /sessions, /pause, /resume <session-id>, /yes, /clear, /quit")
		m.setTab(tabChat)
	case cmd == "/auto":
		goal := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
		m.requestAuto(goal, false)
	case cmd == "/auto-input":
		goal := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
		if goal == "" {
			goal = "Map every direct and indirect input, trace each source-to-sink flow, and test only vulnerabilities reachable from those flows."
		}
		m.requestAuto(goal, true)
	case cmd == "/chat":
		prompt := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
		m.startChatTurn(prompt)
	case cmd == "/models":
		filter := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
		m.appendChat("system", "loading models from connected providers…")
		m.refreshViewport()
		return m.fetchModelChoices(filter)
	case cmd == "/model":
		arg := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
		if arg == "" {
			m.appendChat("system", fmt.Sprintf("provider=%s model=%s base_url=%s", m.app.cfg.Provider, m.app.cfg.Model, m.app.cfg.BaseURL))
		} else if err := m.app.SetModel(arg); err != nil {
			m.appendChat("system", "model: "+err.Error())
		} else {
			m.appendChat("system", "model -> "+m.app.cfg.Model)
		}
	case cmd == "/provider":
		arg := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
		if arg == "" {
			m.appendChat("system", "providers (use /provider <name>):")
			profiles := m.app.ProviderProfiles()
			for _, name := range m.app.ProviderProfileNames() {
				p := profiles[name]
				m.appendChat("system", fmt.Sprintf("  %-12s %s/%s %s", name, p.Provider, p.Model, p.BaseURL))
			}
			m.appendChat("system", fmt.Sprintf("current: provider=%s model=%s", m.app.cfg.Provider, m.app.cfg.Model))
		} else if err := m.app.SetProviderProfile(arg); err != nil {
			m.appendChat("system", "provider: "+err.Error())
		} else {
			m.appendChat("system", "provider -> "+m.app.cfg.Provider+"/"+m.app.cfg.Model)
		}
	case cmd == "/context":
		m.setTab(tabContext)
	case cmd == "/endpoints":
		m.setTab(tabEndpoints)
	case cmd == "/inputs":
		m.setTab(tabInputs)
	case cmd == "/skills":
		arg := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
		if arg == "" {
			m.setTab(tabSkills)
		} else {
			m.skillCommand(arg)
		}
	case cmd == "/mcp":
		m.setTab(tabMCP)
	case cmd == "/findings":
		m.setTab(tabFindings)
	case cmd == "/rsi":
		m.setTab(tabRSI)
	case cmd == "/policy":
		m.setTab(tabGuardrails)
	case cmd == "/agents":
		m.setTab(tabAgents)
	case cmd == "/graph":
		m.setTab(tabGraph)
	case cmd == "/activity":
		m.setTab(tabActivity)
	case cmd == "/ask":
		m.setTab(tabAsk)
	case cmd == "/resolve":
		m.setTab(tabResolve)
	case cmd == "/coverage" || cmd == "/coderead":
		m.setTab(tabCodeRead)
	case cmd == "/session":
		m.sessionInfo()
	case cmd == "/sessions":
		m.listSessions()
	case cmd == "/pause":
		m.pauseSession()
	case cmd == "/resume":
		arg := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
		m.resumeSession(arg)
	case cmd == "/yes":
		m.autoApprove = !m.autoApprove
		m.appendChat("system", fmt.Sprintf("auto-approve workers: %v", m.autoApprove))
	case cmd == "/clear":
		m.chat = nil
		m.streaming = false
	default:
		m.appendChat("system", "unknown command; try /help")
	}
	m.snapshot()
	m.refreshViewport()
	return nil
}

func (m *tuiModel) fetchModelChoices(filter string) tea.Cmd {
	app := m.app
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		choices, warnings, err := app.ListModelChoices(ctx)
		return tuiModelsMsg{Choices: choices, Warnings: warnings, Err: err, Filter: filter}
	}
}

func (m *tuiModel) startPrompt(input string) {
	if strings.TrimSpace(m.app.cfg.Model) == "" {
		m.appendChat("system", "no model selected: run /models to choose one from a connected provider")
		m.refreshViewport()
		return
	}
	if m.running || m.chatRunning {
		m.appendChat("system", "a run is already in progress; press esc to cancel it")
		return
	}
	m.running = true
	m.active = tabChat
	m.appendChat("user", input)
	m.appendActivity("you: " + truncate(input, 160))
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	go func() {
		m.app.rsi.BeginTurn(input)
		var runErr error
		for ev, err := range m.app.sess.Prompt(ctx, input) {
			if err != nil {
				runErr = err
				break
			}
			m.bridge.send(tuiAgentEvent{Ev: ev})
		}
		adopted := m.app.rsi.MaybeAdopt()
		m.bridge.send(tuiChatDone{Err: runErr, Usage: m.app.sess.Usage(), Adopted: adopted})
	}()
}

// startChatTurn handles /chat. Outside /auto it behaves like a normal prompt;
// during /auto it runs the main agent in parallel, without sending anything to
// the planner.
func (m *tuiModel) startChatTurn(prompt string) {
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		m.appendChat("system", "usage: /chat <prompt> — run the main agent in parallel; it is not sent to the planner")
		m.refreshViewport()
		return
	}
	if strings.TrimSpace(m.app.cfg.Model) == "" {
		m.appendChat("system", "no model selected: run /models to choose one from a connected provider")
		m.refreshViewport()
		return
	}
	if !m.autoRunning {
		m.startPrompt(prompt)
		return
	}
	m.startParallelChat(prompt)
}

// startParallelChat runs one main-agent turn alongside the autonomous loop. It
// has its own running/cancel state so it never interferes with the /auto run.
func (m *tuiModel) startParallelChat(prompt string) {
	if strings.TrimSpace(m.app.cfg.Model) == "" {
		m.appendChat("system", "no model selected: run /models to choose one from a connected provider")
		m.refreshViewport()
		return
	}
	if m.chatRunning {
		m.appendChat("system", "a /chat turn is already running; press esc to cancel it")
		m.refreshViewport()
		return
	}
	m.chatRunning = true
	m.active = tabChat
	m.appendChatSrc("user", "chat", "/chat "+prompt)
	m.appendActivity("you → chat (parallel): " + truncate(prompt, 160))
	ctx, cancel := context.WithCancel(context.Background())
	m.chatCancel = cancel
	go func() {
		var runErr error
		for ev, err := range m.app.sess.Prompt(ctx, prompt) {
			if err != nil {
				runErr = err
				break
			}
			m.bridge.send(tuiAgentEvent{Ev: ev})
		}
		m.bridge.send(tuiChatDone{Parallel: true, Err: runErr, Usage: m.app.sess.Usage()})
	}()
	m.refreshViewport()
}

func (m *tuiModel) autoMode() (permission.Mode, bool) {
	switch strings.ToLower(strings.TrimSpace(m.app.cfg.Permission)) {
	case "plan", "read-only", "readonly":
		return permission.ModePlan, true
	case "bypass", "bypasspermissions", "yolo":
		return permission.ModeBypass, true
	}
	if m.autoApprove {
		return permission.ModeBypass, true
	}
	return "", false
}

func (m *tuiModel) requestAuto(goal string, inputFocus bool) {
	goal = strings.TrimSpace(goal)
	if goal == "" {
		m.appendChat("system", "usage: /auto <goal> or /auto-input [goal]")
		return
	}
	if strings.TrimSpace(m.app.cfg.Model) == "" {
		m.appendChat("system", "no model selected: run /models to choose one from a connected provider")
		m.refreshViewport()
		return
	}
	if m.running {
		m.appendChat("system", "a run is already in progress; press esc to cancel it")
		return
	}
	mode, ok := m.autoMode()
	if !ok {
		title := "Autonomous run"
		body := "Workers run without per-tool prompts. Auto-approve tool calls for this run?"
		if inputFocus {
			title = "Input-focused autonomous run"
			body = "The planner will map direct/indirect inputs, trace their flows and test only those flows. Workers run without per-tool prompts. Auto-approve tool calls for this run?"
		}
		m.modal = &modalState{
			Kind: modalConfirmAuto, Title: title, Body: body, Goal: goal, InputFocus: inputFocus,
		}
		m.refreshViewport()
		return
	}
	m.startAuto(goal, mode, inputFocus)
}

func (m *tuiModel) startAuto(goal string, mode permission.Mode, inputFocus bool) {
	if strings.TrimSpace(m.app.cfg.Model) == "" {
		m.appendChat("system", "no model selected: run /models to choose one from a connected provider")
		m.refreshViewport()
		return
	}
	if m.running {
		return
	}
	m.running = true
	m.autoRunning = true
	m.active = tabChat
	m.agents = map[string]*agentRow{}
	m.agentOrder = nil
	m.hasOrch = false
	m.orch = orchestrator.State{}
	m.planner = agentRow{ID: "planner", Status: "planning", Summary: goal, Updated: time.Now()}
	if inputFocus {
		m.appendChat("system", "input-focused autonomous goal: "+goal)
	} else {
		m.appendChat("system", "autonomous goal: "+goal)
	}
	m.appendChat("system", "auto mode: type here to send guidance to the planner; /chat <prompt> talks to the main agent in parallel (not the planner); Tab → Agents for live status; esc cancels.")
	m.appendActivity("auto goal: " + truncate(goal, 160))
	m.refreshViewport()
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	go func() {
		state, err := runAutoCore(ctx, m.app, goal, mode, inputFocus, m.bridge.ask, func(ev orchestrator.Event) {
			m.bridge.send(tuiOrchEvent{Ev: ev})
		})
		m.bridge.send(tuiAutoDone{State: state, Err: err})
	}()
}

func (m *tuiModel) handleAgentEvent(msg tuiAgentEvent) {
	// While a /chat side turn is running, its events are tagged so the UI can
	// show which responses came from the parallel main agent (not the planner).
	src := ""
	if m.chatRunning {
		src = "chat"
	}
	if msg.Err != nil {
		m.appendChatSrc("system", src, "error: "+msg.Err.Error())
		m.streaming = false
		return
	}
	ev := msg.Ev
	switch ev.Kind {
	case harness.KindText:
		if ev.Text == "" {
			return
		}
		if n := len(m.chat); n > 0 && m.chat[n-1].Role == "assistant" && m.chat[n-1].Source == src && m.streaming {
			m.chat[n-1].Text += ev.Text
		} else {
			m.chat = append(m.chat, chatLine{Role: "assistant", Source: src, Text: ev.Text})
			m.streaming = true
		}
	case harness.KindThinking:
		if m.app.cfg.ShowThinkingInput {
			m.appendChatSrc("thinking", src, ev.Text)
		}
	case harness.KindToolUse:
		m.streaming = false
		if ev.ToolUse != nil {
			m.appendChatSrc("tool", src, fmt.Sprintf("%s %s", ev.ToolUse.Name, summarize(ev.ToolUse.Input, 240)))
			m.appendActivity("tool: " + ev.ToolUse.Name)
		}
	case harness.KindToolResult:
		m.streaming = false
		if ev.ToolResult != nil {
			text := flattenBlock(ev.ToolResult)
			status := "ok"
			if ev.ToolResult.IsError {
				status = "error"
			}
			m.appendChatSrc("result", src, status+": "+firstLines(text, 8))
			m.appendActivity("tool result: " + status)
		}
	case harness.KindProgress:
		if strings.TrimSpace(ev.Text) != "" {
			m.appendChatSrc("system", src, "… "+strings.TrimSpace(ev.Text))
		}
	case harness.KindUsage:
		if ev.Usage != nil {
			m.observeChatUsage(*ev.Usage)
		}
	case harness.KindResult:
		m.streaming = false
	}
}

// observeChatUsage updates the manual-chat context gauge from the harness's
// cumulative usage after a model turn. Only the delta over the previous event is
// used, matching Norma's own compaction gate (input + output of the last turn),
// and it feeds the Chat tab bar exclusively — planner usage is tracked elsewhere.
func (m *tuiModel) observeChatUsage(total llm.Usage) {
	if total == m.chatUsagePrev {
		return
	}
	delta := llm.Usage{
		InputTokens:      total.InputTokens - m.chatUsagePrev.InputTokens,
		OutputTokens:     total.OutputTokens - m.chatUsagePrev.OutputTokens,
		CacheReadTokens:  total.CacheReadTokens - m.chatUsagePrev.CacheReadTokens,
		CacheWriteTokens: total.CacheWriteTokens - m.chatUsagePrev.CacheWriteTokens,
	}
	if delta.InputTokens < 0 {
		delta.InputTokens = 0
	}
	if delta.OutputTokens < 0 {
		delta.OutputTokens = 0
	}
	m.chatUsagePrev = total
	if used := delta.InputTokens + delta.OutputTokens; used > 0 {
		m.chatContext = used
	}
}

func (m *tuiModel) handleOrchEvent(ev orchestrator.Event) {
	add := func(s string) {
		if strings.TrimSpace(s) != "" {
			m.appendActivity(s)
		}
	}
	switch ev.Kind {
	case "recon_start":
		m.planner.Status = "recon"
		m.planner.Updated = time.Now()
		m.autoChat("recon: understanding the project to fill Context…")
		add("auto: " + ev.Message)
	case "recon_done":
		m.planner.Status = "recon done"
		m.planner.Updated = time.Now()
		m.autoChat("recon: " + ev.Message)
		add("auto: " + ev.Message)
	case "budget":
		m.autoChat("planner: " + ev.Message)
		add("auto: " + ev.Message)
	case "extend":
		m.autoChat("plan: " + ev.Message)
		add("auto: " + ev.Message)
	case "round":
		m.planner.Status = "planning"
		m.planner.Updated = time.Now()
		m.autoChat("planner: " + ev.Message)
		add("auto: " + ev.Message)
	case "resume":
		m.planner.Status = "resumed"
		m.autoChat("planner: " + ev.Message)
		add("auto: " + ev.Message)
	case "plan":
		m.planner.Status = "planned"
		m.autoChat("planner: " + ev.Message)
		add("auto: " + ev.Message)
	case "steer":
		add("operator → planner: " + ev.Message)
	case "intent_start":
		if ev.Intent != nil {
			m.upsertAgent(ev.Intent)
			add("intent start: " + ev.Intent.Summary)
		}
	case "intent_done":
		if ev.Intent != nil {
			m.upsertAgent(ev.Intent)
			add(fmt.Sprintf("intent done: %s (%d finding(s))", ev.Intent.Summary, len(ev.Intent.FindingIDs)))
		}
		m.snapshot()
	case "intent_blocked", "intent_failed":
		if ev.Intent != nil {
			m.upsertAgent(ev.Intent)
			add("intent " + strings.TrimPrefix(ev.Kind, "intent_") + ": " + ev.Message)
		}
	case "intent_retry":
		if ev.Intent != nil {
			m.upsertAgent(ev.Intent)
		}
		add("intent retry: " + ev.Message)
	case "intent_resolved":
		if ev.Intent != nil {
			m.upsertAgent(ev.Intent)
		}
		add("intent resolved: " + ev.Message)
	case "worker_tool":
		if ev.Intent != nil {
			if row := m.agents[ev.Intent.ID]; row != nil {
				row.Tool = ev.Message
				row.Updated = time.Now()
			}
		}
		add("worker: " + ev.Message)
	case "rsi":
		add("rsi: " + ev.Message)
	case "done", "blocked", "failed", "paused":
		m.planner.Status = ev.Kind
		m.planner.Updated = time.Now()
		m.autoChat("auto " + ev.Kind + ": " + ev.Message)
		add("auto " + ev.Kind + ": " + ev.Message)
	case "error":
		m.autoChat("auto error: " + ev.Message)
		add("error: " + ev.Message)
	}
	if ev.Kind != "worker_tool" && ev.Kind != "rsi" {
		m.snapshot()
	}
}

func (m *tuiModel) upsertAgent(in *orchestrator.Intent) {
	if in == nil {
		return
	}
	row := m.agents[in.ID]
	if row == nil {
		row = &agentRow{ID: in.ID}
		m.agents[in.ID] = row
		m.agentOrder = append(m.agentOrder, in.ID)
	}
	row.Summary = in.Summary
	row.Status = in.Status
	row.Result = in.Result
	row.Findings = len(in.FindingIDs)
	row.Updated = time.Now()
}

func (m *tuiModel) appendChat(role, text string) {
	m.appendChatSrc(role, "", text)
}

// appendChatSrc is appendChat with a source tag so /chat side responses can be
// rendered with their own visual prefix.
func (m *tuiModel) appendChatSrc(role, source, text string) {
	m.chat = append(m.chat, chatLine{Role: role, Source: source, Text: text})
	if len(m.chat) > 2000 {
		m.chat = m.chat[len(m.chat)-2000:]
	}
}

// autoChat mirrors an autonomous-mode planner update into the chat so the chat
// stays the operator/planner interface. No-op outside an auto run.
func (m *tuiModel) autoChat(text string) {
	if m.autoRunning && strings.TrimSpace(text) != "" {
		m.appendChat("system", text)
	}
}

func (m *tuiModel) appendActivity(text string) {
	stamp := time.Now().Format("15:04:05")
	m.activity = append(m.activity, stamp+"  "+text)
	if len(m.activity) > 300 {
		m.activity = m.activity[len(m.activity)-300:]
	}
}

func (m *tuiModel) setTab(n int) {
	if n < 0 || n >= tabCount {
		return
	}
	m.active = n
	m.viewport.GotoTop()
	if n == tabGraph && m.hasOrch {
		m.graphReveal = true
	}
	m.refreshViewport()
}

func (m *tuiModel) resize() {
	m.viewport.Width = maxInt(20, m.width-2)
	m.viewport.Height = maxInt(5, m.height-4)
	m.input.Width = maxInt(20, m.width-4)
}

func (m *tuiModel) refreshViewport() {
	var content string
	switch m.active {
	case tabChat:
		content = m.renderChat()
	case tabContext:
		content = m.renderContext()
	case tabAgents:
		content = m.renderAgents()
	case tabGraph:
		content = m.renderGraph()
	case tabEndpoints:
		content = m.renderEndpoints()
	case tabInputs:
		content = m.renderInputs()
	case tabFindings:
		content = m.renderFindings()
	case tabSkills:
		content = m.renderSkills()
	case tabMCP:
		content = m.renderMCP()
	case tabRSI:
		content = m.renderRSI()
	case tabGuardrails:
		content = m.renderGuardrails()
	case tabActivity:
		content = m.renderActivity()
	case tabAsk:
		content = m.renderAsk()
	case tabResolve:
		content = m.renderResolve()
	case tabCodeRead:
		content = m.renderCodeRead()
	}
	m.viewport.SetContent(content)
	if m.active == tabChat {
		m.viewport.GotoBottom()
	} else if m.active == tabGraph && m.hasOrch && m.graphReveal {
		m.graphReveal = false
		if line := graphSelectedLine(content); line >= 0 {
			m.ensureViewportLineVisible(line)
		}
	} else if m.active == tabFindings && m.findingReveal {
		m.findingReveal = false
		if line := m.findingSelectedLine(); line >= 0 {
			m.ensureViewportLineVisible(line)
		}
	}
}

// findingSelectedLine returns the rendered content line of the selected row in
// renderFindings (heading, blank line, column header and separator precede the
// rows). Returns -1 when there is nothing to select.
func (m *tuiModel) findingSelectedLine() int {
	n := len(m.findings)
	if n == 0 {
		return -1
	}
	cursor := m.findingCursor
	if cursor >= n {
		cursor = n - 1
	}
	if cursor < 0 {
		cursor = 0
	}
	return 4 + cursor
}

func (m *tuiModel) ensureViewportLineVisible(line int) {
	h := m.viewport.Height
	if h <= 0 || line < 0 {
		return
	}
	margin := minInt(2, maxInt(0, (h-1)/2))
	top := m.viewport.YOffset
	bottom := top + h - margin
	if line < top+margin {
		m.viewport.SetYOffset(maxInt(0, line-margin))
	} else if line >= bottom {
		m.viewport.SetYOffset(maxInt(0, line-h+margin+1))
	}
}

func (m *tuiModel) snapshot() {
	if items, err := m.app.findings.list(""); err == nil {
		m.findings = items
	}
	if items, err := m.app.surface.endpoints(); err == nil {
		m.endpoints = items
		sortEndpoints(m.endpoints)
	}
	if items, err := m.app.surface.inputs(); err == nil {
		m.inputs = items
		sortInputs(m.inputs)
		if m.inputCursor >= len(m.inputs) {
			m.inputCursor = maxInt(0, len(m.inputs)-1)
		}
	}
	m.lessons = m.app.rsi.SessionLessons()
	if st, ok := loadOrchestration(m.app.dir); ok {
		m.orch = st
		m.hasOrch = true
	}
}

func loadOrchestration(dir string) (orchestrator.State, bool) {
	b, err := os.ReadFile(filepath.Join(dir, "orchestration.json"))
	if err != nil {
		return orchestrator.State{}, false
	}
	var st orchestrator.State
	if err := json.Unmarshal(b, &st); err != nil {
		return orchestrator.State{}, false
	}
	return st, true
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
