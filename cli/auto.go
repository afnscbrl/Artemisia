package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"github.com/afnscbrl/Artemisia/guardrails"
	"github.com/afnscbrl/Artemisia/orchestrator"
	"github.com/afnscbrl/Artemisia/rsi"
	"github.com/afnscbrl/Norma/agentcore"
	"github.com/afnscbrl/Norma/compaction"
	"github.com/afnscbrl/Norma/permission"
	"github.com/afnscbrl/Norma/tool"
	"github.com/afnscbrl/Norma/transcript"
)

// autoMemory adapts the harness RSI runtime to the orchestrator's Memory
// interface. Intent turns use a stable per-chat run id so stagnation evidence is
// attributed across worker sessions.
type autoMemory struct {
	rt      *rsiRuntime
	runID   string
	mu      sync.Mutex
	adopted int
}

func (m *autoMemory) LessonsFor(query string) string {
	if m == nil || m.rt == nil {
		return ""
	}
	if strings.TrimSpace(query) == "" {
		return m.rt.RenderForPrompt()
	}
	return m.rt.SearchForPrompt(query, 8)
}

func (m *autoMemory) RecordIntent(turn int, summary string, findingIDs []string) {
	if m == nil || m.rt == nil || m.rt.store == nil {
		return
	}
	_ = m.rt.store.RecordTurn(m.rt.scope, m.runID, turn, summary)
	for _, id := range findingIDs {
		_ = m.rt.store.RecordTurnFinding(m.rt.scope, m.runID, turn, id)
	}
}

func (m *autoMemory) AdoptStagnant() []rsi.Lesson {
	if m == nil || m.rt == nil || m.rt.store == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	const maxPerRun = 2
	if m.adopted >= maxPerRun {
		return nil
	}
	adopted, err := m.rt.store.AdoptStagnantSession(m.rt.scope, m.rt.session, maxPerRun-m.adopted)
	if err != nil {
		return nil
	}
	m.adopted += len(adopted)
	return adopted
}

// autoPermission picks the worker permission mode. Autonomous workers cannot
// share the interactive prompt safely, so they need an explicit bypass or a
// read-only run.
func (u *ui) autoPermission(h *app, interactive bool) (permission.Mode, bool) {
	switch strings.ToLower(strings.TrimSpace(h.cfg.Permission)) {
	case "plan", "read-only", "readonly":
		return permission.ModePlan, true
	case "bypass", "bypasspermissions", "yolo":
		return permission.ModeBypass, true
	}
	if u.auto.Load() {
		return permission.ModeBypass, true
	}
	if !interactive {
		return "", false
	}
	line, ok := u.readLine("\nAutonomous mode runs workers without per-tool prompts. Auto-approve all worker tool calls for this run? [y/N] ")
	if !ok {
		return "", false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return permission.ModeBypass, true
	default:
		return "", false
	}
}

func (h *app) workerTools(intentID string, policy *guardrails.Policy) []tool.CoreTool {
	dir := filepath.Join(h.dir, "auto", intentID)
	tools := tool.DefaultTools()
	proxyURL := ""
	if policy != nil {
		proxyURL = policy.ProxyURL
	}
	if proxyURL == "" {
		proxyURL = h.cfg.Proxy
	}
	tools = append(tools,
		newHTTPRequestTool(filepath.Join(dir, "http"), policy, h.roles, h.cfg.ProxyCA),
		newManageSessionTool(h.roles),
		newReplayAcrossTool(filepath.Join(dir, "http"), policy, h.roles, h.cfg.ProxyCA),
		newWebSocketTool(filepath.Join(dir, "websocket"), policy, h.roles, h.cfg.ProxyCA),
		newGRPCTool(filepath.Join(dir, "grpc"), policy, h.roles, h.cfg.ProxyCA),
		newOASTURLTool(h.oast),
		newOASTEventsTool(h.oast),
		newOASTClearTool(h.oast),
		newWorkerRecordFindingTool(h.findings, h.rsi, intentID),
		newUpdateFindingStatusTool(h.findings, h.rsi),
		newRetestFindingTool(h.findings, h.rsi),
		newListFindingsTool(h.findings),
		newListLessonsTool(h.rsi),
		newSearchLessonsTool(h.rsi),
		newRecordEndpointTool(h.surface),
		newRecordInputTool(h.surface),
		newUpdateInputStatusTool(h.surface),
		newListEndpointsTool(h.surface),
		newListInputsTool(h.surface),
		tool.NewWebFetch(tool.WebFetchConfig{Proxy: proxyURL, CACert: h.cfg.ProxyCA}),
	)
	tools = append(tools, newScannerTools(h.cfg.Scanners, h.dir, policy)...)
	tools = append(tools, newMobileTool(h.dir, policy, h.cfg.MobileLab))
	tools = append(tools, h.mcpTools...)
	if h.cfg.WebSearch && !h.cfg.Offline {
		if ws, err := tool.NewWebSearch(tool.WebSearchConfig{Backend: h.cfg.WebSearchBackend}); err == nil {
			tools = append(tools, ws)
		}
	}
	for i := range tools {
		tools[i] = guardrails.Wrap(tools[i], policy, h.sandbox)
		tools[i] = wrapCoverageRead(tools[i], h.coverage)
		tools[i] = wrapIgnoreArtifacts(tools[i], h.cfg.WorkingDir)
	}
	return tools
}

// workerPolicy builds the autonomous-run policy. When ask is non-nil the
// operator answers guardrail requests through it (the TUI Ask tab / the plain
// REPL prompt) and the worker blocks until the answer arrives, with no timeout.
// When ask is nil (non-interactive runs) installs and dangerous actions are
// allowed only when the corresponding flag was set, and everything else fails
// closed.
func (h *app) workerPolicy(ask func(ctx context.Context, category, reason string) bool) *guardrails.Policy {
	if h.policy == nil {
		return nil
	}
	return h.policy.WithApprove(func(ctx context.Context, category, reason string) bool {
		if ask != nil {
			return ask(ctx, category, reason)
		}
		switch category {
		case "install":
			return h.policy.InstallAllowed()
		case "dangerous-host":
			return h.policy.HostControlAllowed()
		case "dangerous-network":
			return h.policy.RawNetworkAllowed()
		case "dangerous-exec":
			return h.policy.InlineCodeAllowed()
		case "poc":
			// Non-interactive workers fail closed on PoC exceptions; the operator
			// can run the test interactively (or use --poc-guard off explicitly).
			return false
		case "dangerous":
			return h.policy.DangerousAllowed()
		default:
			return false
		}
	})
}

// coverageReport adapts the shared coverage and surface stores to the
// orchestrator's exhaustive-mode gate. Unread/untested lists are capped so the
// planner prompt stays bounded.
func (h *app) coverageReport(limit int) orchestrator.CoverageReport {
	if h == nil || h.coverage == nil {
		return orchestrator.CoverageReport{}
	}
	if limit <= 0 {
		limit = 80
	}
	snap := h.coverage.SnapshotWithTested(h.testedCoverageLocations())
	rep := orchestrator.CoverageReport{
		Indexed:       snap.Indexed,
		TotalFiles:    snap.TotalFiles,
		ReadFiles:     snap.ReadFiles,
		TestedFiles:   snap.TestedFiles,
		ExcludedFiles: snap.ExcludedFiles,
		TotalLines:    snap.TotalLines,
		ReadLines:     snap.ReadLines,
		TestedLines:   snap.TestedLines,
		Truncated:     snap.Truncated,
	}
	for _, f := range snap.Files {
		if !f.Read && len(rep.UnreadFiles) < limit {
			rep.UnreadFiles = append(rep.UnreadFiles, f.Rel)
		}
		if !f.Tested && len(rep.UntestedFiles) < limit {
			rep.UntestedFiles = append(rep.UntestedFiles, f.Rel)
		}
	}
	return rep
}

// inputReport adapts the surface store to the orchestrator's input-focused
// gate. All inputs are included for assigned-input prompts; the backlogs are
// capped so the planner prompt stays bounded.
func (h *app) inputReport(limit int) orchestrator.InputReport {
	if h == nil || h.surface == nil {
		return orchestrator.InputReport{}
	}
	if limit <= 0 {
		limit = 80
	}
	items, err := h.surface.inputs()
	if err != nil {
		return orchestrator.InputReport{}
	}
	rep := orchestrator.InputReport{}
	for _, in := range items {
		ref := orchestrator.InputRef{
			ID: in.ID, Name: in.Name, Type: in.Type, Direction: in.Direction,
			Endpoint: in.Endpoint, File: in.File, Line: in.Line, Sink: in.Sink,
			SinkFile: in.SinkFile, SinkLine: in.SinkLine, FlowSteps: len(in.Flow),
			Status: in.Status, Notes: in.Notes,
		}
		rep.Total++
		if strings.EqualFold(in.Direction, "indirect") {
			rep.Indirect++
		} else {
			rep.Direct++
		}
		if inputFlowTraced(in) {
			rep.FlowTraced++
		} else if len(rep.Untraced) < limit {
			rep.Untraced = append(rep.Untraced, ref)
		}
		if inputTriaged(in) {
			rep.Triaged++
			if strings.EqualFold(in.Status, "vulnerable") {
				rep.Vulnerable++
			}
		} else if len(rep.Untriaged) < limit {
			rep.Untriaged = append(rep.Untriaged, ref)
		}
		rep.All = append(rep.All, ref)
	}
	return rep
}

func (h *app) findingsForIntent(intentID string) []string {
	items, err := h.findings.list("")
	if err != nil {
		return nil
	}
	var ids []string
	for _, f := range items {
		if f.IntentID == intentID {
			ids = append(ids, f.ID)
		}
	}
	return ids
}

// runAuto runs the planner/worker loop for one goal. interactive controls
// whether the operator can be asked to auto-approve worker tools.
func (u *ui) runAuto(ctx context.Context, h *app, goal string, interactive, inputFocus bool) (orchestrator.State, error) {
	goal = strings.TrimSpace(goal)
	if goal == "" {
		return orchestrator.State{}, fmt.Errorf("autonomous mode needs a goal: /auto <goal>")
	}
	if strings.TrimSpace(h.cfg.Model) == "" {
		return orchestrator.State{}, fmt.Errorf("no model selected: use /models to choose one from a connected provider")
	}
	mode, ok := u.autoPermission(h, interactive)
	if !ok {
		return orchestrator.State{}, fmt.Errorf("autonomous mode aborted: pass --yes to auto-approve worker tools, or --read-only")
	}
	turnCtx, done := u.beginTurn(ctx)
	defer done()

	var ask func(context.Context, string, string) bool
	if interactive {
		ask = func(ctx context.Context, category, reason string) bool {
			return u.approveGuardrail(ctx, category, reason)
		}
	}
	state, err := runAutoCore(turnCtx, h, goal, mode, inputFocus, ask, u.printAutoEvent)
	u.printAutoState(state, filepath.Join(h.dir, "orchestration.json"))
	return state, err
}

// engagementScope renders the operator-authorized target scope for the planner
// and worker prompts. It must never be the RSI memory scope.
func engagementScope(cfg Config) string {
	parts := append([]string(nil), cfg.Scope...)
	parts = append(parts, cfg.AllowEgress...)
	if len(parts) == 0 {
		return "loopback only (no external scope configured)"
	}
	return strings.Join(parts, ", ")
}

// runAutoCore runs the planner/worker loop with a caller-supplied event sink.
// The REPL and the TUI share it. When ask is non-nil, worker guardrail requests
// are routed to the operator and the worker blocks until they answer.
func runAutoCore(ctx context.Context, h *app, goal string, mode permission.Mode, inputFocus bool, ask func(context.Context, string, string) bool, onEvent func(orchestrator.Event)) (orchestrator.State, error) {
	h.beginAutoRun(goal, inputFocus)
	defer h.endAutoRun()
	runID := h.sessionID + "-auto"
	memory := &autoMemory{rt: h.rsi, runID: rsi.AnonymizeSession(runID)}
	policy := h.workerPolicy(ask)
	bashEnv := guardrails.ScrubEnv(policy.SandboxHome, policy.SandboxTmp, policy.ProxyURL, h.cfg.ProxyCA)

	// Bootstrap recon worker: understand the project and fill the Context tab
	// before the planner proposes intents. It never overwrites operator text.
	h.bootstrapContext(ctx, mode, policy, onEvent)

	// Size the run to the target now that recon has filled the context: more
	// rounds and a larger total intent budget for bigger surfaces. The per-round
	// intent count is left to the planner (MaxIntentsPerRound 0 unless --intents).
	rounds, totalIntents := engagementBudget(h.cfg.WorkingDir, h.Context(), h.cfg.AutoRounds, h.cfg.AutoMaxIntents)
	if onEvent != nil {
		modeNote := "exhaustive mode keeps planning until every testable source file is reviewed"
		if inputFocus {
			modeNote = "input-focused mode keeps planning until every mapped input is flow-traced and triaged"
		}
		onEvent(orchestrator.Event{
			Kind: "budget",
			Message: fmt.Sprintf("plan sized to the repo: %d initial rounds, %d initial intents; %s",
				rounds, totalIntents, modeNote),
		})
	}

	factory := func(in orchestrator.Intent, systemPrompt string) (*agentcore.Session, error) {
		return agentcore.NewSession(agentcore.Options{
			Provider:                   h.prov,
			SystemPrompt:               []string{systemPrompt},
			Tools:                      h.workerTools(in.ID, policy),
			Skills:                     h.skills,
			PermissionMode:             mode,
			Compaction:                 &compaction.Config{ContextWindow: h.cfg.ContextWindow},
			WorkingDir:                 h.cfg.WorkingDir,
			MaxTurns:                   h.cfg.AutoWorkerTurns,
			Transcript:                 transcript.NewStore(h.cfg.SessionsDir),
			SessionID:                  fmt.Sprintf("%s-auto-%s", h.sessionID, in.ID),
			ToolOutputDir:              filepath.Join(h.dir, "auto", in.ID, "tool-output"),
			MaxToolOutputChars:         60000,
			UntrustedOutputBoundary:    false,
			UntrustedOutputTools:       untrustedToolsFor(h.cfg.UntrustedFraming),
			WebFetchDisableDirectRetry: true,
			BashEnv:                    bashEnv,
			DisableBackgroundTasks:     true,
			SystemReminderFunc: func() string {
				return h.skillHub.Reminder()
			},
		}), nil
	}

	var coverageFn func() orchestrator.CoverageReport
	if !inputFocus {
		coverageFn = func() orchestrator.CoverageReport { return h.coverageReport(80) }
	}
	o, err := orchestrator.New(orchestrator.Options{
		Provider:           h.prov,
		Goal:               goal,
		Scope:              engagementScope(h.cfg),
		Context:            h.Context(),
		WorkDir:            h.cfg.WorkingDir,
		StateDir:           h.dir,
		RunID:              runID,
		Resume:             true,
		BasePrompt:         appsecSystemPrompt,
		SourceHint:         sourceDirective(h.cfg.WorkingDir),
		SkillsHint:         h.skillHub.Hint(),
		SkillNames:         h.skillHub.Names(),
		NewWorkerSession:   factory,
		FindingsForIntent:  h.findingsForIntent,
		Memory:             memory,
		OnEvent:            onEvent,
		MaxRounds:          rounds,
		MaxIntentsPerRound: h.cfg.AutoIntents,
		MaxTotalIntents:    totalIntents,
		MaxWorkers:         h.AutoWorkers(),
		Exhaustive:         true,
		InputFocus:         inputFocus,
		Inputs:             func() orchestrator.InputReport { return h.inputReport(80) },
		Coverage:           coverageFn,
		// Reuse a configured output cap for the planner too; the orchestrator
		// raises it further when a reasoning model returns an empty reply.
		PlannerMaxTokens: h.cfg.MaxTokens,
	})
	if err != nil {
		return orchestrator.State{}, err
	}
	h.attachOrchestrator(o)
	defer h.detachOrchestrator(o)
	return o.Run(ctx)
}

// reconSystemPrompt drives the bootstrap worker that fills the Context tab
// before the planner starts. It is read-only: it may inspect the tree and call
// RecordContext, but never sends requests or edits files.
const reconSystemPrompt = `# Recon worker role

You are the first worker of an authorized offensive application-security run.
Before any planning or dynamic testing, understand the project and record its
application context so the planner can form business-logic and authorization
hypotheses.

- Use Read/Glob/Grep/LS to inventory the tree: entrypoints, frameworks, auth,
  data stores, main business flows and business objectives.
- Only state facts you verified in the source. Do not invent behavior.
- Call RecordContext once with a concise Markdown summary using these sections:
  "What it is", "Stack", "Entrypoints", "Business flows", "Objectives".
- Then stop. Do not send requests, run shell commands or modify files.`

func reconContextNote(existing string) string {
	if strings.TrimSpace(existing) == "" {
		return "# Existing context\nNo application context is recorded yet. Fill it with verified facts."
	}
	return "# Existing context (provided already)\nThe context below is already recorded. Do NOT overwrite or contradict it. Only call RecordContext with verified MISSING facts; the tool appends notes and preserves the existing text.\n\n" + existing
}

// reconTools is the restricted toolset for the bootstrap worker: read-only file
// inspection plus the context recorder. No Bash, Write or Edit.
func (h *app) reconTools(policy *guardrails.Policy) []tool.CoreTool {
	var out []tool.CoreTool
	for _, t := range tool.DefaultTools() {
		switch t.Name() {
		case "Read", "LS", "Glob", "Grep":
			out = append(out, wrapIgnoreArtifacts(wrapCoverageRead(guardrails.Wrap(t, policy, h.sandbox), h.coverage), h.cfg.WorkingDir))
		}
	}
	out = append(out, newRecordContextTool(h))
	return out
}

// bootstrapContext runs one bounded recon worker that fills the Context tab.
// It is best-effort: a failure is reported but never aborts the autonomous run.
func (h *app) bootstrapContext(ctx context.Context, mode permission.Mode, policy *guardrails.Policy, onEvent func(orchestrator.Event)) {
	emit := func(kind, msg string) {
		if onEvent != nil {
			onEvent(orchestrator.Event{Kind: kind, Message: msg})
		}
	}
	if ctx.Err() != nil {
		return
	}
	existing := strings.TrimSpace(h.Context())
	emit("recon_start", "recon worker: understanding the project to fill Context")

	maxTurns := h.cfg.AutoWorkerTurns
	if maxTurns <= 0 || maxTurns > 20 {
		maxTurns = 20
	}
	sess := agentcore.NewSession(agentcore.Options{
		Provider:                h.prov,
		SystemPrompt:            []string{reconSystemPrompt, sourceDirective(h.cfg.WorkingDir), reconContextNote(existing)},
		Tools:                   h.reconTools(policy),
		Skills:                  h.skills,
		PermissionMode:          mode,
		Compaction:              &compaction.Config{ContextWindow: h.cfg.ContextWindow},
		WorkingDir:              h.cfg.WorkingDir,
		MaxTurns:                maxTurns,
		Transcript:              transcript.NewStore(h.cfg.SessionsDir),
		SessionID:               h.sessionID + "-recon",
		ToolOutputDir:           filepath.Join(h.dir, "auto", "recon", "tool-output"),
		MaxToolOutputChars:      60000,
		UntrustedOutputBoundary: false,
		UntrustedOutputTools:    untrustedToolsFor(h.cfg.UntrustedFraming),
		DisableBackgroundTasks:  true,
		SystemReminderFunc:      func() string { return h.skillHub.Reminder() },
	})
	runErr := error(nil)
	for _, err := range sess.Prompt(ctx, "Inventory the project and record the application context with RecordContext.") {
		if err != nil {
			runErr = err
			break
		}
	}
	_ = sess.Close()
	if runErr != nil {
		emit("recon_done", "recon worker: "+runErr.Error())
		return
	}
	msg := "recon worker: context ready"
	if existing != "" {
		msg = "recon worker: context improved without overwriting existing text"
	}
	emit("recon_done", msg)
}

func (u *ui) printAutoEvent(ev orchestrator.Event) {
	switch ev.Kind {
	case "round":
		fmt.Fprintf(u.out, "\n\033[36m[auto] %s\033[0m\n", ev.Message)
	case "recon_start", "recon_done":
		fmt.Fprintf(u.out, "\033[2m[recon] %s\033[0m\n", ev.Message)
	case "budget", "extend":
		fmt.Fprintf(u.out, "\033[2m[plan] %s\033[0m\n", ev.Message)
	case "resume", "plan":
		fmt.Fprintf(u.out, "\033[2m[auto] %s\033[0m\n", ev.Message)
	case "intent_start":
		fmt.Fprintf(u.out, "  \033[33m▶ %s\033[0m\n", truncate(ev.Message, 120))
	case "intent_done":
		fmt.Fprintf(u.out, "  \033[32m✓ %s\033[0m\n", ev.Message)
	case "intent_blocked", "intent_failed":
		fmt.Fprintf(u.out, "  \033[31m✗ %s\033[0m\n", ev.Message)
	case "worker_tool":
		fmt.Fprintf(u.out, "    \033[2m· %s\033[0m\n", ev.Message)
	case "rsi":
		fmt.Fprintf(u.out, "  \033[35m[rsi] %s\033[0m\n", ev.Message)
	case "done":
		fmt.Fprintf(u.out, "\033[32m[auto] done: %s\033[0m\n", ev.Message)
	case "blocked":
		fmt.Fprintf(u.out, "\033[33m[auto] blocked: %s\033[0m\n", ev.Message)
	case "failed", "error":
		fmt.Fprintf(u.out, "\033[31m[auto] %s: %s\033[0m\n", ev.Kind, ev.Message)
	}
}

func (u *ui) printAutoState(st orchestrator.State, statePath string) {
	findings := 0
	for _, in := range st.Intents {
		findings += len(in.FindingIDs)
	}
	fmt.Fprintf(u.out, "\n\033[1m[auto] %s\033[0m — %d intent(s), %d finding(s), round %d\n  reason: %s\n  state: %s\n",
		strings.ToUpper(st.Status), len(st.Intents), findings, st.Round, st.Reason, statePath)
}
