package cli

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/afnscbrl/Artemisia/config"
	"github.com/afnscbrl/Artemisia/guardrails"
	"github.com/afnscbrl/Artemisia/oast"
	"github.com/afnscbrl/Artemisia/orchestrator"
	"github.com/afnscbrl/Norma/agentcore"
	"github.com/afnscbrl/Norma/compaction"
	"github.com/afnscbrl/Norma/llm"
	"github.com/afnscbrl/Norma/permission"
	"github.com/afnscbrl/Norma/skill"
	"github.com/afnscbrl/Norma/tool"
	"github.com/afnscbrl/Norma/transcript"
)

// callbacks are the interactive hooks the REPL provides to the session.
type callbacks struct {
	canUse  permission.CanUseTool
	ask     tool.AskUserFunc
	approve func(ctx context.Context, category, reason string) bool
}

// harness bundles a live agent session with its on-disk artifacts.
type app struct {
	cfg       Config
	sess      *agentcore.Session
	prov      llm.Provider
	swapper   *switchableProvider
	skills    *skill.Registry
	skillHub  *skillHub
	mcp       *mcpRuntime
	mcpTools  []tool.CoreTool
	findings  *findingStore
	surface   *surfaceStore
	coverage  *coverageStore
	roles     *roleStore
	oast      *oast.Server
	rsi       *rsiRuntime
	policy    *guardrails.Policy
	proxy     *guardrails.Proxy
	sandbox   *guardrails.Sandbox
	sessionID string
	dir       string

	contextMu   sync.RWMutex
	context     string
	contextPath string

	// targetReset is set when this session was opened against a different
	// working directory and its previous engagement state was archived.
	targetReset *sessionTargetReset

	orchMu       sync.Mutex
	activeOrch   *orchestrator.Orchestrator
	pausePending bool
	autoWorkers  int
	// pendingSteer buffers operator messages typed before the orchestrator is
	// attached (e.g. while the bootstrap recon worker runs). They are flushed
	// into the orchestrator as soon as it attaches.
	pendingSteer []string
}

// Context returns the operator-provided application context.
func (h *app) Context() string {
	if h == nil {
		return ""
	}
	h.contextMu.RLock()
	defer h.contextMu.RUnlock()
	return h.context
}

// SetContext updates the in-memory context and persists it next to the session.
func (h *app) SetContext(s string) error {
	if h == nil {
		return fmt.Errorf("harness unavailable")
	}
	h.contextMu.Lock()
	h.context = s
	path := h.contextPath
	h.contextMu.Unlock()
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(s), 0o600)
}

// ChatContextTokens estimates the main chat's current context footprint from its
// API-visible messages (the post-compaction view). It excludes the system prompt
// and tool schemas, so it is only a fallback: after the first model turn the TUI
// replaces it with the provider-reported usage. The planner and worker sessions
// are deliberately not included.
func (h *app) ChatContextTokens() int {
	if h == nil || h.sess == nil {
		return 0
	}
	return compaction.EstimateTokens(llm.MessagesForAPI(h.sess.Messages())) * 4 / 3
}

// AutoWorkers returns the configured concurrent-worker limit.
func (h *app) AutoWorkers() int {
	if h == nil {
		return 1
	}
	h.orchMu.Lock()
	defer h.orchMu.Unlock()
	if h.autoWorkers < 1 {
		return 1
	}
	return h.autoWorkers
}

// SetAutoWorkers changes the concurrent-worker limit for the current run (live)
// and for future runs. It returns the applied value.
func (h *app) SetAutoWorkers(n int) int {
	if h == nil {
		return 1
	}
	n = normalizedWorkers(n)
	h.orchMu.Lock()
	h.autoWorkers = n
	active := h.activeOrch
	h.orchMu.Unlock()
	if active != nil {
		active.SetMaxWorkers(n)
	}
	return n
}

// ToggleMCP enables or disables a configured MCP server for this session. The
// tools stay registered, but calls to a disabled server are refused; enabling is
// immediate for servers that were loaded at startup. It returns the new state.
func (h *app) ToggleMCP(name string) (bool, error) {
	if h == nil || h.mcp == nil {
		return false, errors.New("MCP servers are not available")
	}
	return h.mcp.Toggle(name)
}

func (h *app) attachOrchestrator(o *orchestrator.Orchestrator) {
	if h == nil || o == nil {
		return
	}
	h.orchMu.Lock()
	h.activeOrch = o
	n := h.autoWorkers
	pending := h.pendingSteer
	pause := h.pausePending
	h.pendingSteer = nil
	h.pausePending = false
	h.orchMu.Unlock()
	if pause {
		o.Pause()
	}
	if n >= 1 {
		o.SetMaxWorkers(n)
	}
	for _, s := range pending {
		o.Steer(s)
	}
}

// PauseOrchestrator marks the live autonomous run as paused before the UI
// cancels its context. The orchestration state is persisted as paused and can
// be resumed by loading the same session id.
func (h *app) PauseOrchestrator() bool {
	if h == nil {
		return false
	}
	h.orchMu.Lock()
	o := h.activeOrch
	h.orchMu.Unlock()
	if o == nil {
		return false
	}
	o.Pause()
	return true
}

func (h *app) detachOrchestrator(o *orchestrator.Orchestrator) {
	if h == nil {
		return
	}
	h.orchMu.Lock()
	if h.activeOrch == o {
		h.activeOrch = nil
	}
	// Drop any leftover guidance so a later run does not inherit it.
	h.pendingSteer = nil
	h.pausePending = false
	h.orchMu.Unlock()
}

// SteerOrchestrator forwards an operator message to the live planner. If the
// orchestration is not attached yet (for example during the bootstrap recon
// worker), the message is buffered and delivered as soon as it attaches. It
// returns true when the message reached a live orchestrator.
func (h *app) SteerOrchestrator(text string) bool {
	if h == nil {
		return false
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return false
	}
	h.orchMu.Lock()
	active := h.activeOrch
	if active == nil {
		h.pendingSteer = append(h.pendingSteer, text)
	}
	h.orchMu.Unlock()
	if active != nil {
		active.Steer(text)
		return true
	}
	return false
}

// RetryIntent re-dispatches a blocked/failed intent on the live orchestration.
// Returns false when no orchestrator is running.
func (h *app) RetryIntent(id string) bool {
	if h == nil {
		return false
	}
	h.orchMu.Lock()
	active := h.activeOrch
	h.orchMu.Unlock()
	if active == nil {
		return false
	}
	return active.RetryIntent(id)
}

// ResolveIntent closes a blocked/failed intent with the given status on the live
// orchestration. Returns false when no orchestrator is running.
func (h *app) ResolveIntent(id, status string) bool {
	if h == nil {
		return false
	}
	h.orchMu.Lock()
	active := h.activeOrch
	h.orchMu.Unlock()
	if active == nil {
		return false
	}
	return active.ResolveIntent(id, status)
}

func normalizedWorkers(n int) int {
	if n < 1 {
		return 1
	}
	if n > 8 {
		return 8
	}
	return n
}

func newHarness(cfg Config, sessionID, resumeID string, cb callbacks) (*app, error) {
	if strings.TrimSpace(cfg.Model) == "" {
		return nil, errors.New("no model configured: pass --model or set ARTEMISIA_LLM_MODEL / ARTEMISIA_MODEL (and a provider key such as ANTHROPIC_API_KEY, OPENAI_API_KEY or FIREWORKS_API_KEY)")
	}
	if cfg.WorkingDir == "" {
		cfg.WorkingDir = mustCwd()
	}
	resume := resumeID != ""
	if resume {
		sessionID = resumeID
	}
	if sessionID == "" {
		sessionID = transcript.NewSessionID()
	}

	prov, err := buildProvider(cfg, sessionID)
	if err != nil {
		return nil, fmt.Errorf("llm provider: %w", err)
	}
	return newHarnessWithProvider(cfg, sessionID, resume, cb, prov)
}

// newHarnessWithProvider builds the session around an explicit provider. It
// exists so tests can drive the harness offline with a scripted model.
func newHarnessWithProvider(cfg Config, sessionID string, resume bool, cb callbacks, prov llm.Provider) (*app, error) {
	// Wrap the provider so /model and /provider can swap it at runtime while the
	// live session (and workers) keep using the same stable interface.
	sp, ok := prov.(*switchableProvider)
	if !ok {
		sp = newSwitchableProvider(prov, providerLabel(cfg))
		prov = sp
	}
	sessionDir := filepath.Join(cfg.SessionsDir, sessionID)
	// A reused session id must not leak the previous project's planner state,
	// context or surface inventory. Reconcile the target tree before any store
	// is constructed or context.md is read.
	targetReset, err := reconcileSessionTarget(sessionDir, cfg.WorkingDir, engagementScope(cfg))
	if err != nil {
		return nil, fmt.Errorf("session target: %w", err)
	}
	reportDir := strings.TrimSpace(cfg.FindingsDir)
	if reportDir == "" {
		// Keep harness artifacts inside <working dir>/artemisia/ so the target
		// repository is not polluted.
		reportDir = defaultFindingsDir(cfg.WorkingDir)
		if !isReadOnlyPermission(cfg.Permission) {
			if err := ensureArtifactsDir(cfg.WorkingDir); err != nil {
				log.Printf("[artifacts] %v", err)
			}
		}
	}
	if isReadOnlyPermission(cfg.Permission) {
		// A read-only engagement must not write into the target tree. Keep the
		// per-finding reports with the session artifacts instead.
		reportDir = filepath.Join(sessionDir, "reports")
	}
	findings := &findingStore{
		path:       filepath.Join(sessionDir, "findings.jsonl"),
		retestPath: filepath.Join(sessionDir, "retests.jsonl"),
		reportDir:  reportDir,
	}
	roles, err := newRoleStore(sessionDir)
	if err != nil {
		return nil, fmt.Errorf("session roles: %w", err)
	}
	var oastSrv *oast.Server
	oastMode := strings.ToLower(strings.TrimSpace(cfg.OAST))
	if oastMode == "" {
		oastMode = "off"
	}
	if oastMode != "off" {
		oastSrv, err = oast.New(oast.Config{
			ListenAddr: cfg.OASTListen,
			PublicURL:  cfg.OASTURL,
			SessionDir: sessionDir,
		})
		if err != nil {
			log.Printf("[oast] disabled: %v", err)
		}
	}
	httpDir := filepath.Join(sessionDir, "http")
	surface := &surfaceStore{
		endpointPath: filepath.Join(sessionDir, "endpoints.jsonl"),
		inputPath:    filepath.Join(sessionDir, "inputs.jsonl"),
	}
	coverage := newCoverageStoreWithStore(cfg.WorkingDir, filepath.Join(sessionDir, "coverage.jsonl"), cfg.CoverageExclude...)
	rt := newRSIRuntime(cfg, sessionID, cfg.WorkingDir)

	sandbox, err := guardrails.DetectSandbox(cfg.Sandbox)
	if err != nil {
		return nil, err
	}
	if !sandbox.Enabled && strings.ToLower(strings.TrimSpace(cfg.Sandbox)) != "off" {
		log.Printf("[guardrails] bubblewrap unavailable; Bash runs with code guards only (use --sandbox on to fail closed)")
	}
	home, _ := os.UserHomeDir()
	noise := guardrails.NewNoise(cfg.Noise)
	policy, err := guardrails.NewPolicy(guardrails.Config{
		WorkDir:          cfg.WorkingDir,
		SessionDir:       sessionDir,
		HarnessDir:       config.BaseDir(),
		HomeDir:          home,
		AllowPaths:       cfg.AllowPaths,
		Scope:            cfg.Scope,
		AllowEgress:      cfg.AllowEgress,
		AllowSecrets:     cfg.AllowSecrets,
		AllowInstall:     cfg.AllowInstall,
		AllowDangerous:   cfg.AllowDangerous,
		AllowHostControl: cfg.AllowHostControl,
		AllowRawNetwork:  cfg.AllowRawNetwork,
		AllowInlineCode:  cfg.AllowInlineCode,
		AllowAllEgress:   cfg.AllowAllEgress,
		Offline:          cfg.Offline,
		StrictEgress:     cfg.StrictEgress,
		PocGuard:         cfg.PocGuard,
		SandboxEnabled:   sandbox.Enabled,
		Approve:          cb.approve,
		Noise:            noise,
	})
	if err != nil {
		return nil, err
	}
	proxy, err := guardrails.StartProxy(policy, noise, cfg.Proxy)
	if err != nil {
		return nil, fmt.Errorf("guardrail egress proxy: %w", err)
	}
	policy.ProxyURL = proxy.URL()
	if oastSrv != nil {
		policy.SetCallbackHosts([]string{oastSrv.Host()})
	}

	tools := tool.DefaultTools()
	tools = append(tools,
		newHTTPRequestTool(httpDir, policy, roles, cfg.ProxyCA),
		newManageSessionTool(roles),
		newReplayAcrossTool(httpDir, policy, roles, cfg.ProxyCA),
		newWebSocketTool(filepath.Join(sessionDir, "websocket"), policy, roles, cfg.ProxyCA),
		newGRPCTool(filepath.Join(sessionDir, "grpc"), policy, roles, cfg.ProxyCA),
		newOASTURLTool(oastSrv),
		newOASTEventsTool(oastSrv),
		newOASTClearTool(oastSrv),
		newRecordFindingTool(findings, rt),
		newUpdateFindingStatusTool(findings, rt),
		newRetestFindingTool(findings, rt),
		newListFindingsTool(findings),
		newListLessonsTool(rt),
		newSearchLessonsTool(rt),
		newRecordEndpointTool(surface),
		newRecordInputTool(surface),
		newUpdateInputStatusTool(surface),
		newListEndpointsTool(surface),
		newListInputsTool(surface),
		tool.NewWebFetch(tool.WebFetchConfig{Proxy: policy.ProxyURL, CACert: cfg.ProxyCA}),
	)
	tools = append(tools, newScannerTools(cfg.Scanners, sessionDir, policy)...)
	if cfg.MobileLab && cfg.StrictEgress {
		log.Printf("[mobile-lab] --strict-egress does not confine the Mobile tool's adb/frida processes; keep the device on an isolated lab network")
	}
	tools = append(tools, newMobileTool(sessionDir, policy, cfg.MobileLab))
	if cfg.WebSearch && !cfg.Offline {
		ws, err := tool.NewWebSearch(tool.WebSearchConfig{Backend: cfg.WebSearchBackend})
		if err == nil {
			tools = append(tools, ws)
		}
	}

	skills := loadSkills(cfg.SkillsDir)
	if skills == nil {
		skills = skill.NewRegistry()
	}
	skillHub := newSkillHub(skills)
	mcpEnv := guardrails.ScrubEnv(policy.SandboxHome, policy.SandboxTmp, policy.ProxyURL, cfg.ProxyCA)
	mcpRT, mcpTools := loadMCP(cfg.MCPServers, mcpEnv)
	tools = append(tools, mcpTools...)

	for i := range tools {
		tools[i] = guardrails.Wrap(tools[i], policy, sandbox)
		tools[i] = wrapCoverageRead(tools[i], coverage)
	}

	contextPath := filepath.Join(sessionDir, "context.md")
	ctxText := strings.TrimSpace(cfg.Context)
	if ctxText == "" {
		if b, err := os.ReadFile(contextPath); err == nil {
			ctxText = strings.TrimSpace(string(b))
		}
	}
	mode, canUse := permissionSetup(cfg.Permission, cb.canUse)

	sess := agentcore.NewSession(agentcore.Options{
		Provider:                   prov,
		SystemPrompt:               []string{appsecSystemPrompt, environmentBlock(cfg, sessionID)},
		Tools:                      tools,
		Skills:                     skills,
		PermissionMode:             mode,
		CanUseTool:                 canUse,
		Compaction:                 &compaction.Config{ContextWindow: cfg.ContextWindow},
		WorkingDir:                 cfg.WorkingDir,
		MaxTurns:                   cfg.MaxTurns,
		MaxTokens:                  cfg.MaxTokens,
		Todos:                      tool.NewTodoStore(),
		AskUser:                    cb.ask,
		Transcript:                 transcript.NewStore(cfg.SessionsDir),
		SessionID:                  sessionID,
		ToolOutputDir:              filepath.Join(sessionDir, "tool-output"),
		MaxToolOutputChars:         60000,
		UntrustedOutputBoundary:    false,
		UntrustedOutputTools:       untrustedToolsFor(cfg.UntrustedFraming),
		WebFetchDisableDirectRetry: true,
		// Background tools (Monitor/TaskOutput/...) execute shell commands
		// outside the guardrail wrapper, so the harness never enables them.
		DisableBackgroundTasks: true,
		BashEnv:                guardrails.ScrubEnv(policy.SandboxHome, policy.SandboxTmp, policy.ProxyURL, cfg.ProxyCA),
		SystemReminderFunc: func() string {
			parts := make([]string, 0, 2)
			if r := rt.Reminder(); strings.TrimSpace(r) != "" {
				parts = append(parts, r)
			}
			if r := skillHub.Reminder(); strings.TrimSpace(r) != "" {
				parts = append(parts, r)
			}
			return strings.Join(parts, "\n\n")
		},
	})
	if resume {
		if err := sess.Resume(sessionID); err != nil {
			_ = sess.Close()
			mcpRT.Close()
			return nil, fmt.Errorf("resume session %s: %w", sessionID, err)
		}
	}

	return &app{
		cfg: cfg, sess: sess, prov: prov, swapper: sp, skills: skills, skillHub: skillHub,
		mcp: mcpRT, mcpTools: mcpTools, findings: findings, surface: surface, coverage: coverage, roles: roles, oast: oastSrv, rsi: rt, policy: policy, proxy: proxy,
		sandbox: sandbox, sessionID: sessionID, dir: sessionDir,
		context: ctxText, contextPath: contextPath,
		targetReset: targetReset,
		autoWorkers: normalizedWorkers(cfg.AutoWorkers),
	}, nil
}

func (h *app) Close() error {
	if h == nil {
		return nil
	}
	var err error
	if h.sess != nil {
		err = h.sess.Close()
	}
	if h.proxy != nil {
		_ = h.proxy.Close()
	}
	if h.oast != nil {
		_ = h.oast.Close()
	}
	if h.mcp != nil {
		h.mcp.Close()
	}
	return err
}

func loadSkills(dir string) *skill.Registry {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	reg, err := skill.LoadDir(dir)
	if err != nil {
		return nil
	}
	list := reg.List()
	if len(list) == 0 {
		return nil
	}
	return skill.NewRegistry(list...)
}

// untrustedToolsFor maps --untrusted-framing to Norma's per-tool trust list.
// "network" frames tools whose output comes from the target (or from fetched
// content); "all" frames every tool result; off leaves output raw.
func untrustedToolsFor(mode string) []string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "all", "on", "true", "1":
		return []string{"*"}
	case "off", "none", "false", "0":
		return nil
	default:
		return []string{
			"HttpRequest", "WebFetch", "web_search", "Bash", "WebSocket", "GRPC",
			"OASTEvents", "mcp__*",
		}
	}
}

func isReadOnlyPermission(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "plan", "read-only", "readonly":
		return true
	}
	return false
}

func permissionSetup(name string, canUse permission.CanUseTool) (permission.Mode, permission.CanUseTool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bypass", "bypasspermissions", "yolo":
		return permission.ModeBypass, nil
	case "plan", "read-only", "readonly":
		return permission.ModePlan, nil
	case "accept-edits", "acceptedits":
		return permission.ModeAcceptEdits, canUse
	case "dont-ask", "dontask":
		return permission.ModeDontAsk, nil
	case "auto":
		return permission.ModeAuto, nil
	default:
		return permission.ModeDefault, canUse
	}
}
