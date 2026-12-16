package cli

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, splitList(v)...)
	return nil
}

// Run parses the harness flags, builds a session, and drives the REPL or a
// one-shot prompt. It returns a process exit code.
func Run(args []string, version string) int {
	fs := flag.NewFlagSet("artemisia", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `Artemisia — offensive AppSec harness (web + mobile, whitebox/greybox), no database.

Usage:
  artemisia [flags]              interactive tabbed TUI (default on a terminal)
  artemisia -p "prompt" [flags]  single non-interactive prompt

Flags:
`)
		fs.PrintDefaults()
	}

	provider := fs.String("provider", "", "LLM wire format: anthropic | openai | openai-responses | fireworks | codex")
	model := fs.String("model", "", "model id (e.g. claude-sonnet-4-5, gpt-4o, accounts/fireworks/models/...)")
	baseURL := fs.String("base-url", "", "override the provider API base URL")
	apiKey := fs.String("api-key", "", "API key (else ARTEMISIA_LLM_API_KEY / ANTHROPIC_API_KEY / OPENAI_API_KEY / FIREWORKS_API_KEY)")
	configPath := fs.String("config", "", "path to artemisia.json (optional)")
	workDir := fs.String("dir", "", "working directory for tools (default: current directory)")
	sessionsDir := fs.String("sessions", "", "session/artifact directory (default: ~/.artemisia/sessions)")
	skillsDir := fs.String("skills", "", "skills directory (default: skills/ next to the executable)")
	findingsDir := fs.String("findings-dir", "", "directory for per-finding Markdown reports (default: <dir>/artemisia/findings)")
	contextText := fs.String("context", "", "application context: what the target is, its business flows and objectives (shown in the Context tab and used by the planner)")
	contextFile := fs.String("context-file", "", "read application context from this Markdown file")
	mcpConfig := fs.String("mcp-config", "", "MCP servers JSON file ({\"mcpServers\":{...}})")
	sessionID := fs.String("session", "", "session id to use; an existing session is resumed")
	resumeID := fs.String("resume", "", "resume a saved session id")
	proxy := fs.String("proxy", "", "HTTP(S) proxy for target requests (WebFetch and Bash env)")
	proxyCA := fs.String("proxy-ca", "", "PEM CA bundle for an intercepting target proxy (also exported to Bash tools)")
	llmProxy := fs.String("llm-proxy", "", "HTTP(S)/socks5 proxy for model API calls only")
	codexLoginFlag := fs.Bool("codex-login", false, "sign in to Codex (ChatGPT Plus/Pro) via OAuth and save the credentials")
	codexAuth := fs.String("codex-auth", "", "path to the Codex auth.json (default $CODEX_HOME/auth.json or ~/.codex/auth.json)")
	cyberProgram := fs.String("cyber-access-program", "", "OpenAI Daybreak access program: standard | daybreak_blue | daybreak_red")
	daybreak := fs.Bool("daybreak", false, "shorthand for --cyber-access-program daybreak_blue")
	wsBackend := fs.String("web-search-backend", "", "web_search backend: ddgs | brave-free | tavily | deepseek")
	prompt := fs.String("p", "", "run a single prompt and exit")
	goal := fs.String("goal", "", "goal for --auto (alias for -p)")
	auto := fs.Bool("auto", false, "run the planner/worker loop instead of one chat turn (needs -p/--goal)")
	rounds := fs.Int("rounds", 0, "autonomous loop: initial planning-round budget (0 = sized to the repo; exhaustive runs keep extending it until coverage is complete)")
	intents := fs.Int("intents", 0, "autonomous loop: cap new intents per round (0 = planner decides each round)")
	maxIntents := fs.Int("max-intents", 0, "autonomous loop: initial total intent budget (0 = sized to the repo; exhaustive runs keep extending it)")
	workers := fs.Int("workers", 0, "autonomous loop: concurrent workers")
	workerTurns := fs.Int("worker-turns", 0, "autonomous loop: max turns per worker")
	var scopeList, egressList, pathList, coverageExclude stringList
	fs.Var(&scopeList, "scope", "authorized target scope (repeatable; host, *.host, IP/CIDR, URL, URL:port/path prefix, or !exclusion)")
	fs.Var(&egressList, "allow-egress", "egress allowlist entry (repeatable; same forms as --scope)")
	fs.Var(&pathList, "allow-path", "extra writable/readable path root (repeatable)")
	fs.Var(&coverageExclude, "coverage-exclude", "exclude a glob from the Code Read coverage denominator (repeatable; tests/generated/docs are already excluded)")
	allowSecrets := fs.Bool("allow-secrets", false, "allow reading secret files outside the target tree (.env, keys, cloud credentials)")
	allowInstall := fs.Bool("allow-install", false, "allow package installs (still requires approval)")
	allowDangerous := fs.Bool("allow-dangerous", false, "allow ALL dangerous categories (host + raw network + inline code)")
	allowHostControl := fs.Bool("allow-host-control", false, "dangerous: host/system control (privilege, mount/format, power, services, firewall, accounts, kernel, containers, persistence)")
	allowRawNetwork := fs.Bool("allow-raw-network", false, "dangerous: raw network (nc/nmap/ssh/db clients/packet capture, openssl s_client, proxy overrides)")
	allowInlineCode := fs.Bool("allow-inline-code", false, "dangerous: inline interpreter code and destructive git (push/reset/clean)")
	allowAllEgress := fs.Bool("allow-all-egress", false, "allow any target host (dangerous; prefer --scope)")
	offline := fs.Bool("offline", false, "disable target network access entirely")
	strictEgress := fs.Bool("strict-egress", false, "confine Bash to an isolated network namespace (requires bubblewrap; use HttpRequest for target traffic)")
	pocGuard := fs.String("poc-guard", "", "target-payload policy: enforce (default) | ask | off")
	oastFlag := fs.String("oast", "", "out-of-band callback receiver: local (default) | off")
	oastURL := fs.String("oast-url", "", "public base URL for OAST callbacks (tunnel/reverse proxy to the local listener)")
	oastListen := fs.String("oast-listen", "", "OAST listener address (default 127.0.0.1:0)")
	scannersFlag := fs.String("scanners", "", "opt-in deterministic scanners (comma-separated: nuclei,ffuf,sqlmap,semgrep,gitleaks)")
	mobileLab := fs.Bool("mobile-lab", false, "enable device-mutating mobile lab actions (adb connect/proxy/CA/Frida); laboratory device only")
	untrustedFraming := fs.String("untrusted-framing", "", "frame target-facing tool output as untrusted data: network (default) | all | off")
	noise := fs.String("noise", "", "target request pacing: off|quiet|balanced|aggressive")
	sandbox := fs.String("sandbox", "", "process sandbox: auto|on|off (bubblewrap when available)")
	tuiFlag := fs.Bool("tui", false, "full-screen tabbed UI (default on an interactive terminal)")
	plainFlag := fs.Bool("plain", false, "force the line-based REPL instead of the TUI")
	yes := fs.Bool("yes", false, "auto-approve all tool calls (non-interactive)")
	readOnly := fs.Bool("read-only", false, "read-only mode: no target writes, no shell, no target mutations (reports stay in the session dir)")
	webSearch := fs.Bool("web-search", false, "enable the web_search tool")
	rsiMode := fs.String("rsi", "", "RSI mode: auto (default) | inject | shadow | off")
	rsiStore := fs.String("rsi-store", "", "RSI lesson log path (default: ~/.artemisia/lessons.jsonl)")
	rsiScope := fs.String("rsi-scope", "", "RSI scope key (default: global; non-global values are stored hashed)")
	thinking := fs.Bool("thinking", false, "stream the model's reasoning")
	showVersion := fs.Bool("version", false, "print the version and exit")
	maxTurns := fs.Int("max-turns", 0, "max model turns per prompt (0 = config/default)")
	contextWindow := fs.Int("context-window", 0, "model context window in tokens")
	maxTokens := fs.Int("max-tokens", 0, "max output tokens per model reply")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Printf("artemisia %s (harness, database-free)\n", version)
		return 0
	}

	cfg, resolved, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	if resolved != "" {
		fmt.Fprintf(os.Stderr, "artemisia: using config %s\n", resolved)
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["provider"] {
		applyProviderFlag(&cfg, *provider, set["model"], set["base-url"], set["api-key"])
	}
	if set["model"] {
		cfg.Model = *model
	}
	if set["base-url"] {
		cfg.BaseURL = *baseURL
	}
	if set["api-key"] {
		cfg.APIKey = *apiKey
	}
	if set["dir"] {
		cfg.WorkingDir = *workDir
	}
	if set["sessions"] {
		cfg.SessionsDir = *sessionsDir
	}
	if set["skills"] {
		cfg.SkillsDir = *skillsDir
	}
	if set["findings-dir"] {
		cfg.FindingsDir = *findingsDir
	}
	if set["context"] {
		cfg.Context = *contextText
	}
	if set["context-file"] {
		cfg.ContextFile = *contextFile
	}
	if set["mcp-config"] {
		cfg.MCPConfig = *mcpConfig
	}
	if set["proxy"] {
		cfg.Proxy = *proxy
	}
	if set["proxy-ca"] {
		cfg.ProxyCA = *proxyCA
	}
	if set["llm-proxy"] {
		cfg.LLMProxy = *llmProxy
	}
	if set["codex-auth"] {
		cfg.CodexAuth = *codexAuth
	}
	if set["cyber-access-program"] {
		cfg.CyberAccessProgram = *cyberProgram
	}
	if set["daybreak"] && *daybreak && strings.TrimSpace(cfg.CyberAccessProgram) == "" {
		cfg.CyberAccessProgram = "daybreak_blue"
	}
	if set["web-search"] {
		cfg.WebSearch = *webSearch
	}
	if set["web-search-backend"] {
		cfg.WebSearchBackend = *wsBackend
	}
	if set["rsi"] {
		cfg.RSIMode = *rsiMode
	}
	if set["rsi-store"] {
		cfg.RSIStore = *rsiStore
	}
	if set["rsi-scope"] {
		cfg.RSIScope = *rsiScope
	}
	if len(scopeList) > 0 {
		cfg.Scope = scopeList
	}
	if len(egressList) > 0 {
		cfg.AllowEgress = egressList
	}
	if len(pathList) > 0 {
		cfg.AllowPaths = pathList
	}
	if set["allow-secrets"] {
		cfg.AllowSecrets = *allowSecrets
	}
	if set["allow-install"] {
		cfg.AllowInstall = *allowInstall
	}
	if set["allow-dangerous"] {
		cfg.AllowDangerous = *allowDangerous
	}
	if set["allow-host-control"] {
		cfg.AllowHostControl = *allowHostControl
	}
	if set["allow-raw-network"] {
		cfg.AllowRawNetwork = *allowRawNetwork
	}
	if set["allow-inline-code"] {
		cfg.AllowInlineCode = *allowInlineCode
	}
	if set["allow-all-egress"] {
		cfg.AllowAllEgress = *allowAllEgress
	}
	if set["offline"] {
		cfg.Offline = *offline
	}
	if set["strict-egress"] {
		cfg.StrictEgress = *strictEgress
	}
	if set["poc-guard"] {
		cfg.PocGuard = *pocGuard
	}
	if set["oast"] {
		cfg.OAST = *oastFlag
	}
	if set["oast-url"] {
		cfg.OASTURL = *oastURL
	}
	if set["oast-listen"] {
		cfg.OASTListen = *oastListen
	}
	if set["scanners"] {
		cfg.Scanners = splitList(*scannersFlag)
	}
	if set["mobile-lab"] {
		cfg.MobileLab = *mobileLab
	}
	if set["untrusted-framing"] {
		cfg.UntrustedFraming = *untrustedFraming
	}
	if set["coverage-exclude"] {
		cfg.CoverageExclude = append([]string(nil), coverageExclude...)
	}
	if set["noise"] {
		cfg.Noise = *noise
	}
	if set["sandbox"] {
		cfg.Sandbox = *sandbox
	}
	if set["rounds"] {
		cfg.AutoRounds = *rounds
	}
	if set["intents"] {
		cfg.AutoIntents = *intents
	}
	if set["max-intents"] {
		cfg.AutoMaxIntents = *maxIntents
	}
	if set["workers"] {
		cfg.AutoWorkers = *workers
	}
	if set["worker-turns"] {
		cfg.AutoWorkerTurns = *workerTurns
	}
	if set["thinking"] {
		cfg.ShowThinkingInput = *thinking
	}
	if set["max-turns"] {
		cfg.MaxTurns = *maxTurns
	}
	if set["context-window"] && *contextWindow > 0 {
		cfg.ContextWindow = *contextWindow
	}
	if set["max-tokens"] && *maxTokens > 0 {
		cfg.MaxTokens = *maxTokens
	}
	switch {
	case set["read-only"] && *readOnly:
		cfg.Permission = "plan"
	case set["yes"] && *yes:
		cfg.Permission = "bypass"
	}
	if err := resolveContextAndMCP(&cfg); err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	if cfg.WorkingDir == "" {
		cfg.WorkingDir = mustCwd()
	}
	if abs, err := filepath.Abs(cfg.WorkingDir); err == nil {
		cfg.WorkingDir = abs
	}
	if strings.TrimSpace(cfg.FindingsDir) == "" {
		// Default artifacts live in <working dir>/artemisia/ so the target
		// repository is not polluted. Create the folder up front and keep it
		// invisible to git with a self-ignoring .gitignore.
		cfg.FindingsDir = defaultFindingsDir(cfg.WorkingDir)
		if !isReadOnlyPermission(cfg.Permission) {
			if err := ensureArtifactsDir(cfg.WorkingDir); err != nil {
				fmt.Fprintf(os.Stderr, "artemisia: artifacts dir: %v\n", err)
			}
		}
	}
	if abs, err := filepath.Abs(cfg.FindingsDir); err == nil {
		cfg.FindingsDir = abs
	}
	if err := os.MkdirAll(cfg.SessionsDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "sessions dir:", err)
		return 1
	}
	// --session <id> resumes when that id already has a transcript; otherwise it
	// creates/uses the id as before. --resume remains the explicit resume flag.
	if set["session"] && strings.TrimSpace(*sessionID) != "" && strings.TrimSpace(*resumeID) == "" {
		if resumableSession(cfg.SessionsDir, strings.TrimSpace(*sessionID)) {
			*resumeID = strings.TrimSpace(*sessionID)
		}
	}

	if set["codex-login"] && *codexLoginFlag {
		if err := codexLogin(context.Background(), cfg.CodexAuth, cfg.LLMProxy); err != nil {
			fmt.Fprintln(os.Stderr, "codex login:", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "codex: credentials saved to %s\n", codexAuthPath(cfg.CodexAuth))
		return 0
	}

	oneShot := strings.TrimSpace(*prompt) != ""
	goalText := strings.TrimSpace(*goal)
	if goalText == "" {
		goalText = strings.TrimSpace(*prompt)
	}
	if *auto && goalText == "" {
		fmt.Fprintln(os.Stderr, "artemisia: --auto needs a goal (-p \"...\" or --goal \"...\")")
		return 2
	}
	useTUI := !*plainFlag && (*tuiFlag || (stdoutIsTTY() && !oneShot && !*auto))
	if !useTUI {
		printHarnessBanner(cfg, version)
	}

	if useTUI {
		bridge := newTUIBridge()
		h, err := newHarness(cfg, *sessionID, *resumeID, bridge.callbacks())
		if err != nil {
			fmt.Fprintln(os.Stderr, "artemisia:", err)
			return 1
		}
		defer h.Close()
		restoreLog := setupTUILogging(h.dir)
		defer restoreLog()

		startupPrompt, startupGoal := "", ""
		if *auto {
			startupGoal = goalText
		} else if oneShot {
			startupPrompt = *prompt
		}
		model := newTUIModel(h, bridge, version, startupPrompt, startupGoal)
		final, err := tea.NewProgram(model, tea.WithAltScreen()).Run()
		if err != nil {
			bridge.close()
			fmt.Fprintln(os.Stderr, "artemisia tui:", err)
			return 1
		}
		active := h
		if fm, ok := final.(*tuiModel); ok && fm.app != nil {
			active = fm.app
		}
		fmt.Fprintf(os.Stdout, "session: %s\n", active.sessionID)
		if active != h {
			_ = active.Close()
		}
		bridge.close()
		return 0
	}

	u := newUI(cfg.ShowThinkingInput)
	if *auto {
		h, err := newHarness(cfg, *sessionID, *resumeID, u.callbacks())
		if err != nil {
			fmt.Fprintln(os.Stderr, "artemisia:", err)
			return 1
		}
		defer h.Close()
		if _, err := u.runAuto(context.Background(), h, goalText, false, false); err != nil {
			fmt.Fprintln(os.Stderr, "artemisia:", err)
			return 1
		}
		return 0
	}
	if oneShot && cfg.Permission == "default" && !set["yes"] {
		// Non-interactive runs cannot answer approval prompts; default to
		// "don't ask" (read-only tools still work). Pass --yes to allow mutations.
		cfg.Permission = "dont-ask"
	}

	h, err := newHarness(cfg, *sessionID, *resumeID, u.callbacks())
	if err != nil {
		fmt.Fprintln(os.Stderr, "artemisia:", err)
		return 1
	}
	defer h.Close()

	ctx := context.Background()
	if oneShot {
		u.runTurn(ctx, h, *prompt)
		return 0
	}
	if err := u.loop(ctx, h); err != nil {
		fmt.Fprintln(os.Stderr, "artemisia:", err)
		return 1
	}
	return 0
}

func applyProviderFlag(cfg *Config, provider string, explicitModel, explicitBaseURL, explicitAPIKey bool) {
	prev := strings.ToLower(strings.TrimSpace(cfg.Provider))
	next := strings.TrimSpace(provider)
	changed := prev != strings.ToLower(next)
	cfg.Provider = next
	if !changed {
		return
	}
	if !explicitModel {
		cfg.Model = ""
	}
	if !explicitBaseURL {
		if strings.EqualFold(next, "fireworks") {
			if !isFireworks("", cfg.BaseURL) {
				cfg.BaseURL = ""
			}
		} else if prev == "fireworks" || isFireworks("", cfg.BaseURL) {
			cfg.BaseURL = ""
		}
	}
	if !explicitAPIKey {
		if strings.EqualFold(next, "fireworks") {
			if key := fireworksAPIKey(); key != "" {
				cfg.APIKey = key
			}
		} else if prev == "fireworks" && fireworksAPIKey() != "" && strings.TrimSpace(cfg.APIKey) == fireworksAPIKey() {
			cfg.APIKey = ""
		}
	}
}

func printHarnessBanner(cfg Config, version string) {
	fmt.Printf(`  Artemisia %s — offensive AppSec harness (web + mobile, whitebox/greybox)
  provider=%s model=%s dir=%s
  sessions=%s · rsi=%s · sandbox=%s · noise=%s · no database
`, version, cfg.Provider, modelName(cfg), cfg.WorkingDir, cfg.SessionsDir, cfg.RSIMode, cfg.Sandbox, cfg.Noise)
}

func resumableSession(dir, id string) bool {
	if strings.TrimSpace(dir) == "" || strings.TrimSpace(id) == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, id+".jsonl"))
	return err == nil
}

func stdoutIsTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func setupTUILogging(dir string) func() {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return func() {}
	}
	f, err := os.OpenFile(filepath.Join(dir, "harness.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return func() {}
	}
	log.SetOutput(f)
	return func() {
		log.SetOutput(os.Stderr)
		_ = f.Close()
	}
}
