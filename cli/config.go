// Package cli implements the default Artemisia experience: a database-free,
// opencode/pi-style terminal harness for authorized web and mobile application
// security testing (whitebox and greybox).
//
// Nothing in this package opens a database. Sessions are append-only JSONL
// transcripts on disk and findings are JSONL records next to them.
package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/afnscbrl/Artemisia/config"
)

// Config is the harness configuration. Every field can be overridden by a flag
// or by an environment variable; the JSON file is optional.
type Config struct {
	Provider      string               `json:"provider"`
	Model         string               `json:"model"`
	BaseURL       string               `json:"base_url"`
	APIKey        string               `json:"api_key,omitempty"`
	MaxTurns      int                  `json:"max_turns"`
	ContextWindow int                  `json:"context_window"`
	MaxTokens     int                  `json:"max_tokens"`
	SessionsDir   string               `json:"sessions_dir"`
	SkillsDir     string               `json:"skills_dir"`
	FindingsDir   string               `json:"findings_dir"`
	WorkingDir    string               `json:"working_dir"`
	Context       string               `json:"context,omitempty"`
	ContextFile   string               `json:"context_file,omitempty"`
	MCPConfig     string               `json:"mcp_config,omitempty"`
	MCPServers    map[string]MCPServer `json:"mcp_servers,omitempty"`
	// CodexAuth overrides the Codex/ChatGPT OAuth credential path (default
	// $CODEX_HOME/auth.json or ~/.codex/auth.json).
	CodexAuth string `json:"codex_auth,omitempty"`
	// CyberAccessProgram selects the OpenAI Daybreak access program for the
	// Responses/Codex API: standard | daybreak_blue | daybreak_red ("" = unset).
	CyberAccessProgram string `json:"cyber_access_program,omitempty"`
	// Providers are named LLM access presets switchable at runtime with
	// /provider <name> (opencode, codex, ...). Configured entries merge onto the
	// built-in opencode/codex presets.
	Providers         map[string]ProviderProfile `json:"providers,omitempty"`
	Proxy             string                     `json:"proxy"`
	ProxyCA           string                     `json:"proxy_ca"`
	LLMProxy          string                     `json:"llm_proxy"`
	WebSearch         bool                       `json:"web_search"`
	WebSearchBackend  string                     `json:"web_search_backend"`
	Permission        string                     `json:"permission"`
	ShowThinkingInput bool                       `json:"show_thinking"`
	RSIMode           string                     `json:"rsi_mode"`
	RSIStore          string                     `json:"rsi_store"`
	RSIScope          string                     `json:"rsi_scope"`
	AutoRounds        int                        `json:"auto_rounds"`
	AutoIntents       int                        `json:"auto_intents"`
	AutoMaxIntents    int                        `json:"auto_max_intents"`
	AutoWorkers       int                        `json:"auto_workers"`
	AutoWorkerTurns   int                        `json:"auto_worker_turns"`

	Scope        []string `json:"scope"`
	AllowEgress  []string `json:"allow_egress"`
	AllowPaths   []string `json:"allow_paths"`
	AllowSecrets bool     `json:"allow_secrets"`
	AllowInstall bool     `json:"allow_install"`
	// AllowDangerous is the legacy master switch: it enables all three
	// dangerous categories below.
	AllowDangerous   bool     `json:"allow_dangerous"`
	AllowHostControl bool     `json:"allow_host_control"`
	AllowRawNetwork  bool     `json:"allow_raw_network"`
	AllowInlineCode  bool     `json:"allow_inline_code"`
	AllowAllEgress   bool     `json:"allow_all_egress"`
	Offline          bool     `json:"offline"`
	StrictEgress     bool     `json:"strict_egress"`
	PocGuard         string   `json:"poc_guard"`
	OAST             string   `json:"oast"`
	OASTURL          string   `json:"oast_url"`
	OASTListen       string   `json:"oast_listen"`
	Scanners         []string `json:"scanners"`
	MobileLab        bool     `json:"mobile_lab"`
	UntrustedFraming string   `json:"untrusted_framing"`
	CoverageExclude  []string `json:"coverage_exclude"`
	Noise            string   `json:"noise"`
	Sandbox          string   `json:"sandbox"`
}

func defaultConfig() Config {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	return Config{
		Provider:         "anthropic",
		MaxTurns:         100,
		ContextWindow:    200000,
		SessionsDir:      filepath.Join(home, ".artemisia", "sessions"),
		SkillsDir:        filepath.Join(config.BaseDir(), "skills"),
		WebSearchBackend: "ddgs",
		Permission:       "default",
		RSIMode:          "auto",
		RSIStore:         filepath.Join(home, ".artemisia", "lessons.jsonl"),
		// 0 = size the run to the repository (auto). These are initial budgets:
		// exhaustive runs keep extending them until every testable source file is reviewed.
		AutoRounds:       0,
		AutoIntents:      0, // 0 = no per-round intent limit; the planner decides each round
		AutoMaxIntents:   0, // 0 = initial total intent budget sized from the repo
		AutoWorkers:      2,
		AutoWorkerTurns:  40,
		PocGuard:         "enforce",
		OAST:             "off",
		OASTListen:       "127.0.0.1:0",
		UntrustedFraming: "network",
		Noise:            "off",
		Sandbox:          "auto",
	}
}

func splitList(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// loadConfig reads the first existing config file from candidates and then
// applies environment overrides. A missing file is not an error: the harness
// runs from environment variables and flags alone.
func loadConfig(explicit string) (Config, string, error) {
	cfg := defaultConfig()

	var candidates []string
	required := map[string]bool{}
	if explicit != "" {
		candidates = append(candidates, explicit)
		required[explicit] = true
	}
	if v := strings.TrimSpace(os.Getenv("ARTEMISIA_HARNESS_CONFIG")); v != "" {
		candidates = append(candidates, v)
		required[v] = true
	}
	candidates = append(candidates,
		filepath.Join(config.BaseDir(), "artemisia.json"),
		"artemisia.json",
	)

	resolved := ""
	for _, path := range candidates {
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			if required[path] {
				return cfg, path, fmt.Errorf("config file not found: %s", path)
			}
			continue
		}
		if err != nil {
			return cfg, path, fmt.Errorf("read config %s: %w", path, err)
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			return cfg, path, fmt.Errorf("parse config %s: %w", path, err)
		}
		resolved = path
		break
	}

	applyEnv(&cfg)
	// An explicit empty value in the file must not blank a required default.
	def := defaultConfig()
	if strings.TrimSpace(cfg.SessionsDir) == "" {
		cfg.SessionsDir = def.SessionsDir
	}
	if strings.TrimSpace(cfg.SkillsDir) == "" {
		cfg.SkillsDir = def.SkillsDir
	}
	if strings.TrimSpace(cfg.RSIStore) == "" {
		cfg.RSIStore = def.RSIStore
	}
	if strings.TrimSpace(cfg.RSIMode) == "" {
		cfg.RSIMode = def.RSIMode
	}
	// AutoRounds/AutoIntents/AutoMaxIntents keep 0 = "size the run to the repo";
	// only an explicit flag/config/env sets a fixed value.
	if cfg.AutoWorkers <= 0 {
		cfg.AutoWorkers = def.AutoWorkers
	}
	if cfg.AutoWorkerTurns <= 0 {
		cfg.AutoWorkerTurns = def.AutoWorkerTurns
	}
	cfg.SessionsDir = expandHome(cfg.SessionsDir)
	cfg.SkillsDir = expandHome(cfg.SkillsDir)
	cfg.FindingsDir = expandHome(cfg.FindingsDir)
	cfg.RSIStore = expandHome(cfg.RSIStore)
	if cfg.MaxTurns == 0 {
		cfg.MaxTurns = def.MaxTurns
	}
	if cfg.ContextWindow == 0 {
		cfg.ContextWindow = def.ContextWindow
	}
	cfg.ContextFile = expandHome(cfg.ContextFile)
	cfg.MCPConfig = expandHome(cfg.MCPConfig)
	cfg.CodexAuth = expandHome(cfg.CodexAuth)
	if err := resolveContextAndMCP(&cfg); err != nil {
		return cfg, resolved, err
	}
	return cfg, resolved, nil
}

// resolveContextAndMCP loads the context file and merges an external MCP server
// config. It is idempotent so it can run both after the config file is parsed and
// again after command-line flags override the paths.
func resolveContextAndMCP(cfg *Config) error {
	cfg.ContextFile = expandHome(cfg.ContextFile)
	cfg.MCPConfig = expandHome(cfg.MCPConfig)
	cfg.CodexAuth = expandHome(cfg.CodexAuth)
	if strings.TrimSpace(cfg.Context) == "" && cfg.ContextFile != "" {
		b, err := os.ReadFile(cfg.ContextFile)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read context file %s: %w", cfg.ContextFile, err)
		}
		if err == nil {
			cfg.Context = string(b)
		}
	}
	if strings.TrimSpace(cfg.MCPConfig) != "" {
		servers, err := loadMCPConfigFile(cfg.MCPConfig)
		if err != nil {
			return err
		}
		if cfg.MCPServers == nil {
			cfg.MCPServers = map[string]MCPServer{}
		}
		for name, srv := range servers {
			cfg.MCPServers[name] = srv
		}
	}
	return nil
}

// expandHome expands a leading ~/ so config files can stay portable.
func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

func applyEnv(cfg *Config) {
	set := func(dst *string, names ...string) {
		for _, n := range names {
			if v := strings.TrimSpace(os.Getenv(n)); v != "" {
				*dst = v
				return
			}
		}
	}
	set(&cfg.Provider, "ARTEMISIA_LLM_PROVIDER", "ARTEMISIA_PROVIDER")
	set(&cfg.Model, "ARTEMISIA_LLM_MODEL", "ARTEMISIA_MODEL")
	set(&cfg.BaseURL, "ARTEMISIA_LLM_BASE_URL", "ARTEMISIA_BASE_URL")
	set(&cfg.APIKey, "ARTEMISIA_LLM_API_KEY")
	if strings.TrimSpace(cfg.APIKey) == "" && isFireworks(cfg.Provider, cfg.BaseURL) {
		set(&cfg.APIKey, "FIREWORKS_API_KEY")
	}
	set(&cfg.SessionsDir, "ARTEMISIA_SESSIONS_DIR")
	set(&cfg.SkillsDir, "ARTEMISIA_SKILL_DIR")
	set(&cfg.FindingsDir, "ARTEMISIA_FINDINGS_DIR")
	set(&cfg.Context, "ARTEMISIA_CONTEXT")
	set(&cfg.ContextFile, "ARTEMISIA_CONTEXT_FILE")
	set(&cfg.MCPConfig, "ARTEMISIA_MCP_CONFIG")
	set(&cfg.CodexAuth, "ARTEMISIA_CODEX_AUTH")
	set(&cfg.CyberAccessProgram, "ARTEMISIA_CYBER_ACCESS_PROGRAM")
	set(&cfg.Proxy, "ARTEMISIA_PROXY")
	set(&cfg.ProxyCA, "ARTEMISIA_PROXY_CA")
	set(&cfg.LLMProxy, "ARTEMISIA_LLM_PROXY")
	set(&cfg.WebSearchBackend, "ARTEMISIA_WEB_SEARCH_BACKEND")
	set(&cfg.Permission, "ARTEMISIA_PERMISSION")
	set(&cfg.RSIMode, "ARTEMISIA_RSI_LESSONS")
	set(&cfg.RSIStore, "ARTEMISIA_RSI_STORE")
	set(&cfg.RSIScope, "ARTEMISIA_RSI_SCOPE")
	cfg.AutoRounds = envInt("ARTEMISIA_AUTO_ROUNDS", cfg.AutoRounds)
	cfg.AutoIntents = envInt("ARTEMISIA_AUTO_INTENTS", cfg.AutoIntents)
	cfg.AutoMaxIntents = envInt("ARTEMISIA_AUTO_MAX_INTENTS", cfg.AutoMaxIntents)
	cfg.AutoWorkers = envInt("ARTEMISIA_AUTO_WORKERS", cfg.AutoWorkers)
	cfg.AutoWorkerTurns = envInt("ARTEMISIA_AUTO_WORKER_TURNS", cfg.AutoWorkerTurns)
	cfg.WebSearch = envBool("ARTEMISIA_WEB_SEARCH", cfg.WebSearch)
	cfg.ShowThinkingInput = envBool("ARTEMISIA_SHOW_THINKING", cfg.ShowThinkingInput)
	cfg.MaxTurns = envInt("ARTEMISIA_MAX_TURNS", cfg.MaxTurns)
	cfg.ContextWindow = envInt("ARTEMISIA_CONTEXT_WINDOW", cfg.ContextWindow)
	cfg.MaxTokens = envInt("ARTEMISIA_MAX_TOKENS", cfg.MaxTokens)

	if v := strings.TrimSpace(os.Getenv("ARTEMISIA_SCOPE")); v != "" {
		cfg.Scope = splitList(v)
	}
	if v := strings.TrimSpace(os.Getenv("ARTEMISIA_ALLOW_EGRESS")); v != "" {
		cfg.AllowEgress = splitList(v)
	}
	if v := strings.TrimSpace(os.Getenv("ARTEMISIA_ALLOW_PATHS")); v != "" {
		cfg.AllowPaths = splitList(v)
	}
	cfg.AllowSecrets = envBool("ARTEMISIA_ALLOW_SECRETS", cfg.AllowSecrets)
	cfg.AllowInstall = envBool("ARTEMISIA_ALLOW_INSTALL", cfg.AllowInstall)
	cfg.AllowDangerous = envBool("ARTEMISIA_ALLOW_DANGEROUS", cfg.AllowDangerous)
	cfg.AllowHostControl = envBool("ARTEMISIA_ALLOW_HOST_CONTROL", cfg.AllowHostControl)
	cfg.AllowRawNetwork = envBool("ARTEMISIA_ALLOW_RAW_NETWORK", cfg.AllowRawNetwork)
	cfg.AllowInlineCode = envBool("ARTEMISIA_ALLOW_INLINE_CODE", cfg.AllowInlineCode)
	cfg.AllowAllEgress = envBool("ARTEMISIA_ALLOW_ALL_EGRESS", cfg.AllowAllEgress)
	cfg.Offline = envBool("ARTEMISIA_OFFLINE", cfg.Offline)
	if v := strings.TrimSpace(os.Getenv("ARTEMISIA_POC_GUARD")); v != "" {
		cfg.PocGuard = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEMISIA_OAST")); v != "" {
		cfg.OAST = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEMISIA_OAST_URL")); v != "" {
		cfg.OASTURL = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEMISIA_OAST_LISTEN")); v != "" {
		cfg.OASTListen = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEMISIA_SCANNERS")); v != "" {
		cfg.Scanners = splitList(v)
	}
	cfg.MobileLab = envBool("ARTEMISIA_MOBILE_LAB", cfg.MobileLab)
	if v := strings.TrimSpace(os.Getenv("ARTEMISIA_UNTRUSTED_FRAMING")); v != "" {
		cfg.UntrustedFraming = v
	}
	if v := strings.TrimSpace(os.Getenv("ARTEMISIA_COVERAGE_EXCLUDE")); v != "" {
		cfg.CoverageExclude = splitList(v)
	}
	cfg.StrictEgress = envBool("ARTEMISIA_STRICT_EGRESS", cfg.StrictEgress)
	set(&cfg.Noise, "ARTEMISIA_NOISE_PROFILE")
	set(&cfg.Sandbox, "ARTEMISIA_SANDBOX")
}

func envBool(name string, def bool) bool {
	v, err := strconv.ParseBool(strings.TrimSpace(os.Getenv(name)))
	if err != nil {
		return def
	}
	return v
}

func envInt(name string, def int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return def
	}
	return n
}

func mustCwd() string {
	wd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return wd
}
