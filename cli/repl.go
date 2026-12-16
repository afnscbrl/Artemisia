package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/afnscbrl/Norma/harness"
	"github.com/afnscbrl/Norma/llm"
	"github.com/afnscbrl/Norma/permission"
	"github.com/afnscbrl/Norma/tool"
)

// ui owns the terminal input stream. The REPL and the permission prompts share
// one buffered reader so the two never steal bytes from each other.
type ui struct {
	in           *bufio.Reader
	out          io.Writer
	auto         atomic.Bool
	showThinking bool

	alwaysMu sync.Mutex
	always   map[string]bool

	turnMu     sync.Mutex
	turnCancel context.CancelFunc
}

func newUI(showThinking bool) *ui {
	return &ui{
		in:           bufio.NewReader(os.Stdin),
		out:          os.Stdout,
		showThinking: showThinking,
		always:       map[string]bool{},
	}
}

func (u *ui) readLine(prompt string) (string, bool) {
	fmt.Fprint(u.out, prompt)
	line, err := u.in.ReadString('\n')
	if err != nil && line == "" {
		return "", false
	}
	return strings.TrimRight(line, "\r\n"), true
}

// interrupt cancels the running turn, or exits when the REPL is idle.
func (u *ui) interrupt() {
	u.turnMu.Lock()
	cancel := u.turnCancel
	u.turnMu.Unlock()
	if cancel != nil {
		cancel()
		fmt.Fprintln(u.out, "\n[interrupted]")
		return
	}
	fmt.Fprintln(u.out, "\n[bye]")
	os.Exit(0)
}

func (u *ui) beginTurn(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	u.turnMu.Lock()
	u.turnCancel = cancel
	u.turnMu.Unlock()
	return ctx, func() {
		cancel()
		u.turnMu.Lock()
		u.turnCancel = nil
		u.turnMu.Unlock()
	}
}

// askPermission is the interactive approval callback for mutating tool calls.
func (u *ui) askPermission(_ context.Context, name string, input json.RawMessage, _ permission.Context) permission.Decision {
	if u.auto.Load() {
		return permission.Allowed()
	}
	u.alwaysMu.Lock()
	always := u.always[name]
	u.alwaysMu.Unlock()
	if always {
		return permission.Allowed()
	}
	fmt.Fprintf(u.out, "\n\033[33mAllow %s %s\033[0m\n  [y] once  [a] always for %s  [N] deny: ", name, summarize(input, 220), name)
	line, ok := u.readLine("")
	if !ok {
		return permission.Denied("no input; denied")
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return permission.Allowed()
	case "a", "always":
		u.alwaysMu.Lock()
		u.always[name] = true
		u.alwaysMu.Unlock()
		return permission.Allowed()
	default:
		return permission.Denied("denied by operator")
	}
}

// approveGuardrail handles an Ask decision from the guardrail policy: installs,
// dangerous actions and third-party downloads need an explicit human yes.
func (u *ui) approveGuardrail(_ context.Context, category, reason string) bool {
	if category == "" {
		return false
	}
	line, ok := u.readLine(fmt.Sprintf("\n\033[31mGUARDRAIL (%s): %s\033[0m\nAllow? [y/N] ", category, reason))
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	default:
		return false
	}
}

// askQuestion renders a structured multiple-choice question mid-run.
func (u *ui) askQuestion(_ context.Context, q tool.Question) tool.Answer {
	fmt.Fprintf(u.out, "\n\033[36m%s\033[0m\n", q.Question)
	for i, o := range q.Options {
		desc := ""
		if o.Description != "" {
			desc = " — " + o.Description
		}
		fmt.Fprintf(u.out, "  %d) %s%s\n", i+1, o.Label, desc)
	}
	prompt := "Choose 1 option"
	if q.MultiSelect {
		prompt = "Choose one or more (comma-separated)"
	}
	line, ok := u.readLine("\033[33m" + prompt + ": \033[0m")
	if !ok {
		return tool.Answer{}
	}
	var selected []string
	for _, part := range strings.Split(line, ",") {
		part = strings.TrimSpace(part)
		if n, err := strconv.Atoi(part); err == nil && n >= 1 && n <= len(q.Options) {
			selected = append(selected, q.Options[n-1].Label)
		} else if part != "" {
			selected = append(selected, part)
		}
	}
	return tool.Answer{Selected: selected}
}

// runTurn streams one prompt through the session and renders its events.
func (u *ui) runTurn(ctx context.Context, h *app, input string) {
	if strings.TrimSpace(h.cfg.Model) == "" {
		fmt.Fprintln(u.out, "\033[31mno model selected: use /models to choose one from a connected provider\033[0m")
		return
	}
	turnCtx, done := u.beginTurn(ctx)
	defer done()

	if h.rsi != nil {
		h.rsi.BeginTurn(input)
	}
	for ev, err := range h.sess.Prompt(turnCtx, input) {
		if err != nil {
			fmt.Fprintf(u.out, "\n\033[31m[error] %v\033[0m\n", err)
			return
		}
		switch ev.Kind {
		case harness.KindText:
			fmt.Fprint(u.out, ev.Text)
		case harness.KindThinking:
			if u.showThinking {
				fmt.Fprintf(u.out, "\033[2m%s\033[0m", ev.Text)
			}
		case harness.KindToolUse:
			fmt.Fprintf(u.out, "\n\033[2m· %s %s\033[0m\n", ev.ToolUse.Name, summarize(ev.ToolUse.Input, 300))
		case harness.KindToolResult:
			u.printToolResult(ev.ToolResult)
		case harness.KindProgress:
			if strings.TrimSpace(ev.Text) != "" {
				fmt.Fprintf(u.out, "\033[2m  … %s\033[0m\n", strings.TrimSpace(ev.Text))
			}
		case harness.KindResult:
			fmt.Fprintln(u.out)
			if ev.Terminal != nil && ev.Terminal.Err != nil {
				fmt.Fprintf(u.out, "\033[31m[stopped: %s] %v\033[0m\n", ev.Terminal.Reason, ev.Terminal.Err)
			}
		}
	}
	if h.rsi != nil {
		for _, l := range h.rsi.MaybeAdopt() {
			fmt.Fprintf(u.out, "\n\033[35m[rsi] adopted caution lesson after %d dead-end repeats: %s\033[0m\n", l.Support, l.Cue)
		}
	}
	u.printUsage(h.sess.Usage())
}

func (u *ui) printToolResult(block *llm.ContentBlock) {
	if block == nil {
		return
	}
	text := flattenBlock(block)
	if block.IsError {
		fmt.Fprintf(u.out, "\033[31m  ↳ error: %s\033[0m\n", firstLines(text, 12))
		return
	}
	if strings.TrimSpace(text) == "" {
		fmt.Fprintln(u.out, "\033[2m  ↳ ok\033[0m")
		return
	}
	fmt.Fprintf(u.out, "\033[2m  ↳ %s\033[0m\n", firstLines(text, 6))
}

func (u *ui) printUsage(usage llm.Usage) {
	if usage.InputTokens == 0 && usage.OutputTokens == 0 {
		return
	}
	fmt.Fprintf(u.out, "\033[2m[tokens in=%d out=%d cache_read=%d cache_write=%d]\033[0m\n",
		usage.InputTokens, usage.OutputTokens, usage.CacheReadTokens, usage.CacheWriteTokens)
}

func flattenBlock(b *llm.ContentBlock) string {
	if b == nil {
		return ""
	}
	if b.Type == llm.BlockText {
		return b.Text
	}
	var sb strings.Builder
	for _, c := range b.Content {
		if c.Type == llm.BlockText {
			sb.WriteString(c.Text)
		}
	}
	return sb.String()
}

// loop is the interactive REPL.
func (u *ui) loop(ctx context.Context, h *app) error {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)
	go func() {
		for range sigCh {
			u.interrupt()
		}
	}()

	u.help()
	if strings.TrimSpace(h.cfg.Model) == "" {
		fmt.Fprintln(u.out, "\033[33mno model selected: use /models to choose one from a connected provider\033[0m")
	}
	for {
		line, ok := u.readLine("\n\033[1m›\033[0m ")
		if !ok {
			fmt.Fprintln(u.out)
			return nil
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "/") {
			switch {
			case line == "/exit", line == "/quit":
				return nil
			case line == "/help", line == "/?":
				u.help()
			case line == "/new":
				next, err := newHarness(h.cfg, "", "", u.callbacks())
				if err != nil {
					fmt.Fprintf(u.out, "\033[31m%v\033[0m\n", err)
					continue
				}
				_ = h.Close()
				h = next
				fmt.Fprintf(u.out, "New session %s\n", h.sessionID)
			case line == "/session":
				fmt.Fprintf(u.out, "%s\n  transcript: %s\n  findings:   %s\n", h.sessionID, filepath.Join(h.cfg.SessionsDir, h.sessionID+".jsonl"), h.findings.path)
			case line == "/sessions":
				u.listSessions(h.cfg.SessionsDir)
			case strings.HasPrefix(line, "/resume "):
				id := strings.TrimSpace(strings.TrimPrefix(line, "/resume "))
				next, err := newHarness(h.cfg, "", id, u.callbacks())
				if err != nil {
					fmt.Fprintf(u.out, "\033[31m%v\033[0m\n", err)
					continue
				}
				_ = h.Close()
				h = next
				fmt.Fprintf(u.out, "Resumed session %s\n", h.sessionID)
			case line == "/findings":
				u.printFindings(h)
			case line == "/yes":
				v := !u.auto.Load()
				u.auto.Store(v)
				fmt.Fprintf(u.out, "auto-approve: %v\n", v)
			case line == "/thinking":
				u.showThinking = !u.showThinking
				fmt.Fprintf(u.out, "show thinking: %v\n", u.showThinking)
			case line == "/auto" || strings.HasPrefix(line, "/auto "):
				goal := strings.TrimSpace(strings.TrimPrefix(line, "/auto"))
				if _, err := u.runAuto(ctx, h, goal, true, false); err != nil {
					fmt.Fprintf(u.out, "\033[31m%v\033[0m\n", err)
				}
			case line == "/auto-input" || strings.HasPrefix(line, "/auto-input "):
				goal := strings.TrimSpace(strings.TrimPrefix(line, "/auto-input"))
				if goal == "" {
					goal = "Map every direct and indirect input, trace each source-to-sink flow, and test only vulnerabilities reachable from those flows."
				}
				if _, err := u.runAuto(ctx, h, goal, true, true); err != nil {
					fmt.Fprintf(u.out, "\033[31m%v\033[0m\n", err)
				}
			case line == "/policy":
				u.policyCommand(h)
			case line == "/rsi" || strings.HasPrefix(line, "/rsi "):
				u.rsiCommand(h, strings.TrimSpace(strings.TrimPrefix(line, "/rsi")))
			case line == "/skills" || strings.HasPrefix(line, "/skills "):
				u.skillsCommand(h, strings.TrimSpace(strings.TrimPrefix(line, "/skills")))
			case line == "/models" || strings.HasPrefix(line, "/models "):
				arg := strings.TrimSpace(strings.TrimPrefix(line, "/models"))
				choices, warnings, err := h.ListModelChoices(ctx)
				if err != nil {
					fmt.Fprintf(u.out, "\033[31mmodels: %v\033[0m\n", err)
					continue
				}
				for _, w := range warnings {
					fmt.Fprintf(u.out, "\033[33mmodels: %s\033[0m\n", w)
				}
				if n, convErr := strconv.Atoi(arg); convErr == nil {
					if n < 1 || n > len(choices) {
						fmt.Fprintf(u.out, "models: choose 1..%d\n", len(choices))
						continue
					}
					choice := choices[n-1]
					if err := h.SelectModelChoice(choice); err != nil {
						fmt.Fprintf(u.out, "\033[31mmodel: %v\033[0m\n", err)
						continue
					}
					fmt.Fprintf(u.out, "model -> %s (%s)\n", h.cfg.Model, providerLabel(h.cfg))
					continue
				}
				fmt.Fprintln(u.out, "models (use /models <n> to select):")
				shown := 0
				for i, c := range choices {
					if arg != "" && len(filterModelChoices([]ModelChoice{c}, arg)) == 0 {
						continue
					}
					label := c.Model
					if c.Name != "" && c.Name != c.Model {
						label += "  " + c.Name
					}
					if modelChoiceIsCurrent(c, h.cfg) {
						label += "  (current)"
					}
					fmt.Fprintf(u.out, "  %3d  %-10s %-10s %s\n", i+1, targetDisplayName(c.Profile), c.Provider, label)
					shown++
				}
				if shown == 0 {
					fmt.Fprintln(u.out, "models: no matches")
				}
			case line == "/model" || strings.HasPrefix(line, "/model "):
				arg := strings.TrimSpace(strings.TrimPrefix(line, "/model"))
				if arg == "" {
					fmt.Fprintf(u.out, "provider=%s model=%s base_url=%s\n", h.cfg.Provider, h.cfg.Model, h.cfg.BaseURL)
				} else if err := h.SetModel(arg); err != nil {
					fmt.Fprintf(u.out, "\033[31mmodel: %v\033[0m\n", err)
				} else {
					fmt.Fprintf(u.out, "model -> %s\n", h.cfg.Model)
				}
			case line == "/provider" || strings.HasPrefix(line, "/provider "):
				arg := strings.TrimSpace(strings.TrimPrefix(line, "/provider"))
				if arg == "" {
					profiles := h.ProviderProfiles()
					fmt.Fprintln(u.out, "providers (use /provider <name>):")
					for _, name := range h.ProviderProfileNames() {
						p := profiles[name]
						fmt.Fprintf(u.out, "  %-12s %s/%s %s\n", name, p.Provider, p.Model, p.BaseURL)
					}
					fmt.Fprintf(u.out, "current: provider=%s model=%s\n", h.cfg.Provider, h.cfg.Model)
				} else if err := h.SetProviderProfile(arg); err != nil {
					fmt.Fprintf(u.out, "\033[31mprovider: %v\033[0m\n", err)
				} else {
					fmt.Fprintf(u.out, "provider -> %s/%s\n", h.cfg.Provider, h.cfg.Model)
				}
			default:
				fmt.Fprintf(u.out, "Unknown command %q. Try /help.\n", line)
			}
			continue
		}
		u.runTurn(ctx, h, line)
	}
}

func (u *ui) callbacks() callbacks {
	return callbacks{canUse: u.askPermission, ask: u.askQuestion, approve: u.approveGuardrail}
}

func (u *ui) help() {
	fmt.Fprint(u.out, `Artemisia harness — authorized web/mobile AppSec (whitebox + greybox)

Commands:
  /help              show this help
  /session           show session id and artifact paths
  /sessions          list saved sessions
  /resume <id>       resume a saved session
  /new               start a fresh session
  /findings          list findings recorded in this session
  /auto <goal>       run the planner/worker loop autonomously until done
  /auto-input [goal] input-focused run: map/trace/test every direct and indirect input
  /policy            show the enforced guardrails (scope, sandbox, egress)
  /rsi               show RSI mode/scope/lessons (also: /rsi mode auto|inject|shadow|off, /rsi adopt <id>, /rsi retire <id>)
  /skills            list skills and blocked state
  /skills block all | block <name> | unblock all | unblock <name>
  /yes               toggle auto-approve of mutating tool calls
  /thinking          toggle display of model reasoning
  /models [n|text]   list or choose models from connected providers
  /model [id]        show or switch the model (keeps the current access)
  /provider [name]   list or switch access profiles (opencode, codex, ...)
  /exit, /quit       leave

Everything else is sent to the agent. Include the authorized scope in your
first message. Ctrl-C interrupts the running turn; Ctrl-D exits.
`)
}

func (u *ui) listSessions(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		fmt.Fprintf(u.out, "No sessions yet (%v)\n", err)
		return
	}
	type item struct {
		id   string
		when time.Time
	}
	var items []item
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		items = append(items, item{id: strings.TrimSuffix(e.Name(), ".jsonl"), when: info.ModTime()})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].when.After(items[j].when) })
	if len(items) == 0 {
		fmt.Fprintln(u.out, "No sessions yet.")
		return
	}
	for _, it := range items {
		fmt.Fprintf(u.out, "  %-24s %s\n", it.id, it.when.Format("2006-01-02 15:04"))
	}
}

func (u *ui) printFindings(h *app) {
	items, err := h.findings.list("")
	if err != nil {
		fmt.Fprintf(u.out, "findings: %v\n", err)
		return
	}
	if len(items) == 0 {
		fmt.Fprintln(u.out, "No findings recorded yet.")
		return
	}
	for _, f := range items {
		fmt.Fprintf(u.out, "  [%-8s %-14s] %-36s %-28s %s\n", strings.ToUpper(f.Severity), f.Status, truncate(f.Title, 36), truncate(findingLocation(f), 28), f.Endpoint)
	}
	fmt.Fprintf(u.out, "\n%d finding(s) in %s\n", len(items), h.findings.path)
	if h.findings.reportDir != "" {
		fmt.Fprintf(u.out, "Markdown reports: %s\n", h.findings.reportDir)
	}
}

func (u *ui) rsiCommand(h *app, args string) {
	if h.rsi == nil {
		fmt.Fprintln(u.out, "RSI is disabled.")
		return
	}
	fields := strings.Fields(args)
	if len(fields) == 0 {
		fmt.Fprintf(u.out, "mode=%s scope=%s adopted_this_session=%d\n", h.rsi.Mode(), h.rsi.Scope(), h.rsi.Adopted())
		if p := h.rsi.StorePath(); p != "" {
			fmt.Fprintf(u.out, "store=%s\n", p)
		}
		lessons := h.rsi.All()
		if len(lessons) == 0 {
			fmt.Fprintln(u.out, "No lessons recorded for this workspace yet.")
			return
		}
		for _, l := range lessons {
			fmt.Fprintf(u.out, "  %-18s %-9s %2d  %s\n", l.ID, l.Status, l.Support, truncate(l.Cue, 50))
		}
		return
	}
	switch fields[0] {
	case "mode":
		if len(fields) < 2 {
			fmt.Fprintln(u.out, "usage: /rsi mode auto|inject|shadow|off")
			return
		}
		h.rsi.SetMode(fields[1])
		fmt.Fprintf(u.out, "rsi mode: %s\n", h.rsi.Mode())
	case "adopt", "retire":
		if len(fields) < 2 {
			fmt.Fprintf(u.out, "usage: /rsi %s <lesson-id>\n", fields[0])
			return
		}
		var err error
		if fields[0] == "adopt" {
			err = h.rsi.Adopt(fields[1])
		} else {
			err = h.rsi.Retire(fields[1])
		}
		if err != nil {
			fmt.Fprintf(u.out, "\033[31m%v\033[0m\n", err)
			return
		}
		fmt.Fprintf(u.out, "lesson %s: %sed\n", fields[1], fields[0])
	case "list":
		u.rsiCommand(h, "")
	default:
		fmt.Fprintln(u.out, "usage: /rsi [mode auto|inject|shadow|off | adopt <id> | retire <id> | list]")
	}
}

func (u *ui) skillsCommand(h *app, args string) {
	if h == nil || h.skillHub == nil {
		fmt.Fprintln(u.out, "Skills unavailable.")
		return
	}
	hub := h.skillHub
	fields := strings.Fields(args)
	if len(fields) == 0 {
		all := hub.List()
		blocked := 0
		for _, s := range all {
			if hub.Blocked(s.Name) {
				blocked++
			}
		}
		fmt.Fprintf(u.out, "skills: %d loaded, %d blocked", len(all), blocked)
		if hub.BlockAllActive() {
			fmt.Fprint(u.out, " (ALL BLOCKED)")
		}
		fmt.Fprintln(u.out)
		for _, s := range all {
			state := "available"
			if hub.Blocked(s.Name) {
				state = "blocked"
			}
			fmt.Fprintf(u.out, "  %-28s %s\n", truncate(s.Name, 28), state)
		}
		return
	}
	action := strings.ToLower(fields[0])
	if action != "block" && action != "unblock" {
		fmt.Fprintln(u.out, "usage: /skills [block|unblock <name|all>]")
		return
	}
	if len(fields) < 2 {
		fmt.Fprintf(u.out, "usage: /skills %s <name|all>\n", action)
		return
	}
	target := fields[1]
	if target == "all" {
		if action == "block" {
			hub.BlockAll()
			fmt.Fprintln(u.out, "all skills blocked for this session")
		} else {
			hub.UnblockAll()
			fmt.Fprintln(u.out, "all skills unblocked for this session")
		}
		return
	}
	if action == "block" {
		hub.Block(target)
		fmt.Fprintf(u.out, "skill blocked: %s\n", target)
		return
	}
	if hub.BlockAllActive() {
		fmt.Fprintln(u.out, "all skills are blocked; use /skills unblock all first")
		return
	}
	hub.Unblock(target)
	fmt.Fprintf(u.out, "skill unblocked: %s\n", target)
}

func (u *ui) policyCommand(h *app) {
	if h.policy == nil {
		fmt.Fprintln(u.out, "Guardrails unavailable.")
		return
	}
	fmt.Fprintf(u.out, "sandbox=%s noise=%s offline=%v\n", h.sandbox.SandboxInfo(), h.cfg.Noise, h.policy.OfflineMode())
	fmt.Fprintf(u.out, "proxy=%s", h.policy.ProxyURL)
	if h.proxy != nil {
		fmt.Fprintf(u.out, " upstream=%s", orNone(h.proxy.Upstream()))
	}
	fmt.Fprintln(u.out)
	fmt.Fprintf(u.out, "scope=%v allow_egress=%v all_egress=%v\n", h.cfg.Scope, h.cfg.AllowEgress, h.policy.AllEgressAllowed())
	fmt.Fprintf(u.out, "allow_secrets=%v allow_install=%v allow_host_control=%v allow_raw_network=%v allow_inline_code=%v\n",
		h.policy.SecretsAllowed(), h.policy.InstallAllowed(),
		h.policy.HostControlAllowed(), h.policy.RawNetworkAllowed(), h.policy.InlineCodeAllowed())
	fmt.Fprintf(u.out, "writable=%v\n", h.policy.WritableRoots())
}

func summarize(input json.RawMessage, max int) string {
	s := strings.Join(strings.Fields(string(input)), " ")
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func firstLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = append(lines[:n], fmt.Sprintf("… (%d more lines)", len(lines)-n))
	}
	out := strings.Join(lines, "\n  ")
	if len(out) > 1200 {
		out = out[:1200] + "…"
	}
	return out
}
