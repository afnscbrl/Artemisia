package cli

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/afnscbrl/Artemisia/guardrails"
	"github.com/afnscbrl/Norma/permission"
	"github.com/afnscbrl/Norma/tool"
)

// ScanResult is one normalized external-scanner candidate. Scanners are
// deterministic lead generators, not findings: the agent verifies each one and
// records only what passes the finding gates.
type ScanResult struct {
	ID        string `json:"id"`
	CreatedAt string `json:"created_at"`
	Scanner   string `json:"scanner"`
	RuleID    string `json:"rule_id,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Title     string `json:"title"`
	Severity  string `json:"severity,omitempty"`
	Target    string `json:"target,omitempty"`
	Method    string `json:"method,omitempty"`
	URL       string `json:"url,omitempty"`
	Parameter string `json:"parameter,omitempty"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	CWE       string `json:"cwe,omitempty"`
	Evidence  string `json:"evidence,omitempty"`
	DedupKey  string `json:"dedup_key"`
}

type scanStore struct {
	path string
	mu   sync.Mutex
}

func newScanStore(sessionDir string) *scanStore {
	return &scanStore{path: filepath.Join(sessionDir, "scanner-results.jsonl")}
}

func (s *scanStore) list() ([]ScanResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []ScanResult
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r ScanResult
		if err := json.Unmarshal([]byte(line), &r); err == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *scanStore) addAll(results []ScanResult) ([]ScanResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	existing := map[string]bool{}
	if b, err := os.ReadFile(s.path); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			var r ScanResult
			if json.Unmarshal([]byte(line), &r) == nil && r.DedupKey != "" {
				existing[r.DedupKey] = true
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	now := time.Now().UTC().Format(time.RFC3339)
	var added []ScanResult
	for i := range results {
		r := &results[i]
		if r.DedupKey == "" {
			r.DedupKey = scanDedupKey(*r)
		}
		if existing[r.DedupKey] {
			continue
		}
		existing[r.DedupKey] = true
		if r.ID == "" {
			sum := sha256.Sum256([]byte(r.DedupKey))
			r.ID = "s-" + hex.EncodeToString(sum[:6])
		}
		if r.CreatedAt == "" {
			r.CreatedAt = now
		}
		line, _ := json.Marshal(r)
		if _, err := f.Write(append(line, '\n')); err != nil {
			return added, err
		}
		added = append(added, *r)
	}
	return added, nil
}

func scanDedupKey(r ScanResult) string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		strings.ToLower(r.Scanner), strings.ToLower(r.RuleID), strings.ToLower(r.Title),
		r.Target, r.Method, r.URL, r.Parameter, r.File, strconv.Itoa(r.Line),
	}, "\x00")))
	return hex.EncodeToString(h[:])
}

func newScannerTools(scanners []string, sessionDir string, policy *guardrails.Policy) []tool.CoreTool {
	var enabled []string
	for _, s := range scanners {
		s = strings.ToLower(strings.TrimSpace(s))
		switch s {
		case "nuclei", "ffuf", "sqlmap", "semgrep", "gitleaks":
			enabled = append(enabled, s)
		}
	}
	if len(enabled) == 0 {
		return nil
	}
	store := newScanStore(sessionDir)
	return []tool.CoreTool{
		newRunScannerTool(enabled, store, sessionDir, policy),
		newImportScanTool(store, policy),
		newListScanResultsTool(store),
	}
}

type scannerInput struct {
	Scanner        string   `json:"scanner"`
	URL            string   `json:"url"`
	Path           string   `json:"path"`
	Wordlist       string   `json:"wordlist"`
	Config         string   `json:"config"`
	Args           []string `json:"args"`
	Level          int      `json:"level"`
	Risk           int      `json:"risk"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

func newRunScannerTool(enabled []string, store *scanStore, sessionDir string, policy *guardrails.Policy) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "RunScanner",
		Description: "Runs an enabled deterministic scanner (nuclei, ffuf, sqlmap, semgrep, gitleaks) as a lead generator. Results are normalized, deduplicated and stored as candidates; they are not findings until you verify them. Enabled with --scanners.",
		Prompt:      "Provide scanner and the relevant target: url for nuclei/ffuf/sqlmap (ffuf needs a FUZZ placeholder), path+config for semgrep, path for gitleaks. Keep args to scanner options that do not override scope/proxy/targets. Review candidates with ListScanResults, then verify and RecordFinding only what passes the finding gates.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"scanner":         map[string]any{"type": "string", "enum": enabled},
				"url":             map[string]any{"type": "string"},
				"path":            map[string]any{"type": "string"},
				"wordlist":        map[string]any{"type": "string"},
				"config":          map[string]any{"type": "string"},
				"args":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"level":           map[string]any{"type": "integer"},
				"risk":            map[string]any{"type": "integer"},
				"timeout_seconds": map[string]any{"type": "integer"},
			},
			"required": []any{"scanner"},
		},
		ReadOnly:   func(json.RawMessage) bool { return false },
		Concurrent: func(json.RawMessage) bool { return false },
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in scannerInput
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			scanner := strings.ToLower(strings.TrimSpace(in.Scanner))
			allowed := false
			for _, s := range enabled {
				if s == scanner {
					allowed = true
				}
			}
			if !allowed {
				return tool.Errorf(fmt.Sprintf("scanner %q is not enabled (use --scanners)", in.Scanner)), nil
			}
			bin, err := exec.LookPath(scanner)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("%s not found on PATH; install it in the container/host or use another scanner", scanner)), nil
			}
			args, tmpOut, cleanup, err := scannerCommand(ctx, scanner, in, policy)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			defer cleanup()
			if tmpOut != "" {
				defer os.Remove(tmpOut)
			}
			timeout := time.Duration(in.TimeoutSeconds) * time.Second
			if timeout <= 0 {
				timeout = 10 * time.Minute
			}
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			cmd := exec.CommandContext(cctx, bin, args...)
			cmd.Env = os.Environ()
			if policy != nil && policy.ProxyURL != "" {
				cmd.Env = append(cmd.Env,
					"HTTP_PROXY="+policy.ProxyURL,
					"HTTPS_PROXY="+policy.ProxyURL,
					"ALL_PROXY="+policy.ProxyURL,
					"NO_PROXY=127.0.0.1,localhost,::1",
				)
			}
			outBytes, runErr := cmd.CombinedOutput()
			rawOut := truncate(string(outBytes), 4<<20)
			saved := ""
			scanDir := filepath.Join(sessionDir, "scans")
			if err := os.MkdirAll(scanDir, 0o700); err == nil {
				saved = filepath.Join(scanDir, fmt.Sprintf("%d-%s.log", time.Now().UnixNano(), scanner))
				_ = os.WriteFile(saved, []byte(fmt.Sprintf(">>> %s %s\n\n%s", scanner, strings.Join(args, " "), rawOut)), 0o600)
			}
			results, parseErr := parseScannerOutput(scanner, tmpOut, outBytes)
			if runErr != nil && len(results) == 0 {
				return tool.Errorf(fmt.Sprintf("%s failed: %v\n%s\n<evidence: %s>", scanner, runErr, truncate(rawOut, 6000), saved)), nil
			}
			target := strings.TrimSpace(in.URL)
			if target == "" {
				target = strings.TrimSpace(in.Path)
			}
			for i := range results {
				if results[i].Target == "" {
					results[i].Target = target
				}
			}
			added, err := store.addAll(results)
			if err != nil {
				return tool.Errorf("store scan results: " + err.Error()), nil
			}
			summary := map[string]any{
				"scanner": scanner, "candidates": len(results), "new": len(added),
				"evidence": saved, "raw_truncated": truncate(rawOut, 4000),
			}
			if parseErr != nil {
				summary["parse_warning"] = parseErr.Error()
			}
			if runErr != nil {
				summary["run_error"] = runErr.Error()
			}
			b, _ := json.MarshalIndent(summary, "", "  ")
			return tool.Text(string(b)), nil
		},
	})
}

func scannerCommand(ctx context.Context, scanner string, in scannerInput, policy *guardrails.Policy) ([]string, string, func(), error) {
	var args []string
	var outPath string
	var cleanup = func() {}
	checkURL := func(raw string) error {
		if policy == nil {
			return nil
		}
		if d := policy.CheckURL(raw); d.Action != guardrails.ActionAllow {
			return fmt.Errorf("%s", "guardrail denied: "+d.Reason)
		}
		if d := policy.CheckTargetPayload(ctx, raw, nil, ""); d.Action != guardrails.ActionAllow {
			return fmt.Errorf("%s", "guardrail denied: "+d.Reason)
		}
		return nil
	}
	checkPath := func(p string) error {
		if policy == nil {
			return nil
		}
		if d := policy.CheckPath(scanner, p, false); d.Action != guardrails.ActionAllow {
			return fmt.Errorf("%s", "guardrail denied: "+d.Reason)
		}
		return nil
	}
	switch scanner {
	case "nuclei":
		if strings.TrimSpace(in.URL) == "" {
			return nil, "", cleanup, fmt.Errorf("url is required for nuclei")
		}
		if err := checkURL(in.URL); err != nil {
			return nil, "", cleanup, err
		}
		args = []string{"-jsonl", "-silent", "-no-color", "-target", in.URL}
		if err := appendSafeArgs(ctx, policy, &args, scanner, in.Args); err != nil {
			return nil, "", cleanup, err
		}
	case "ffuf":
		if strings.TrimSpace(in.URL) == "" || !strings.Contains(in.URL, "FUZZ") {
			return nil, "", cleanup, fmt.Errorf("url must contain the FUZZ placeholder")
		}
		if err := checkURL(strings.ReplaceAll(in.URL, "FUZZ", "probe")); err != nil {
			return nil, "", cleanup, err
		}
		if strings.TrimSpace(in.Wordlist) == "" {
			return nil, "", cleanup, fmt.Errorf("wordlist is required for ffuf")
		}
		if err := checkPath(in.Wordlist); err != nil {
			return nil, "", cleanup, err
		}
		tmp, err := os.CreateTemp("", "artemisia-ffuf-*.json")
		if err != nil {
			return nil, "", cleanup, err
		}
		outPath = tmp.Name()
		_ = tmp.Close()
		cleanup = func() { _ = os.Remove(outPath) }
		args = []string{"-u", in.URL, "-w", in.Wordlist, "-of", "json", "-o", outPath, "-noninteractive", "-s"}
		if err := appendSafeArgs(ctx, policy, &args, scanner, in.Args); err != nil {
			return nil, "", cleanup, err
		}
	case "sqlmap":
		if strings.TrimSpace(in.URL) == "" {
			return nil, "", cleanup, fmt.Errorf("url is required for sqlmap")
		}
		if err := checkURL(in.URL); err != nil {
			return nil, "", cleanup, err
		}
		level := 1
		if in.Level > 0 && in.Level <= 3 {
			level = in.Level
		}
		risk := 1
		if in.Risk > 0 && in.Risk <= 2 {
			risk = in.Risk
		}
		dir, err := os.MkdirTemp("", "artemisia-sqlmap-*")
		if err != nil {
			return nil, "", cleanup, err
		}
		cleanup = func() { _ = os.RemoveAll(dir) }
		args = []string{"-u", in.URL, "--batch", "--output-dir", dir, "--level", strconv.Itoa(level), "--risk", strconv.Itoa(risk)}
		if err := appendSafeArgs(ctx, policy, &args, scanner, in.Args); err != nil {
			return nil, "", cleanup, err
		}
	case "semgrep":
		if strings.TrimSpace(in.Path) == "" || strings.TrimSpace(in.Config) == "" {
			return nil, "", cleanup, fmt.Errorf("path and config are required for semgrep (config may be a local rules path)")
		}
		if err := checkPath(in.Path); err != nil {
			return nil, "", cleanup, err
		}
		if strings.HasPrefix(in.Config, ".") || strings.HasPrefix(in.Config, "/") {
			if err := checkPath(in.Config); err != nil {
				return nil, "", cleanup, err
			}
		} else if _, statErr := os.Stat(in.Config); statErr == nil {
			if err := checkPath(in.Config); err != nil {
				return nil, "", cleanup, err
			}
		}
		args = []string{"--json", "--quiet", "--config", in.Config, in.Path}
	case "gitleaks":
		if strings.TrimSpace(in.Path) == "" {
			return nil, "", cleanup, fmt.Errorf("path is required for gitleaks")
		}
		if err := checkPath(in.Path); err != nil {
			return nil, "", cleanup, err
		}
		tmp, err := os.CreateTemp("", "artemisia-gitleaks-*.json")
		if err != nil {
			return nil, "", cleanup, err
		}
		outPath = tmp.Name()
		_ = tmp.Close()
		cleanup = func() { _ = os.Remove(outPath) }
		args = []string{"detect", "--source", in.Path, "--report-format", "json", "--report-path", outPath, "--no-banner", "--redact"}
	default:
		return nil, "", cleanup, fmt.Errorf("unsupported scanner %q", scanner)
	}
	return args, outPath, cleanup, nil
}

// appendSafeArgs allows scanner tuning but blocks options that would override
// the target, proxy, output or scope enforcement.
func appendSafeArgs(ctx context.Context, policy *guardrails.Policy, args *[]string, scanner string, extra []string) error {
	allowed := map[string]bool{}
	switch scanner {
	case "nuclei":
		for _, f := range []string{"-severity", "-tags", "-timeout", "-rate-limit", "-concurrency", "-header", "-retries"} {
			allowed[f] = true
		}
	case "ffuf":
		for _, f := range []string{"-mc", "-fc", "-fs", "-fw", "-fl", "-t", "-rate", "-H", "-X", "-d", "-e"} {
			allowed[f] = true
		}
	case "sqlmap":
		for _, f := range []string{"--technique", "--dbms", "--cookie", "--header", "--data", "--method", "--random-agent"} {
			allowed[f] = true
		}
	}
	for i := 0; i < len(extra); i++ {
		a := extra[i]
		if strings.Contains(a, "://") || strings.ContainsAny(a, ";&|`\n") {
			return fmt.Errorf("scanner arg %q is not allowed (targets are set explicitly)", a)
		}
		flag := a
		if idx := strings.IndexByte(a, '='); idx > 0 {
			flag = a[:idx]
		}
		if !strings.HasPrefix(flag, "-") || !allowed[flag] {
			return fmt.Errorf("scanner arg %q is not in the allowlist", a)
		}
		if policy != nil {
			if d := policy.CheckTargetPayload(ctx, "http://scanner-arg.invalid/", nil, a); d.Action != guardrails.ActionAllow {
				return fmt.Errorf("guardrail denied scanner arg: %s", d.Reason)
			}
		}
		*args = append(*args, a)
		if !strings.Contains(a, "=") && i+1 < len(extra) {
			nxt := extra[i+1]
			if strings.Contains(nxt, "://") || strings.ContainsAny(nxt, ";&|`\n") {
				return fmt.Errorf("scanner arg value %q is not allowed", nxt)
			}
			*args = append(*args, nxt)
			i++
		}
	}
	return nil
}

func parseScannerOutput(scanner, reportPath string, stdout []byte) ([]ScanResult, error) {
	switch scanner {
	case "nuclei":
		return parseNuclei(stdout)
	case "ffuf", "gitleaks":
		raw, err := os.ReadFile(reportPath)
		if err != nil {
			return nil, err
		}
		if scanner == "ffuf" {
			return parseFFUF(raw)
		}
		return parseGitleaks(raw)
	case "sqlmap":
		return parseSQLMap(string(stdout)), nil
	case "semgrep":
		return parseSemgrep(stdout)
	}
	return nil, nil
}

func parseNuclei(raw []byte) ([]ScanResult, error) {
	var out []ScanResult
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 0, 64*1024), 8<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		info, _ := m["info"].(map[string]any)
		title := str(m["template-id"])
		sev := ""
		if info != nil {
			if v := str(info["name"]); v != "" {
				title = v
			}
			sev = strings.ToLower(str(info["severity"]))
		}
		out = append(out, ScanResult{
			Scanner: "nuclei", RuleID: str(m["template-id"]), Kind: "template",
			Title: title, Severity: sev, Target: str(m["host"]), URL: str(m["matched-at"]),
			Evidence: truncate(line, 4000),
		})
	}
	return out, sc.Err()
}

func parseFFUF(raw []byte) ([]ScanResult, error) {
	var doc struct {
		Results []struct {
			Input    map[string]string `json:"input"`
			URL      string            `json:"url"`
			Status   int               `json:"status"`
			Length   int               `json:"length"`
			Words    int               `json:"words"`
			Lines    int               `json:"lines"`
			Type     string            `json:"content-type"`
			Redirect string            `json:"redirectlocation"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := make([]ScanResult, 0, len(doc.Results))
	for _, r := range doc.Results {
		param := ""
		for k, v := range r.Input {
			param = k + "=" + v
		}
		out = append(out, ScanResult{
			Scanner: "ffuf", Kind: "content-discovery", Title: "ffuf match: " + r.URL,
			Severity: "info", URL: r.URL, Parameter: param,
			Evidence: fmt.Sprintf("status=%d length=%d words=%d lines=%d type=%s redirect=%s", r.Status, r.Length, r.Words, r.Lines, r.Type, r.Redirect),
		})
	}
	return out, nil
}

func parseSQLMap(raw string) []ScanResult {
	var out []ScanResult
	var param, technique string
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "Parameter:") {
			param = strings.TrimSpace(strings.TrimPrefix(t, "Parameter:"))
			technique = ""
		}
		if strings.HasPrefix(t, "Type:") {
			technique = strings.TrimSpace(strings.TrimPrefix(t, "Type:"))
		}
		if strings.HasPrefix(t, "Title:") && param != "" {
			out = append(out, ScanResult{
				Scanner: "sqlmap", Kind: "sql-injection", Title: strings.TrimSpace(strings.TrimPrefix(t, "Title:")),
				Severity: "high", Parameter: param, Evidence: technique,
			})
			param = ""
		}
	}
	return out
}

func parseSemgrep(raw []byte) ([]ScanResult, error) {
	var doc struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			Extra struct {
				Message  string         `json:"message"`
				Severity string         `json:"severity"`
				Metadata map[string]any `json:"metadata"`
			} `json:"extra"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := make([]ScanResult, 0, len(doc.Results))
	for _, r := range doc.Results {
		sev := strings.ToLower(r.Extra.Severity)
		switch sev {
		case "error":
			sev = "high"
		case "warning":
			sev = "medium"
		case "info":
			sev = "low"
		}
		cwe := ""
		if r.Extra.Metadata != nil {
			if v, ok := r.Extra.Metadata["cwe"]; ok {
				cwe = fmt.Sprint(v)
			}
		}
		out = append(out, ScanResult{
			Scanner: "semgrep", RuleID: r.CheckID, Kind: "sast", Title: r.Extra.Message,
			Severity: sev, File: r.Path, Line: r.Start.Line, CWE: cwe,
			Evidence: r.Extra.Message,
		})
	}
	return out, nil
}

func parseGitleaks(raw []byte) ([]ScanResult, error) {
	var doc []struct {
		RuleID      string `json:"RuleID"`
		Description string `json:"Description"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
		Match       string `json:"Match"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := make([]ScanResult, 0, len(doc))
	for _, r := range doc {
		out = append(out, ScanResult{
			Scanner: "gitleaks", RuleID: r.RuleID, Kind: "secret", Title: r.Description,
			Severity: "high", File: r.File, Line: r.StartLine, Evidence: "redacted secret match",
		})
	}
	return out, nil
}

func parseSARIF(raw []byte) ([]ScanResult, error) {
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Name string `json:"name"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []ScanResult
	for _, run := range doc.Runs {
		scanner := strings.ToLower(run.Tool.Driver.Name)
		for _, r := range run.Results {
			sev := strings.ToLower(r.Level)
			if sev == "error" {
				sev = "high"
			} else if sev == "warning" {
				sev = "medium"
			} else if sev == "note" {
				sev = "low"
			}
			file, line := "", 0
			if len(r.Locations) > 0 {
				file = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
				line = r.Locations[0].PhysicalLocation.Region.StartLine
			}
			out = append(out, ScanResult{
				Scanner: scanner, RuleID: r.RuleID, Kind: "sarif", Title: r.Message.Text,
				Severity: sev, File: file, Line: line, Evidence: r.Message.Text,
			})
		}
	}
	return out, nil
}

func newImportScanTool(store *scanStore, policy *guardrails.Policy) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "ImportScan",
		Description: "Imports external scanner output (SARIF 2.1, nuclei JSONL, ffuf JSON, semgrep JSON, gitleaks JSON) into the session's deduplicated candidate store.",
		Prompt:      "Provide path (and optional scanner). Use this to start from an existing CI/AppSec report instead of re-running the scanner. Candidates still need verification before RecordFinding.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":    map[string]any{"type": "string"},
				"scanner": map[string]any{"type": "string"},
			},
			"required": []any{"path"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				Path    string `json:"path"`
				Scanner string `json:"scanner"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			if policy != nil {
				if d := policy.CheckPath("ImportScan", in.Path, false); d.Action != guardrails.ActionAllow {
					return tool.Errorf("guardrail denied: " + d.Reason), nil
				}
			}
			rawBytes, err := os.ReadFile(in.Path)
			if err != nil {
				return tool.Errorf("read scan file: " + err.Error()), nil
			}
			var results []ScanResult
			var perr error
			switch strings.ToLower(strings.TrimSpace(in.Scanner)) {
			case "nuclei":
				results, perr = parseNuclei(rawBytes)
			case "ffuf":
				results, perr = parseFFUF(rawBytes)
			case "semgrep":
				results, perr = parseSemgrep(rawBytes)
			case "gitleaks":
				results, perr = parseGitleaks(rawBytes)
			default:
				results, perr = parseSARIF(rawBytes)
				if perr != nil || len(results) == 0 {
					if r2, e2 := parseNuclei(rawBytes); e2 == nil && len(r2) > 0 {
						results, perr = r2, nil
					}
				}
				if perr != nil || len(results) == 0 {
					if r2, e2 := parseSemgrep(rawBytes); e2 == nil && len(r2) > 0 {
						results, perr = r2, nil
					}
				}
				if perr != nil || len(results) == 0 {
					if r2, e2 := parseFFUF(rawBytes); e2 == nil && len(r2) > 0 {
						results, perr = r2, nil
					}
				}
				if perr != nil || len(results) == 0 {
					if r2, e2 := parseGitleaks(rawBytes); e2 == nil && len(r2) > 0 {
						results, perr = r2, nil
					}
				}
			}
			if perr != nil {
				return tool.Errorf("parse scan file: " + perr.Error()), nil
			}
			added, err := store.addAll(results)
			if err != nil {
				return tool.Errorf("store scan results: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(map[string]any{"candidates": len(results), "new": len(added)}, "", "  ")
			return tool.Text(string(b)), nil
		},
	})
}

func newListScanResultsTool(store *scanStore) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "ListScanResults",
		Description: "Lists normalized, deduplicated scanner candidates stored for this session. These are leads, not verified findings.",
		Prompt:      "Filter by scanner/severity and limit the output. Verify a candidate with the evidence and RecordFinding gates before reporting it.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"scanner":  map[string]any{"type": "string"},
				"severity": map[string]any{"type": "string"},
				"limit":    map[string]any{"type": "integer"},
			},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				Scanner  string `json:"scanner"`
				Severity string `json:"severity"`
				Limit    int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &in)
			items, err := store.list()
			if err != nil {
				return tool.Errorf("read scan results: " + err.Error()), nil
			}
			sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
			var filtered []ScanResult
			for _, r := range items {
				if in.Scanner != "" && !strings.EqualFold(r.Scanner, in.Scanner) {
					continue
				}
				if in.Severity != "" && !strings.EqualFold(r.Severity, in.Severity) {
					continue
				}
				filtered = append(filtered, r)
			}
			if in.Limit <= 0 || in.Limit > 500 {
				in.Limit = 100
			}
			if len(filtered) > in.Limit {
				filtered = filtered[:in.Limit]
			}
			b, _ := json.MarshalIndent(map[string]any{"count": len(filtered), "results": filtered}, "", "  ")
			return tool.Text(string(b)), nil
		},
	})
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
