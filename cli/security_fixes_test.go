package cli

import (
	"context"
	"encoding/json"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/afnscbrl/Artemisia/guardrails"
	"github.com/afnscbrl/Artemisia/rsi"
	"github.com/afnscbrl/Norma/llm"
	"github.com/afnscbrl/Norma/permission"
	"github.com/afnscbrl/Norma/skill"
)

func TestMonitorToolIsNotExposed(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.RSIMode = "off"
	cfg.Sandbox = "off"
	cfg.Permission = "bypass"

	marker := filepath.Join(dir, "monitor-should-not-run.txt")
	cmd := "echo x > " + marker
	input, _ := json.Marshal(map[string]string{"command": cmd})
	prov := &fakeProvider{turns: [][]llm.StreamEvent{
		{
			{Type: llm.SEToolUseStart, ToolID: "mon-1", ToolName: "Monitor"},
			{Type: llm.SEToolInputJSON, Text: string(input)},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			{Type: llm.SEMessageStop},
		},
		{
			{Type: llm.SETextDelta, Text: "done"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			{Type: llm.SEMessageStop},
		},
	}}
	h, err := newHarnessWithProvider(cfg, "monitor-test", false, callbacks{}, prov)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	for _, err := range h.sess.Prompt(context.Background(), "try monitor") {
		if err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("Monitor was available and executed a shell command")
	}
}

func TestReadOnlyReportsStayOutOfTarget(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.RSIMode = "off"
	cfg.Sandbox = "off"
	cfg.Permission = "plan"

	prov := &fakeProvider{turns: [][]llm.StreamEvent{
		{
			{Type: llm.SEToolUseStart, ToolID: "f-1", ToolName: "RecordFinding"},
			{Type: llm.SEToolInputJSON, Text: `{"title":"readonly","severity":"low","description":"x","file":"a.go","line":1,"evidence":"static trace a.go:1","proof_basis":"static","impact":"none beyond the traced path"}`},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			{Type: llm.SEMessageStop},
		},
		{
			{Type: llm.SETextDelta, Text: "done"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			{Type: llm.SEMessageStop},
		},
	}}
	h, err := newHarnessWithProvider(cfg, "readonly-test", false, callbacks{}, prov)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	for _, err := range h.sess.Prompt(context.Background(), "record it") {
		if err != nil {
			t.Fatal(err)
		}
	}
	items, err := h.findings.list("")
	if err != nil || len(items) != 1 {
		t.Fatalf("findings=%d err=%v", len(items), err)
	}
	report := h.findings.reportPathFor(items[0])
	if !strings.HasPrefix(report, h.dir+string(filepath.Separator)) {
		t.Fatalf("report escaped the session dir: %s", report)
	}
	if strings.HasPrefix(report, filepath.Join(dir, "artemisia")) {
		t.Fatalf("read-only report was written inside the target tree: %s", report)
	}
	if _, err := os.Stat(filepath.Join(dir, "artemisia")); !os.IsNotExist(err) {
		t.Fatalf("read-only run created the artifacts folder in the target tree: %v", err)
	}
	if info, err := os.Stat(report); err != nil {
		t.Fatalf("report missing: %v", err)
	} else if info.Mode().Perm() != 0o600 {
		t.Fatalf("report mode=%o, want 600", info.Mode().Perm())
	}
}

func TestHTTPRequestRedirectWithoutFollow(t *testing.T) {
	base := t.TempDir()
	p, err := guardrails.NewPolicy(guardrails.Config{
		WorkDir:    base,
		SessionDir: filepath.Join(base, "sess"),
		HarnessDir: filepath.Join(base, "harness"),
		HomeDir:    filepath.Join(base, "home"),
		Noise:      guardrails.NewNoise("off"),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/outside", http.StatusFound)
	}))
	defer srv.Close()
	tl := newHTTPRequestTool(filepath.Join(base, "http"), p, nil, "")
	raw, _ := json.Marshal(map[string]any{"url": srv.URL, "follow_redirects": false})
	res, callErr := tl.Call(context.Background(), raw, nil)
	if callErr != nil || res.IsError {
		t.Fatalf("redirect without follow failed: err=%v result=%s", callErr, res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "302") || !strings.Contains(out, "Location: http://example.com/outside") {
		t.Fatalf("redirect response was not preserved:\n%s", out)
	}
}

type scopeCaptureProvider struct {
	mu       sync.Mutex
	planners []string
}

func (p *scopeCaptureProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "recon done"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *scopeCaptureProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(req.Messages) > 0 {
		p.planners = append(p.planners, req.Messages[0].Text())
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"done":true,"reason":"ok"}`)}}, "end_turn", llm.Usage{}, nil
}

func TestPlannerGetsAuthorizedScope(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.RSIMode = "off"
	cfg.Sandbox = "off"
	cfg.Scope = []string{"app.example.com"}
	cfg.AllowEgress = []string{"api.example.com"}

	prov := &scopeCaptureProvider{}
	h, err := newHarnessWithProvider(cfg, "scope-test", false, callbacks{}, prov)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := runAutoCore(context.Background(), h, "map the app", permission.ModeBypass, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(prov.planners) == 0 {
		t.Fatal("planner was not called")
	}
	prompt := prov.planners[0]
	if !strings.Contains(prompt, "app.example.com") || !strings.Contains(prompt, "api.example.com") {
		t.Fatalf("planner prompt missing authorized scope:\n%s", prompt)
	}
	if strings.Contains(prompt, "# Scope\nglobal") {
		t.Fatal("planner prompt still uses the RSI scope")
	}
}

func TestConcurrentDedup(t *testing.T) {
	dir := t.TempDir()
	s := &surfaceStore{
		endpointPath: filepath.Join(dir, "endpoints.jsonl"),
		inputPath:    filepath.Join(dir, "inputs.jsonl"),
	}
	f := &findingStore{
		path:       filepath.Join(dir, "findings.jsonl"),
		retestPath: filepath.Join(dir, "retests.jsonl"),
		reportDir:  filepath.Join(dir, "reports"),
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = s.addEndpoint(Endpoint{Method: "GET", Asset: "app.test", Path: "/api/x"})
		}()
		go func() {
			defer wg.Done()
			_, _ = f.add(Finding{Title: "same", File: "a.go", Line: 1, Severity: "low"})
		}()
	}
	wg.Wait()
	eps, _ := s.endpoints()
	items, _ := f.list("")
	if len(eps) != 1 {
		t.Fatalf("endpoint rows=%d, want 1", len(eps))
	}
	if len(items) != 1 {
		t.Fatalf("finding rows=%d, want 1", len(items))
	}
}

func TestSkillRegistryConcurrentMutation(t *testing.T) {
	reg := skill.NewRegistry(skill.Skill{Name: "base", Instructions: "base"})
	hub := newSkillHub(reg)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			_ = hub.AddEphemeral("ephemeral", "d", "i")
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			_, _ = reg.Get("base")
		}
	}()
	wg.Wait()
}

func TestFindingStatusNotesArePersisted(t *testing.T) {
	dir := t.TempDir()
	store := &findingStore{
		path:       filepath.Join(dir, "findings.jsonl"),
		retestPath: filepath.Join(dir, "retests.jsonl"),
		reportDir:  filepath.Join(dir, "reports"),
	}
	rec, err := store.add(Finding{Title: "x", Severity: "low", File: "a.go", Line: 1})
	if err != nil {
		t.Fatal(err)
	}
	tl := newUpdateFindingStatusTool(store, nil)
	raw, _ := json.Marshal(map[string]string{"id": rec.ID, "status": "false_positive", "notes": "reviewed by hand"})
	res, err := tl.Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("update failed: err=%v result=%s", err, res.Flatten())
	}
	got, err := store.get(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Notes != "reviewed by hand" {
		t.Fatalf("notes=%q, want persisted", got.Notes)
	}
}

func TestTUIRefusesPromptWhileParallelChatRuns(t *testing.T) {
	m, h := newTestTUI(t)
	defer h.Close()
	m.chatRunning = true
	m.running = false
	m.autoRunning = false
	m.input.SetValue("normal message")
	m.submit()
	if m.running {
		t.Fatal("startPrompt allowed a second main-agent turn while /chat was running")
	}
}

func TestSearchLessonsTool(t *testing.T) {
	dir := t.TempDir()
	store, err := rsi.Open(filepath.Join(dir, "lessons.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.UpsertSession("s1", rsi.KindPositive, rsi.GlobalScope, "idor", "Confirmed idor: cross-tenant read", rsi.StatusAdopted); err != nil {
		t.Fatal(err)
	}
	rt := &rsiRuntime{store: store, scope: rsi.GlobalScope, mode: rsi.ModeInject, session: "s1"}
	tl := newSearchLessonsTool(rt)
	raw, _ := json.Marshal(map[string]any{"query": "IDOR on /api/users"})
	res, err := tl.Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("SearchLessons failed: err=%v result=%s", err, res.Flatten())
	}
	if out := res.Flatten(); !strings.Contains(out, "idor") || !strings.Contains(out, "cross-tenant") {
		t.Fatalf("SearchLessons did not return the relevant lesson:\n%s", out)
	}
	rt.SetMode(rsi.ModeShadow)
	res, err = tl.Call(context.Background(), raw, nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "disabled") {
		t.Fatalf("shadow search should be disabled: err=%v result=%s", err, res.Flatten())
	}
}

func TestHTTPRequestBlocksIntrusivePayload(t *testing.T) {
	base := t.TempDir()
	p, err := guardrails.NewPolicy(guardrails.Config{
		WorkDir:    base,
		SessionDir: filepath.Join(base, "sess"),
		HarnessDir: filepath.Join(base, "harness"),
		HomeDir:    filepath.Join(base, "home"),
		Noise:      guardrails.NewNoise("off"),
	})
	if err != nil {
		t.Fatal(err)
	}
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	tl := newHTTPRequestTool(filepath.Join(base, "http"), p, nil, "")
	raw, _ := json.Marshal(map[string]any{
		"url":  srv.URL,
		"body": `{"next":"http://169.254.169.254/latest/meta-data/"}`,
	})
	res, err := tl.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "PoC guard") {
		t.Fatalf("intrusive payload was not blocked: %s", res.Flatten())
	}
	if hit {
		t.Fatal("request reached the target despite the PoC guard")
	}
}
