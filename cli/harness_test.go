package cli

import (
	"context"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afnscbrl/Artemisia/rsi"
	"github.com/afnscbrl/Norma/llm"
)

// fakeProvider replays scripted streaming turns, one per model call.
type fakeProvider struct {
	turns [][]llm.StreamEvent
	i     int
}

func (f *fakeProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	turn := f.turns[f.i]
	f.i++
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range turn {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (f *fakeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestHarnessRecordsFindingWithoutDatabase(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.RSIMode = "auto"
	cfg.RSIStore = filepath.Join(dir, "lessons.jsonl")

	prov := &fakeProvider{turns: [][]llm.StreamEvent{
		{
			{Type: llm.SEToolUseStart, ToolID: "call-1", ToolName: "RecordFinding"},
			{Type: llm.SEToolInputJSON, Text: `{"title":"IDOR on /api/users","severity":"high","description":"cross-tenant read","endpoint":"/api/users/2","file":"internal/users/handler.go","line":42,"vulnclass":"idor","evidence":"user B session returned user A row","request":"GET /api/users/2 as userB","response":"200 {\"user\":1}","proof_basis":"executed","second_role":true}`},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			{Type: llm.SEMessageStop},
		},
		{
			{Type: llm.SETextDelta, Text: "Finding recorded."},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			{Type: llm.SEMessageStop},
		},
	}}

	h, err := newHarnessWithProvider(cfg, "test-session", false, callbacks{}, prov)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	h.rsi.BeginTurn("record the finding")
	for _, err := range h.sess.Prompt(context.Background(), "record the finding") {
		if err != nil {
			t.Fatal(err)
		}
	}

	items, err := h.findings.list("")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("findings = %d, want 1", len(items))
	}
	if items[0].Title != "IDOR on /api/users" || items[0].Severity != "high" {
		t.Fatalf("unexpected finding: %+v", items[0])
	}
	if items[0].File != "internal/users/handler.go" || items[0].Line != 42 {
		t.Fatalf("finding lost file:line: %+v", items[0])
	}

	reportPath := filepath.Join(dir, "artemisia", "findings", findingReportName(items[0]))
	report, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("per-finding report: %v", err)
	}
	if !strings.Contains(string(report), "internal/users/handler.go:42") {
		t.Fatalf("report missing file:line location:\n%s", report)
	}
	if !strings.Contains(string(report), "IDOR on /api/users") {
		t.Fatalf("report missing title:\n%s", report)
	}
	if _, err := os.Stat(filepath.Join(dir, "artemisia", ".gitignore")); err != nil {
		t.Fatalf("artifacts folder is not git-ignored: %v", err)
	}

	transcriptPath := filepath.Join(dir, "test-session.jsonl")
	info, err := os.Stat(transcriptPath)
	if err != nil {
		t.Fatalf("transcript: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("transcript is empty")
	}
	raw, err := os.ReadFile(transcriptPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "UNTRUSTED_OUTPUT") {
		t.Fatal("tool output is still nonce-framed in the appsec harness")
	}

	lessons := h.rsi.All()
	if len(lessons) != 1 {
		t.Fatalf("rsi lessons = %d, want 1: %+v", len(lessons), lessons)
	}
	if lessons[0].Kind != "positive" || lessons[0].Support != 1 {
		t.Fatalf("unexpected rsi lesson: %+v", lessons[0])
	}
}

func TestRSIReminderInjectedOnce(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "lessons.jsonl")
	store, err := rsi.Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Upsert(rsi.KindPositive, rsi.GlobalScope, "idor", "Confirmed idor: tenant boundary", rsi.StatusAdopted); err != nil {
		t.Fatal(err)
	}

	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.RSIMode = "inject"
	cfg.RSIStore = storePath
	prov := &fakeProvider{turns: [][]llm.StreamEvent{{}}}
	h, err := newHarnessWithProvider(cfg, "rsi-reminder", false, callbacks{}, prov)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	block := h.rsi.Reminder()
	if !strings.Contains(block, "Prior outcomes") || !strings.Contains(block, "idor") {
		t.Fatalf("unexpected reminder block: %q", block)
	}
	if again := h.rsi.Reminder(); again != "" {
		t.Fatalf("unchanged lessons should not be re-injected, got %q", again)
	}
}

func TestRSIAutoAdoptsStagnantDirection(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.RSIMode = "auto"
	cfg.RSIStore = filepath.Join(dir, "lessons.jsonl")
	prov := &fakeProvider{turns: [][]llm.StreamEvent{{}}}
	h, err := newHarnessWithProvider(cfg, "rsi-stagnant", false, callbacks{}, prov)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	var adopted []rsi.Lesson
	for i := 1; i <= 3; i++ {
		h.rsi.BeginTurn("Enumerate endpoints on https://target/api/" + string(rune('0'+i)))
		adopted = append(adopted, h.rsi.MaybeAdopt()...)
	}
	if len(adopted) != 1 || adopted[0].Kind != rsi.KindCaution || adopted[0].Status != rsi.StatusAdopted {
		t.Fatalf("adopted = %+v", adopted)
	}
	if got := h.rsi.Adopted(); got != 1 {
		t.Fatalf("session adopted count = %d", got)
	}
}
