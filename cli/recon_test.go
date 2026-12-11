package cli

import (
	"context"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/afnscbrl/Artemisia/orchestrator"
	"github.com/afnscbrl/Norma/llm"
	"github.com/afnscbrl/Norma/permission"
)

// reconProvider emits a RecordContext tool call on the first streaming turn
// (the recon worker) and a planner "done" reply for the orchestrator.
type reconProvider struct {
	mu          sync.Mutex
	streamCalls int
}

func (p *reconProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	n := p.streamCalls
	p.streamCalls++
	p.mu.Unlock()

	var turn []llm.StreamEvent
	if n == 0 {
		turn = []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "c1", ToolName: "RecordContext"},
			{Type: llm.SEToolInputJSON, Text: `{"context":"## What it is\nTest storefront with refunds"}`},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			{Type: llm.SEMessageStop},
		}
	} else {
		turn = []llm.StreamEvent{
			{Type: llm.SETextDelta, Text: "done"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			{Type: llm.SEMessageStop},
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range turn {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *reconProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock(`{"done":true,"reason":"goal met"}`)},
	}, "end_turn", llm.Usage{}, nil
}

func TestReconWorkerFillsContextBeforePlanning(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Model = "fake"
	cfg.SessionsDir = dir
	cfg.WorkingDir = dir
	cfg.SkillsDir = ""
	cfg.RSIMode = "off"
	cfg.Sandbox = "off"
	cfg.AutoWorkerTurns = 5

	h, err := newHarnessWithProvider(cfg, "recon-test", false, callbacks{}, &reconProvider{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	if _, err := runAutoCore(context.Background(), h, "understand the app", permission.ModeBypass, false, nil, func(orchestrator.Event) {}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.Context(), "Test storefront") {
		t.Fatalf("context was not filled by the recon worker: %q", h.Context())
	}
	b, err := os.ReadFile(filepath.Join(dir, "recon-test", "context.md"))
	if err != nil {
		t.Fatalf("context.md not persisted: %v", err)
	}
	if !strings.Contains(string(b), "Test storefront") {
		t.Fatalf("context.md missing recon content:\n%s", b)
	}
}

func TestMergeContextNeverOverwritesOperatorText(t *testing.T) {
	_, h := newTestTUI(t)
	defer h.Close()

	if err := h.SetContext("OPERATOR: shop with refunds"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MergeContext("worker found /checkout and /refund"); err != nil {
		t.Fatal(err)
	}
	got := h.Context()
	if !strings.HasPrefix(got, "OPERATOR: shop with refunds") {
		t.Fatalf("operator text was overwritten:\n%s", got)
	}
	if !strings.Contains(got, "worker found /checkout") {
		t.Fatalf("worker notes were not appended:\n%s", got)
	}

	// Repeating the same notes must not duplicate them.
	if _, err := h.MergeContext("worker found /checkout and /refund"); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(h.Context(), "worker found /checkout"); n != 1 {
		t.Fatalf("recon notes duplicated %d times", n)
	}

	// An empty context is filled directly.
	if err := h.SetContext(""); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MergeContext("filled from source"); err != nil {
		t.Fatal(err)
	}
	if h.Context() != "filled from source" {
		t.Fatalf("empty context not filled: %q", h.Context())
	}
}
