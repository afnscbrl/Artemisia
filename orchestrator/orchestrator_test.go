package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artemisia/rsi"
	"github.com/afnscbrl/Norma/agentcore"
	"github.com/afnscbrl/Norma/llm"
	"github.com/afnscbrl/Norma/permission"
	"github.com/afnscbrl/Norma/tool"
)

type fakeProvider struct {
	mu            sync.Mutex
	plans         []string
	planCalls     int
	prompts       []string
	plannerTokens []int
	streamCalls   int
	record        bool
}

func (f *fakeProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.plannerTokens = append(f.plannerTokens, req.MaxTokens)
	if len(req.Messages) > 0 {
		f.prompts = append(f.prompts, req.Messages[0].Text())
	}
	if f.planCalls >= len(f.plans) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"done":true,"reason":"default"}`)}}, "end_turn", llm.Usage{}, nil
	}
	out := f.plans[f.planCalls]
	f.planCalls++
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(out)}}, "end_turn", llm.Usage{}, nil
}

func (f *fakeProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	f.mu.Lock()
	call := f.streamCalls
	f.streamCalls++
	record := f.record
	f.mu.Unlock()
	var turn []llm.StreamEvent
	if record && call%2 == 0 {
		turn = []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "c1", ToolName: "RecordFinding"},
			{Type: llm.SEToolInputJSON, Text: `{}`},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			{Type: llm.SEMessageStop},
		}
	} else {
		turn = []llm.StreamEvent{
			{Type: llm.SETextDelta, Text: "worker done"},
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

type fakeFindings struct {
	mu  sync.Mutex
	ids map[string][]string
}

func (f *fakeFindings) add(intentID, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ids == nil {
		f.ids = map[string][]string{}
	}
	f.ids[intentID] = append(f.ids[intentID], id)
}

func (f *fakeFindings) forIntent(intentID string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ids[intentID]...)
}

func (f *fakeFindings) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, ids := range f.ids {
		n += len(ids)
	}
	return n
}

func fakeRecordFinding(intentID string, store *fakeFindings) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "RecordFinding",
		Description: "test finding recorder",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			id := fmt.Sprintf("f-%s-%d", intentID, store.count()+1)
			store.add(intentID, id)
			return tool.Text("recorded " + id), nil
		},
	})
}

func workerFactory(t *testing.T, prov llm.Provider, findings *fakeFindings) WorkerFactory {
	return func(intent Intent, systemPrompt string) (*agentcore.Session, error) {
		return agentcore.NewSession(agentcore.Options{
			Provider:               prov,
			SystemPrompt:           []string{systemPrompt},
			Tools:                  []tool.CoreTool{fakeRecordFinding(intent.ID, findings)},
			WorkingDir:             t.TempDir(),
			MaxTurns:               5,
			DisableBackgroundTasks: true,
		}), nil
	}
}

type fakeMemory struct {
	mu            sync.Mutex
	lessons       string
	lessonQueries []string
	intents       []string
	findings      int
	adoptCalls    int
	adoptOnCall   int
	adopted       []rsi.Lesson
}

func (m *fakeMemory) LessonsFor(query string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lessonQueries = append(m.lessonQueries, query)
	return m.lessons
}

func (m *fakeMemory) RecordIntent(_ int, summary string, findingIDs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.intents = append(m.intents, summary)
	m.findings += len(findingIDs)
}

func (m *fakeMemory) AdoptStagnant() []rsi.Lesson {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.adoptCalls++
	if m.adoptOnCall > 0 && m.adoptCalls >= m.adoptOnCall {
		m.lessons = "Prior outcomes recorded by earlier authorized sessions.\n- [caution, 3 evidence] same direction -> change approach"
		m.adoptOnCall = 0
		return []rsi.Lesson{{Kind: rsi.KindCaution, Cue: "same direction", Support: 3, Status: rsi.StatusAdopted}}
	}
	return nil
}

func TestOrchestratorPlansRunsWorkerAndFinishes(t *testing.T) {
	prov := &fakeProvider{
		record: true,
		plans: []string{
			`{"done":false,"intents":[{"summary":"Test IDOR on /api/users/1","rationale":"authz"}]}`,
			`{"done":true,"reason":"goal met","facts":["idor confirmed"]}`,
		},
	}
	findings := &fakeFindings{}
	mem := &fakeMemory{}
	stateDir := t.TempDir()
	o, err := New(Options{
		Provider:           prov,
		Goal:               "test the API",
		StateDir:           stateDir,
		RunID:              "run-test",
		MaxRounds:          3,
		MaxIntentsPerRound: 2,
		MaxWorkers:         1,
		NewWorkerSession:   workerFactory(t, prov, findings),
		FindingsForIntent:  findings.forIntent,
		Memory:             mem,
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := o.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != StatusDone {
		t.Fatalf("status=%s reason=%s", state.Status, state.Reason)
	}
	if len(state.Intents) != 1 || state.Intents[0].Status != StatusDone {
		t.Fatalf("intents=%+v", state.Intents)
	}
	if findings.count() != 1 || len(state.Intents[0].FindingIDs) != 1 {
		t.Fatalf("findings=%d intent=%+v", findings.count(), state.Intents[0])
	}
	if len(mem.intents) != 1 || mem.findings != 1 {
		t.Fatalf("memory intents=%v findings=%d", mem.intents, mem.findings)
	}
	if _, err := loadState(filepath.Join(stateDir, "orchestration.json")); err != nil {
		t.Fatalf("state not persisted: %v", err)
	}
}

func TestOrchestratorInjectsLessonsAfterStagnation(t *testing.T) {
	prov := &fakeProvider{
		record: false,
		plans: []string{
			`{"done":false,"intents":[{"summary":"Probe the same dead end 1"}]}`,
			`{"done":false,"intents":[{"summary":"Probe the same dead end 2"}]}`,
			`{"done":false,"intents":[{"summary":"Probe the same dead end 3"}]}`,
			`{"done":true,"reason":"stopped repeating"}`,
		},
	}
	findings := &fakeFindings{}
	mem := &fakeMemory{adoptOnCall: 3}
	o, err := New(Options{
		Provider:           prov,
		Goal:               "avoid dead ends",
		StateDir:           t.TempDir(),
		RunID:              "run-stagnation",
		MaxRounds:          4,
		MaxIntentsPerRound: 1,
		MaxWorkers:         1,
		NewWorkerSession:   workerFactory(t, prov, findings),
		FindingsForIntent:  findings.forIntent,
		Memory:             mem,
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := o.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != StatusDone {
		t.Fatalf("status=%s reason=%s", state.Status, state.Reason)
	}
	if len(state.Intents) != 3 {
		t.Fatalf("intents=%d, want 3", len(state.Intents))
	}
	if mem.adoptCalls < 3 {
		t.Fatalf("AdoptStagnant called %d times", mem.adoptCalls)
	}
	found := false
	for _, p := range prov.prompts {
		if strings.Contains(p, "Prior outcomes") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("planner never saw the adopted lesson")
	}
}

func TestOrchestratorRetriesMalformedPlannerJSON(t *testing.T) {
	prov := &fakeProvider{
		plans: []string{
			`not json at all`,
			`{"done":true,"reason":"recovered"}`,
		},
	}
	o, err := New(Options{
		Provider:         prov,
		Goal:             "retry",
		StateDir:         t.TempDir(),
		MaxRounds:        2,
		MaxWorkers:       1,
		NewWorkerSession: workerFactory(t, prov, &fakeFindings{}),
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := o.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != StatusDone || state.Reason != "recovered" {
		t.Fatalf("state=%+v", state)
	}
	if prov.planCalls != 2 {
		t.Fatalf("plan calls=%d, want 2", prov.planCalls)
	}
}

func TestResumeResetsRunningIntentsToPending(t *testing.T) {
	dir := t.TempDir()
	st := State{
		RunID: "run-resume", Goal: "resume me", Status: StatusRunning, Round: 2, MaxRounds: 5, NextTurn: 1,
		Intents: []Intent{{ID: "i-1-1", Turn: 1, Summary: "unfinished", Status: StatusRunning}},
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "orchestration.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	o, err := New(Options{
		Provider:         &fakeProvider{},
		Goal:             "resume me",
		StateDir:         dir,
		Resume:           true,
		NewWorkerSession: func(Intent, string) (*agentcore.Session, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	got := o.State()
	if got.Round != 2 || got.Intents[0].Status != StatusPending {
		t.Fatalf("resumed state = %+v", got)
	}
}

func TestPromptsCarrySourceHint(t *testing.T) {
	const hint = "SOURCE-FIRST: source code is available at /target (Go)."
	o, err := New(Options{
		Provider:         &fakeProvider{},
		Goal:             "source first",
		StateDir:         t.TempDir(),
		SourceHint:       hint,
		NewWorkerSession: func(Intent, string) (*agentcore.Session, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(o.plannerInput(), hint) {
		t.Fatal("planner input missing source hint")
	}
	if !strings.Contains(o.workerSystem(Intent{Summary: "read the source"}), hint) {
		t.Fatal("worker prompt missing source hint")
	}
}

func TestPlannerInputCarriesApplicationContext(t *testing.T) {
	const appCtx = "Acme storefront: cart, checkout, refunds. Business rules: a refund must never exceed the original charge."
	o, err := New(Options{
		Provider:         &fakeProvider{},
		Goal:             "test refund logic",
		Context:          appCtx,
		StateDir:         t.TempDir(),
		NewWorkerSession: func(Intent, string) (*agentcore.Session, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if in := o.plannerInput(); !strings.Contains(in, "# Application context") || !strings.Contains(in, appCtx) {
		t.Fatalf("planner input missing application context:\n%s", in)
	}
	if in := o.workerSystem(Intent{Summary: "probe refunds"}); !strings.Contains(in, appCtx) {
		t.Fatalf("worker prompt missing application context:\n%s", in)
	}
}

func TestSetMaxWorkersClamps(t *testing.T) {
	o, err := New(Options{
		Provider:         &fakeProvider{},
		Goal:             "workers",
		StateDir:         t.TempDir(),
		MaxWorkers:       3,
		NewWorkerSession: func(Intent, string) (*agentcore.Session, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := o.MaxWorkers(); got != 3 {
		t.Fatalf("initial MaxWorkers = %d, want 3", got)
	}
	if got := o.SetMaxWorkers(99); got != 8 || o.MaxWorkers() != 8 {
		t.Fatalf("upper clamp: %d / %d", got, o.MaxWorkers())
	}
	if got := o.SetMaxWorkers(0); got != 1 || o.MaxWorkers() != 1 {
		t.Fatalf("lower clamp: %d / %d", got, o.MaxWorkers())
	}
}

func TestLessonQueriesUseGoalAndIntent(t *testing.T) {
	mem := &fakeMemory{lessons: "Prior outcomes:\n- [positive, 2 evidence] idor -> Confirmed idor"}
	o, err := New(Options{
		Provider: &fakeProvider{},
		Goal:     "audit the shop for IDOR",
		Context:  "cart and refunds",
		StateDir: t.TempDir(),
		Memory:   mem,
		NewWorkerSession: func(Intent, string) (*agentcore.Session, error) {
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = o.plannerInput()
	_ = o.workerSystem(Intent{Summary: "test SSRF through the image URL", Rationale: "metadata service"})
	if len(mem.lessonQueries) != 2 {
		t.Fatalf("lesson queries=%d, want 2", len(mem.lessonQueries))
	}
	if !strings.Contains(mem.lessonQueries[0], "audit the shop for IDOR") || !strings.Contains(mem.lessonQueries[0], "cart and refunds") {
		t.Fatalf("planner query = %q", mem.lessonQueries[0])
	}
	if !strings.Contains(mem.lessonQueries[1], "test SSRF through the image URL") || !strings.Contains(mem.lessonQueries[1], "metadata service") {
		t.Fatalf("worker query = %q", mem.lessonQueries[1])
	}
}
