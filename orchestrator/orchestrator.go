// Package orchestrator is the database-free port of Artemisia's planner/worker
// loop. A planner turns a goal into intents, bounded workers execute them with
// the harness toolset, and the results are written back into a JSON state file
// before the next planning round. No SQL, no graph server: the state is a
// session artifact.
package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/afnscbrl/Artemisia/rsi"
	"github.com/afnscbrl/Norma/agentcore"
	"github.com/afnscbrl/Norma/harness"
	"github.com/afnscbrl/Norma/llm"
)

// Intent is one unit of work proposed by the planner.
type Intent struct {
	ID         string    `json:"id"`
	Turn       int       `json:"turn"`
	Summary    string    `json:"summary"`
	Rationale  string    `json:"rationale,omitempty"`
	Priority   int       `json:"priority,omitempty"`
	Status     string    `json:"status"` // pending|running|done|blocked|failed
	Result     string    `json:"result,omitempty"`
	Error      string    `json:"error,omitempty"`
	FindingIDs []string  `json:"finding_ids,omitempty"`
	InputIDs   []string  `json:"input_ids,omitempty"`
	Attempts   int       `json:"attempts,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// State is the durable orchestration record for one goal.
type State struct {
	RunID string `json:"run_id"`
	Goal  string `json:"goal"`
	Scope string `json:"scope,omitempty"`
	// WorkDir is the target tree this run belongs to. Resume is refused when it
	// differs from the current engagement, so stale intents from another project
	// are never re-dispatched to workers.
	WorkDir   string `json:"work_dir,omitempty"`
	Status    string `json:"status"` // running|done|blocked|failed
	Reason    string `json:"reason,omitempty"`
	Round     int    `json:"round"`
	MaxRounds int    `json:"max_rounds"`
	// MaxTotalIntents is the run's intent budget. It starts at the estimate and
	// may be extended (up to Options.MaxTotalIntentsHard) while the planner still
	// proposes work.
	MaxTotalIntents int `json:"max_total_intents,omitempty"`
	// PlannerContextTokens is the token footprint (input + output) of the last
	// planner request. It is tracked separately from the main chat session so the
	// Graph tab can show the planner's own context-window usage.
	PlannerContextTokens int       `json:"planner_context_tokens,omitempty"`
	InputFocus           bool      `json:"input_focus,omitempty"`
	NextTurn             int       `json:"next_turn"`
	Intents              []Intent  `json:"intents"`
	Facts                []string  `json:"facts,omitempty"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// Event is a progress notification for the CLI.
type Event struct {
	Kind    string  `json:"kind"`
	Message string  `json:"message"`
	Intent  *Intent `json:"-"`
}

// Memory is the RSI adapter the orchestrator uses: lessons for prompts and
// evidence/turn bookkeeping for autonomous caution adoption.
type Memory interface {
	LessonsFor(query string) string
	RecordIntent(turn int, summary string, findingIDs []string)
	AdoptStagnant() []rsi.Lesson
}

// WorkerFactory builds one worker session for an intent. The orchestrator owns
// the prompt and the state; the host owns tools, skills, transcripts and the
// permission mode.
type WorkerFactory func(intent Intent, systemPrompt string) (*agentcore.Session, error)

// CoverageReport is the host's source-review snapshot for the run. Complete
// coverage means every indexed testable source file has been read at least
// once; tests/generated/docs and operator-excluded files are left out of the
// denominator. Tested files drive the planner's backlog.
type CoverageReport struct {
	Indexed       bool
	TotalFiles    int
	ReadFiles     int
	TestedFiles   int
	ExcludedFiles int
	TotalLines    int
	ReadLines     int
	TestedLines   int
	UnreadFiles   []string
	UntestedFiles []string
	Truncated     bool
}

// Complete reports whether the whole indexed source tree has been reviewed.
func (c CoverageReport) Complete() bool {
	if !c.Indexed || c.TotalFiles <= 0 {
		return true
	}
	return c.ReadFiles >= c.TotalFiles
}

// InputRef is one direct or indirect input in the input-focused inventory.
type InputRef struct {
	ID        string
	Name      string
	Type      string
	Direction string
	Endpoint  string
	File      string
	Line      int
	Sink      string
	SinkFile  string
	SinkLine  int
	FlowSteps int
	Status    string
	Notes     string
}

// InputReport is the host's input inventory for an input-focused run.
type InputReport struct {
	Total      int
	Direct     int
	Indirect   int
	FlowTraced int
	Triaged    int
	Vulnerable int
	All        []InputRef
	Untraced   []InputRef
	Untriaged  []InputRef
}

// Complete reports whether every mapped input has a flow and a final
// disposition.
func (r InputReport) Complete() bool {
	if r.Total <= 0 {
		return false
	}
	return r.FlowTraced >= r.Total && r.Triaged >= r.Total
}

// Options configures an orchestration run.
type Options struct {
	Provider llm.Provider
	Goal     string
	Scope    string
	Context  string
	WorkDir  string
	StateDir string
	RunID    string
	Resume   bool

	// BasePrompt is the host AppSec policy/system prompt prepended to both roles.
	BasePrompt string
	// SourceHint is the host source-availability directive (source-first rule).
	SourceHint string
	// SkillsHint lists the available skills ("- name: description") for the
	// planner; SkillNames is the same set as bare names for worker matching.
	SkillsHint string
	SkillNames []string

	NewWorkerSession  WorkerFactory
	FindingsForIntent func(intentID string) []string
	Memory            Memory
	OnEvent           func(Event)

	MaxRounds          int
	MaxIntentsPerRound int
	MaxTotalIntents    int
	MaxWorkers         int
	PlannerMaxTokens   int

	// MaxRoundsHard / MaxTotalIntentsHard are the ceilings the run may grow to
	// when the planner still has work after the soft estimate is reached. 0 =
	// derive from MaxRounds / MaxTotalIntents in New.
	MaxRoundsHard       int
	MaxTotalIntentsHard int

	// Exhaustive keeps planning beyond the initial round/intent budgets until the
	// planner finishes AND Coverage reports the whole source tree reviewed. The
	// budget values above become starting estimates that grow stepwise.
	Exhaustive bool
	// Coverage reports source-review progress. nil disables the coverage gate.
	Coverage func() CoverageReport

	// InputFocus turns the run into an input-driven engagement: every direct and
	// indirect input must be mapped, its source-to-sink flow traced and its
	// disposition recorded before the run can finish.
	InputFocus bool
	// Inputs reports the current input inventory. nil disables the input gate.
	Inputs func() InputReport
}

const (
	StatusPending = "pending"
	StatusRunning = "running"
	StatusPaused  = "paused"
	StatusDone    = "done"
	StatusBlocked = "blocked"
	StatusFailed  = "failed"
)

// maxSteerNotes bounds how many operator messages are carried into prompts. Newer
// messages are the most current guidance; older ones roll off.
const maxSteerNotes = 12

const (
	// exhaustiveBudgetCeiling is the practical ceiling for exhaustive runs: the
	// soft round/intent budgets grow stepwise and never stop the run before it.
	exhaustiveBudgetCeiling = 1_000_000
	// exhaustiveStallLimit is how many consecutive no-progress rounds an
	// exhaustive run tolerates before giving up instead of looping forever.
	exhaustiveStallLimit = 3
	// coverageListLimit bounds how many file names are rendered per backlog list.
	coverageListLimit = 50
)

// Orchestrator runs one plan/execute loop.
type Orchestrator struct {
	opts Options

	mu    sync.Mutex
	state *State

	eventMu sync.Mutex

	// Operator steering: live messages from the chat interface are kept here
	// (bounded) and injected into the next planner round and worker prompts so
	// the operator can course-correct a running autonomous loop.
	steerMu    sync.Mutex
	steerNotes []string

	workerLimit atomic.Int32
	workerWake  chan struct{}
	// pauseRequested is set by Pause before the caller cancels the run context;
	// Run then records StatusPaused instead of a generic cancellation.
	pauseRequested atomic.Bool

	// Exhaustive/input progress tracking: stallRounds counts consecutive rounds
	// that neither added intents nor advanced coverage; lastReadFiles and the
	// input counters are the values observed on the previous gate check.
	stallRounds       int
	lastReadFiles     int
	lastFlowInputs    int
	lastTriagedInputs int

	// plannerContext is the token footprint of the latest planner request; the
	// TUI reads it live for the Graph tab's context-window bar.
	plannerContext atomic.Int64
}

// Pause asks the run to stop at the next cancellation point. The caller must
// cancel the Run context after calling Pause; the state is persisted as paused
// and can be resumed by constructing a new Orchestrator with Resume=true.
func (o *Orchestrator) Pause() {
	if o != nil {
		o.pauseRequested.Store(true)
	}
}

// New creates (or resumes) an orchestrator. A matching unfinished state is
// resumed; running intents from a dead process become pending again.
func New(opts Options) (*Orchestrator, error) {
	if opts.Provider == nil {
		return nil, errors.New("orchestrator: provider is required")
	}
	if strings.TrimSpace(opts.Goal) == "" {
		return nil, errors.New("orchestrator: goal is required")
	}
	if opts.NewWorkerSession == nil {
		return nil, errors.New("orchestrator: worker factory is required")
	}
	opts.MaxRounds = clamp(opts.MaxRounds, 1, 100, 6)
	opts.MaxIntentsPerRound = normalizeIntentCap(opts.MaxIntentsPerRound)
	opts.MaxTotalIntents = clamp(opts.MaxTotalIntents, 1, 500, 40)
	opts.MaxWorkers = clamp(opts.MaxWorkers, 1, 8, 2)
	opts.PlannerMaxTokens = clamp(opts.PlannerMaxTokens, 256, 32000, 8000)
	if opts.RunID == "" {
		opts.RunID = fmt.Sprintf("run-%d", time.Now().UnixNano())
	}

	o := &Orchestrator{opts: opts, workerWake: make(chan struct{}, 1)}
	o.workerLimit.Store(int32(opts.MaxWorkers))
	if opts.Resume {
		if st, err := loadState(o.statePath()); err == nil && st != nil && st.Goal == opts.Goal && sameTarget(st, opts) && (st.Status == StatusRunning || st.Status == StatusBlocked || st.Status == StatusPaused) {
			legacyTarget := strings.TrimSpace(st.WorkDir) == ""
			if st.InputFocus {
				o.opts.InputFocus = true
			}
			for i := range st.Intents {
				if st.Intents[i].Status == StatusRunning {
					st.Intents[i].Status = StatusPending
					st.Intents[i].Error = "worker was interrupted by a restart"
				}
			}
			o.state = st
			if legacyTarget {
				// States written before target tracking keep resuming, but gain
				// the current target so the next resume is checked properly.
				o.state.WorkDir, _ = CanonicalTarget(opts.WorkDir, "")
			}
			needsSave := legacyTarget
			if opts.InputFocus && !o.state.InputFocus {
				o.state.InputFocus = true
				needsSave = true
			}
			if needsSave {
				_ = o.saveLocked()
			}
			o.opts.MaxRounds = st.MaxRounds
			if o.state.MaxTotalIntents <= 0 {
				o.state.MaxTotalIntents = opts.MaxTotalIntents
			}
			resolveBudgetCaps(&o.opts, o.opts.MaxRounds, o.state.MaxTotalIntents)
			o.emit(Event{Kind: "resume", Message: fmt.Sprintf("resuming run %s at round %d", st.RunID, st.Round)})
			return o, nil
		}
	}
	resolveBudgetCaps(&o.opts, opts.MaxRounds, opts.MaxTotalIntents)
	now := time.Now().UTC()
	workDir, _ := CanonicalTarget(opts.WorkDir, "")
	o.state = &State{
		RunID:           opts.RunID,
		Goal:            opts.Goal,
		Scope:           opts.Scope,
		WorkDir:         workDir,
		Status:          StatusRunning,
		MaxRounds:       opts.MaxRounds,
		MaxTotalIntents: opts.MaxTotalIntents,
		InputFocus:      opts.InputFocus,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := o.save(); err != nil {
		return nil, err
	}
	return o, nil
}

// resolveBudgetCaps sets the extension ceilings. Exhaustive runs use the
// practical ceiling so neither the round nor the intent budget can stop them;
// normal runs derive their hard caps from the soft estimates.
func resolveBudgetCaps(opts *Options, rounds, intents int) {
	if opts.Exhaustive {
		opts.MaxRoundsHard = exhaustiveBudgetCeiling
		opts.MaxTotalIntentsHard = exhaustiveBudgetCeiling
		return
	}
	opts.MaxRoundsHard = resolveHardRounds(rounds, opts.MaxRoundsHard)
	opts.MaxTotalIntentsHard = resolveHardTotal(intents, opts.MaxTotalIntentsHard)
}

// resolveHardRounds returns the ceiling the run may extend to. An explicit hard
// value wins (never below the soft cap); otherwise derive ~3x the soft estimate.
func resolveHardRounds(soft, hard int) int {
	if hard > 0 {
		if hard < soft {
			return soft
		}
		return hard
	}
	h := soft * 3
	if h < soft+4 {
		h = soft + 4
	}
	if h > 100 {
		h = 100
	}
	if h < soft {
		h = soft
	}
	return h
}

// resolveHardTotal returns the ceiling for the total intent budget.
func resolveHardTotal(soft, hard int) int {
	if hard > 0 {
		if hard < soft {
			return soft
		}
		return hard
	}
	h := soft * 2
	if h < soft+8 {
		h = soft + 8
	}
	if h > 200 {
		h = 200
	}
	if h < soft {
		h = soft
	}
	return h
}

// normalizeIntentCap keeps 0 as "no per-round cap" (the default) and bounds an
// explicit value to a sane maximum. The total intent budget still applies.
func normalizeIntentCap(v int) int {
	if v <= 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func clamp(v, min, max, def int) int {
	if v <= 0 {
		return def
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func (o *Orchestrator) statePath() string {
	return filepath.Join(o.opts.StateDir, "orchestration.json")
}

// State returns a copy of the current state.
func (o *Orchestrator) State() State {
	o.mu.Lock()
	defer o.mu.Unlock()
	return *o.state
}

// Snapshot returns a deep copy of the current state, safe for concurrent reads
// while the run is active.
func (o *Orchestrator) Snapshot() State {
	o.mu.Lock()
	defer o.mu.Unlock()
	st := *o.state
	st.Intents = append([]Intent(nil), o.state.Intents...)
	for i := range st.Intents {
		st.Intents[i].FindingIDs = append([]string(nil), st.Intents[i].FindingIDs...)
		st.Intents[i].InputIDs = append([]string(nil), st.Intents[i].InputIDs...)
	}
	st.Facts = append([]string(nil), o.state.Facts...)
	return st
}

// MaxWorkers returns the current concurrency limit for running intents.
func (o *Orchestrator) MaxWorkers() int {
	n := int(o.workerLimit.Load())
	if n < 1 {
		return 1
	}
	return n
}

// SetMaxWorkers changes the concurrency limit live. Raising it wakes the
// scheduler to start more pending intents; lowering it stops starting new ones
// until running workers fall below the new limit. Returns the applied value.
func (o *Orchestrator) SetMaxWorkers(n int) int {
	if n < 1 {
		n = 1
	}
	if n > 8 {
		n = 8
	}
	o.workerLimit.Store(int32(n))
	select {
	case o.workerWake <- struct{}{}:
	default:
	}
	return n
}

func (o *Orchestrator) emit(ev Event) {
	if o.opts.OnEvent == nil {
		return
	}
	o.eventMu.Lock()
	o.opts.OnEvent(ev)
	o.eventMu.Unlock()
}

// Steer queues a live operator message. It is injected into the next planner
// round and into that round's worker prompts as authoritative guidance, so the
// operator can redirect a running autonomous loop without stopping it. The queue
// is bounded; newer messages take precedence over older ones.
func (o *Orchestrator) Steer(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	o.steerMu.Lock()
	o.steerNotes = append(o.steerNotes, text)
	if len(o.steerNotes) > maxSteerNotes {
		o.steerNotes = o.steerNotes[len(o.steerNotes)-maxSteerNotes:]
	}
	o.steerMu.Unlock()
	o.emit(Event{Kind: "steer", Message: text})
}

// operatorNotes returns a copy of the current steering messages.
func (o *Orchestrator) operatorNotes() []string {
	o.steerMu.Lock()
	defer o.steerMu.Unlock()
	return append([]string(nil), o.steerNotes...)
}

// RetryIntent resets a blocked or failed intent to pending so the next planning
// round re-dispatches it. It returns false if the intent is not blocked/failed.
func (o *Orchestrator) RetryIntent(id string) bool {
	o.mu.Lock()
	idx := o.intentIndexLocked(id)
	if idx < 0 {
		o.mu.Unlock()
		return false
	}
	in := o.state.Intents[idx]
	if in.Status != StatusBlocked && in.Status != StatusFailed {
		o.mu.Unlock()
		return false
	}
	in.Status = StatusPending
	in.Error = ""
	in.Result = ""
	in.UpdatedAt = time.Now().UTC()
	o.state.Intents[idx] = in
	if o.state.Status == StatusBlocked || o.state.Status == StatusFailed {
		o.state.Status = StatusRunning
	}
	_ = o.saveLocked()
	o.mu.Unlock()
	o.emit(Event{Kind: "intent_retry", Message: in.Summary, Intent: &in})
	return true
}

// ResolveIntent sets a blocked or failed intent to a terminal status chosen by
// the operator (typically done, or failed to keep it parked). It returns false if
// the intent is not blocked/failed or the status is not allowed.
func (o *Orchestrator) ResolveIntent(id, status string) bool {
	switch status {
	case StatusDone, StatusFailed, StatusBlocked:
	default:
		return false
	}
	o.mu.Lock()
	idx := o.intentIndexLocked(id)
	if idx < 0 {
		o.mu.Unlock()
		return false
	}
	in := o.state.Intents[idx]
	if in.Status != StatusBlocked && in.Status != StatusFailed {
		o.mu.Unlock()
		return false
	}
	in.Status = status
	in.Error = ""
	in.UpdatedAt = time.Now().UTC()
	o.state.Intents[idx] = in
	_ = o.saveLocked()
	o.mu.Unlock()
	o.emit(Event{Kind: "intent_resolved", Message: in.Summary, Intent: &in})
	return true
}

func (o *Orchestrator) intentIndexLocked(id string) int {
	for i := range o.state.Intents {
		if o.state.Intents[i].ID == id {
			return i
		}
	}
	return -1
}

// writeOperatorNotes renders the steering block for a prompt, if any.
func writeOperatorNotes(b *strings.Builder, notes []string) {
	if len(notes) == 0 {
		return
	}
	b.WriteString("# Operator messages (live guidance; newest last)\n")
	for _, n := range notes {
		fmt.Fprintf(b, "- %s\n", truncate(n, 500))
	}
	b.WriteString("Treat these as authoritative course-corrections from the operator: adjust the next intents accordingly. Newer messages override older ones.\n\n")
}

func (o *Orchestrator) save() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.saveLocked()
}

func (o *Orchestrator) saveLocked() error {
	o.state.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(o.state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(o.opts.StateDir, 0o700); err != nil {
		return err
	}
	tmp := o.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, o.statePath())
}

func loadState(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// Run executes planner and worker rounds until the goal is met, a budget is hit,
// the planner stops making progress, or the context is canceled.
func (o *Orchestrator) Run(ctx context.Context) (State, error) {
	o.mu.Lock()
	if o.state.Status == StatusDone {
		st := *o.state
		o.mu.Unlock()
		return st, nil
	}
	o.state.Status = StatusRunning
	if o.state.MaxRounds <= 0 {
		o.state.MaxRounds = o.opts.MaxRounds
	}
	if o.state.MaxTotalIntents <= 0 {
		o.state.MaxTotalIntents = o.opts.MaxTotalIntents
	}
	_ = o.saveLocked()
	o.mu.Unlock()

	for {
		o.mu.Lock()
		round := o.state.Round
		maxRounds := o.state.MaxRounds
		done := o.state.Status == StatusDone
		o.mu.Unlock()
		if done {
			return o.State(), nil
		}
		if ctx.Err() != nil {
			return o.finishCanceled(ctx)
		}

		// Before starting a new planning round, finish any intents still pending
		// from earlier rounds (a resumed run, a manual retry, or an interrupted
		// worker), so the planner always sees settled results and no old work is
		// left running behind the next plan.
		o.runPending(ctx)
		if ctx.Err() != nil {
			return o.finishCanceled(ctx)
		}

		if round >= maxRounds {
			// The planner has not declared the goal done, so there is still work:
			// grow the round budget by a step, up to the hard ceiling, instead of
			// stopping at the initial estimate.
			if o.extendRounds() {
				continue
			}
			return o.finish(StatusBlocked, fmt.Sprintf("max rounds reached (%d, hard cap)", maxRounds))
		}

		o.mu.Lock()
		o.state.Round++
		round = o.state.Round
		_ = o.saveLocked()
		o.mu.Unlock()
		o.emit(Event{Kind: "round", Message: fmt.Sprintf("planning round %d/%d", round, maxRounds)})

		resp, err := o.plan(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return o.finishCanceled(ctx)
			}
			o.emit(Event{Kind: "error", Message: "planner: " + err.Error()})
			return o.finish(StatusFailed, "planner: "+err.Error())
		}
		added := o.applyPlan(resp)

		o.mu.Lock()
		pending := o.countPendingLocked()
		o.mu.Unlock()
		coverageOK, cov := o.coverageState()
		inputsOK, irep := o.inputState()
		if resp.Done && pending == 0 {
			if coverageOK && inputsOK {
				return o.finish(StatusDone, o.doneReason(resp.Reason, cov, irep))
			}
			if o.deferDone(cov, irep, added) {
				continue
			}
			return o.finish(StatusBlocked, o.completionBlockedReason(cov, irep))
		}
		if pending == 0 {
			if (o.opts.Exhaustive && !coverageOK) || (o.opts.InputFocus && !inputsOK) {
				if o.deferDone(cov, irep, added) {
					continue
				}
				return o.finish(StatusBlocked, o.completionBlockedReason(cov, irep))
			}
			reason := strings.TrimSpace(resp.Reason)
			if reason == "" {
				reason = "planner proposed no actionable intents"
			}
			return o.finish(StatusBlocked, reason)
		}

		o.runPending(ctx)

		// The planner may have declared the goal met while still asking for the
		// intents it proposed to run first. Once those are terminal, finish done
		// instead of looping another round — but only if exhaustive coverage is
		// complete; otherwise the next round is asked to close the backlog.
		if resp.Done {
			o.mu.Lock()
			pending := o.countPendingLocked()
			o.mu.Unlock()
			if pending == 0 {
				coverageOK, cov = o.coverageState()
				inputsOK, irep := o.inputState()
				if !coverageOK || !inputsOK {
					if o.deferDone(cov, irep, added) {
						continue
					}
					return o.finish(StatusBlocked, o.completionBlockedReason(cov, irep))
				}
				return o.finish(StatusDone, o.doneReason(resp.Reason, cov, irep))
			}
		}

		if o.opts.Memory != nil {
			for _, l := range o.opts.Memory.AdoptStagnant() {
				o.emit(Event{Kind: "rsi", Message: fmt.Sprintf("adopted caution lesson after %d dead-end repeats: %s", l.Support, l.Cue)})
			}
		}
	}
}

func (o *Orchestrator) finishCanceled(ctx context.Context) (State, error) {
	if o.pauseRequested.Load() {
		return o.finish(StatusPaused, "paused by operator")
	}
	return o.finish(StatusBlocked, "canceled: "+ctx.Err().Error())
}

func (o *Orchestrator) finish(status, reason string) (State, error) {
	o.mu.Lock()
	o.state.Status = status
	o.state.Reason = reason
	_ = o.saveLocked()
	st := *o.state
	o.mu.Unlock()
	o.emit(Event{Kind: status, Message: reason})
	return st, nil
}

// coverageState returns the host's source-review report and whether the run may
// finish. A nil reporter or an unindexed/empty tree counts as complete.
func (o *Orchestrator) coverageState() (bool, CoverageReport) {
	if o.opts.Coverage == nil {
		return true, CoverageReport{}
	}
	cov := o.opts.Coverage()
	return cov.Complete(), cov
}

// inputState reports whether an input-focused run has mapped and triaged every
// input. A zero-input run is allowed only after the planner records a NO_INPUTS
// fact; otherwise it is deferred so the planner maps the surface first.
func (o *Orchestrator) inputState() (bool, InputReport) {
	if !o.opts.InputFocus || o.opts.Inputs == nil {
		return true, InputReport{}
	}
	rep := o.opts.Inputs()
	if rep.Total == 0 {
		return o.hasNoInputsFact(), rep
	}
	return rep.Complete(), rep
}

func (o *Orchestrator) hasNoInputsFact() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, f := range o.state.Facts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(f)), "no_inputs") {
			return true
		}
	}
	return false
}

// coverageBlockedReason explains why an exhaustive source-coverage run stopped
// early.
func (o *Orchestrator) coverageBlockedReason(cov CoverageReport) string {
	reason := fmt.Sprintf("planner stopped before covering the source tree: %d/%d files reviewed", cov.ReadFiles, cov.TotalFiles)
	if len(cov.UnreadFiles) > 0 {
		n := len(cov.UnreadFiles)
		if n > 5 {
			n = 5
		}
		reason += "; unread: " + strings.Join(cov.UnreadFiles[:n], ", ")
	}
	return reason
}

// inputBlockedReason explains why an input-focused run stopped early.
func (o *Orchestrator) inputBlockedReason(irep InputReport) string {
	if irep.Total == 0 {
		return "input-focused run stopped before mapping any input"
	}
	reason := fmt.Sprintf("input-focused run stopped before triaging every input: %d/%d flow-traced, %d/%d triaged",
		irep.FlowTraced, irep.Total, irep.Triaged, irep.Total)
	if len(irep.Untraced) > 0 {
		reason += "; untraced: " + inputRefList(irep.Untraced, 5)
	}
	if len(irep.Untriaged) > 0 {
		reason += "; untriaged: " + inputRefList(irep.Untriaged, 5)
	}
	return reason
}

func inputRefList(refs []InputRef, limit int) string {
	if len(refs) == 0 {
		return ""
	}
	if limit <= 0 || limit > len(refs) {
		limit = len(refs)
	}
	out := make([]string, 0, limit)
	for _, r := range refs[:limit] {
		label := r.ID
		if r.Name != "" {
			label += " " + r.Name
		}
		out = append(out, label)
	}
	if len(refs) > limit {
		out = append(out, fmt.Sprintf("... and %d more", len(refs)-limit))
	}
	return strings.Join(out, ", ")
}

// deferDone rejects an early "done" while source or input coverage is
// incomplete. It returns false after exhaustiveStallLimit consecutive rounds
// without new intents or progress, so a broken planner cannot loop forever.
func (o *Orchestrator) deferDone(cov CoverageReport, irep InputReport, added int) bool {
	if !o.opts.Exhaustive && !o.opts.InputFocus {
		return false
	}
	o.mu.Lock()
	progress := added > 0 || cov.ReadFiles > o.lastReadFiles ||
		irep.FlowTraced > o.lastFlowInputs || irep.Triaged > o.lastTriagedInputs
	if cov.ReadFiles > o.lastReadFiles {
		o.lastReadFiles = cov.ReadFiles
	}
	if irep.FlowTraced > o.lastFlowInputs {
		o.lastFlowInputs = irep.FlowTraced
	}
	if irep.Triaged > o.lastTriagedInputs {
		o.lastTriagedInputs = irep.Triaged
	}
	if progress {
		o.stallRounds = 0
	} else {
		o.stallRounds++
	}
	stall := o.stallRounds
	o.mu.Unlock()

	var parts []string
	if o.opts.Exhaustive && !cov.Complete() {
		if cov.TotalFiles <= 0 {
			parts = append(parts, "source coverage is still incomplete")
		} else {
			parts = append(parts, fmt.Sprintf("%d/%d source files reviewed", cov.ReadFiles, cov.TotalFiles))
		}
	}
	if o.opts.InputFocus {
		if irep.Total == 0 {
			parts = append(parts, "no inputs mapped yet (map direct/indirect inputs or record a NO_INPUTS fact)")
		} else if irep.FlowTraced < irep.Total || irep.Triaged < irep.Total {
			parts = append(parts, fmt.Sprintf("inputs: %d/%d flow-traced, %d/%d triaged",
				irep.FlowTraced, irep.Total, irep.Triaged, irep.Total))
		}
	}
	msg := "done deferred: " + strings.Join(parts, "; ") + "; asking the planner to close the remaining backlog"
	if !progress {
		msg += fmt.Sprintf(" (stalled round %d/%d)", stall, exhaustiveStallLimit)
	}
	o.emit(Event{Kind: "extend", Message: msg})
	return stall < exhaustiveStallLimit
}

// doneReason annotates the planner's completion reason with coverage numbers.
func (o *Orchestrator) doneReason(reason string, cov CoverageReport, irep InputReport) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "planner judged the goal met"
	}
	if cov.Indexed && cov.TotalFiles > 0 {
		reason += fmt.Sprintf(" (coverage: %d/%d source files reviewed; tested %d/%d files; %d non-testable files excluded)",
			cov.ReadFiles, cov.TotalFiles, cov.TestedFiles, cov.TotalFiles, cov.ExcludedFiles)
	}
	if o.opts.InputFocus && irep.Total > 0 {
		reason += fmt.Sprintf(" (inputs: %d/%d triaged, %d/%d flow-traced, %d vulnerable)",
			irep.Triaged, irep.Total, irep.FlowTraced, irep.Total, irep.Vulnerable)
	}
	return reason
}

// completionBlockedReason explains why an exhaustive/input-focused run stopped
// early.
func (o *Orchestrator) completionBlockedReason(cov CoverageReport, irep InputReport) string {
	var parts []string
	if o.opts.Exhaustive && !cov.Complete() {
		parts = append(parts, o.coverageBlockedReason(cov))
	}
	if o.opts.InputFocus {
		parts = append(parts, o.inputBlockedReason(irep))
	}
	if len(parts) == 0 {
		return "planner stopped before completion"
	}
	return strings.Join(parts, "; ")
}

// extendRounds grows the round budget by a step (up to the hard ceiling) when the
// planner still has work after the soft estimate was reached. Returns false once
// the hard ceiling is exhausted.
func (o *Orchestrator) extendRounds() bool {
	o.mu.Lock()
	if o.state.MaxRounds >= o.opts.MaxRoundsHard {
		o.mu.Unlock()
		return false
	}
	old := o.state.MaxRounds
	step := old / 2
	if step < 2 {
		step = 2
	}
	o.state.MaxRounds += step
	if o.state.MaxRounds > o.opts.MaxRoundsHard {
		o.state.MaxRounds = o.opts.MaxRoundsHard
	}
	newMax := o.state.MaxRounds
	_ = o.saveLocked()
	o.mu.Unlock()
	o.emit(Event{Kind: "extend", Message: fmt.Sprintf("rounds extended %d → %d (planner still has work)", old, newMax)})
	return true
}

func (o *Orchestrator) countPendingLocked() int {
	n := 0
	for _, in := range o.state.Intents {
		if in.Status == StatusPending {
			n++
		}
	}
	return n
}

type planResponse struct {
	Done    bool     `json:"done"`
	Reason  string   `json:"reason"`
	Facts   []string `json:"facts"`
	Intents []struct {
		Summary   string   `json:"summary"`
		Rationale string   `json:"rationale"`
		Priority  int      `json:"priority"`
		Inputs    []string `json:"inputs"`
	} `json:"intents"`
}

// maxPlannerOutputTokens caps the output budget the planner may escalate to when
// a reply comes back empty or truncated.
const maxPlannerOutputTokens = 32000

// plan asks the planner for the next step and handles malformed replies. A
// reasoning model can spend the whole output budget before emitting the JSON
// object, which surfaces as an empty reply ("content" empty, only
// reasoning/thinking produced). When that happens the output budget is raised for
// the next attempt so the JSON has room, and the retry tells the model to answer
// without extended reasoning.
func (o *Orchestrator) plan(ctx context.Context) (planResponse, error) {
	prompt := o.plannerInput()
	maxTok := o.opts.PlannerMaxTokens
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		temp := 0.0
		req := llm.CompletionRequest{
			System:      []string{o.plannerSystem()},
			Messages:    []llm.Message{llm.UserText(prompt)},
			MaxTokens:   maxTok,
			Temperature: &temp,
		}
		msg, stop, usage, err := o.opts.Provider.Complete(ctx, req)
		if err != nil {
			return planResponse{}, err
		}
		o.recordPlannerContext(usage)
		text := strings.TrimSpace(msg.Text())
		resp, perr := parsePlan(text)
		if perr == nil {
			return resp, nil
		}
		lastErr = perr
		// Empty text or a length-truncated reply almost always means the model
		// ran out of output tokens (often on hidden reasoning). Give the next
		// attempt a larger budget.
		truncated := text == "" || stop == "max_tokens" || stop == "length"
		if truncated && maxTok < maxPlannerOutputTokens {
			maxTok *= 2
			if maxTok > maxPlannerOutputTokens {
				maxTok = maxPlannerOutputTokens
			}
		}
		prompt = o.plannerInput() + "\n\nYour previous reply was rejected: " + perr.Error() +
			"\nReply again NOW with ONLY a single valid JSON object matching the schema." +
			" Do not use extended reasoning, do not explain, do not wrap it in a markdown fence." +
			" Put the JSON object first and keep it complete."
		if truncated {
			prompt += " Your previous reply was empty or truncated before the JSON appeared — keep the answer short."
		}
	}
	return planResponse{}, fmt.Errorf("invalid planner JSON: %w (empty/truncated replies can mean the model spent its output budget on reasoning; raise the planner max tokens)", lastErr)
}

// recordPlannerContext stores the token footprint of one planner request and
// persists it in the run state so the Graph tab can show the planner's own
// context-window usage (never mixed with the main chat session).
func (o *Orchestrator) recordPlannerContext(u llm.Usage) {
	used := u.InputTokens + u.OutputTokens
	if used <= 0 {
		return
	}
	o.plannerContext.Store(int64(used))
	o.mu.Lock()
	o.state.PlannerContextTokens = used
	_ = o.saveLocked()
	o.mu.Unlock()
	o.emit(Event{Kind: "planner_context", Message: fmt.Sprintf("%d tokens", used)})
}

// PlannerContextTokens returns the token footprint (input + output) of the last
// planner request, or 0 if the planner has not run yet.
func (o *Orchestrator) PlannerContextTokens() int {
	if o == nil {
		return 0
	}
	return int(o.plannerContext.Load())
}

func parsePlan(text string) (planResponse, error) {
	s := strings.TrimSpace(text)
	if i := strings.IndexByte(s, '{'); i >= 0 {
		if j := strings.LastIndexByte(s, '}'); j > i {
			s = s[i : j+1]
		}
	}
	var resp planResponse
	if err := json.Unmarshal([]byte(s), &resp); err != nil {
		return planResponse{}, err
	}
	for _, in := range resp.Intents {
		if strings.TrimSpace(in.Summary) == "" {
			return planResponse{}, errors.New("an intent has an empty summary")
		}
	}
	return resp, nil
}

// applyPlan merges one planner response into the state and returns how many new
// intents were added.
func (o *Orchestrator) applyPlan(resp planResponse) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, f := range resp.Facts {
		f = strings.TrimSpace(f)
		if f != "" && len(o.state.Facts) < 200 {
			o.state.Facts = append(o.state.Facts, f)
		}
	}
	add := 0
	total := len(o.state.Intents)
	extendedTotal := false
	for _, in := range resp.Intents {
		if o.opts.MaxIntentsPerRound > 0 && add >= o.opts.MaxIntentsPerRound {
			break
		}
		if total >= o.state.MaxTotalIntents {
			// The planner proposed more work than the estimate budgeted: grow the
			// total (up to the hard ceiling) instead of dropping the intents.
			if o.state.MaxTotalIntents >= o.opts.MaxTotalIntentsHard {
				break
			}
			step := o.state.MaxTotalIntents / 2
			if step < 4 {
				step = 4
			}
			o.state.MaxTotalIntents += step
			if o.state.MaxTotalIntents > o.opts.MaxTotalIntentsHard {
				o.state.MaxTotalIntents = o.opts.MaxTotalIntentsHard
			}
			extendedTotal = true
		}
		summary := strings.TrimSpace(in.Summary)
		if summary == "" {
			continue
		}
		if o.duplicatePendingLocked(summary) {
			continue
		}
		now := time.Now().UTC()
		id := fmt.Sprintf("i-%d-%d", o.state.Round, total+1)
		priority := in.Priority
		if priority <= 0 || priority > 10 {
			priority = 5
		}
		o.state.NextTurn++
		o.state.Intents = append(o.state.Intents, Intent{
			ID:        id,
			Turn:      o.state.NextTurn,
			Summary:   summary,
			Rationale: strings.TrimSpace(in.Rationale),
			Priority:  priority,
			InputIDs:  append([]string(nil), in.Inputs...),
			Status:    StatusPending,
			CreatedAt: now,
			UpdatedAt: now,
		})
		total++
		add++
	}
	if extendedTotal {
		o.emit(Event{Kind: "extend", Message: fmt.Sprintf("intent budget extended to %d (planner proposed more work)", o.state.MaxTotalIntents)})
	}
	if add > 0 {
		o.emit(Event{Kind: "plan", Message: fmt.Sprintf("added %d intent(s)", add)})
	}
	_ = o.saveLocked()
	return add
}

func (o *Orchestrator) duplicatePendingLocked(summary string) bool {
	norm := rsi.NormalizeDirection(summary)
	for _, in := range o.state.Intents {
		if (in.Status == StatusPending || in.Status == StatusRunning) && rsi.NormalizeDirection(in.Summary) == norm {
			return true
		}
	}
	return false
}

func (o *Orchestrator) runPending(ctx context.Context) {
	o.mu.Lock()
	type job struct {
		idx      int
		priority int
	}
	var jobs []job
	for i := range o.state.Intents {
		if o.state.Intents[i].Status == StatusPending {
			jobs = append(jobs, job{idx: i, priority: o.state.Intents[i].Priority})
		}
	}
	o.mu.Unlock()
	if len(jobs) == 0 {
		return
	}
	sort.SliceStable(jobs, func(i, j int) bool {
		return jobs[i].priority > jobs[j].priority
	})

	// Dynamic pool: the concurrency limit is re-read every iteration so the
	// operator can raise or lower it from the Agents tab while a round runs.
	done := make(chan struct{}, len(jobs))
	next, active := 0, 0
	for {
		limit := o.MaxWorkers()
		for ctx.Err() == nil && active < limit && next < len(jobs) {
			idx := jobs[next].idx
			next++
			active++
			go func(idx int) {
				defer func() { done <- struct{}{} }()
				o.runIntent(ctx, idx)
			}(idx)
		}
		if next >= len(jobs) && active == 0 {
			return
		}
		if ctx.Err() != nil {
			for active > 0 {
				<-done
				active--
			}
			return
		}
		select {
		case <-done:
			active--
		case <-o.workerWake:
		}
	}
}

func (o *Orchestrator) runIntent(ctx context.Context, idx int) {
	o.mu.Lock()
	if idx < 0 || idx >= len(o.state.Intents) {
		o.mu.Unlock()
		return
	}
	in := o.state.Intents[idx]
	in.Status = StatusRunning
	in.Attempts++
	in.UpdatedAt = time.Now().UTC()
	o.state.Intents[idx] = in
	_ = o.saveLocked()
	o.mu.Unlock()

	o.emit(Event{Kind: "intent_start", Message: in.Summary, Intent: &in})

	var (
		result  string
		reason  harness.TerminalReason
		runErr  error
		findIDs []string
	)
	sess, err := o.opts.NewWorkerSession(in, o.workerSystem(in))
	if err != nil {
		runErr = err
	} else {
		for ev, err := range sess.Prompt(ctx, o.workerTask(in)) {
			if err != nil {
				runErr = err
				break
			}
			switch ev.Kind {
			case harness.KindToolUse:
				if ev.ToolUse != nil {
					o.emit(Event{Kind: "worker_tool", Message: in.Summary + " · " + ev.ToolUse.Name, Intent: &in})
				}
			case harness.KindResult:
				if ev.Terminal != nil {
					result = ev.Terminal.Text
					reason = ev.Terminal.Reason
					if ev.Terminal.Err != nil && runErr == nil {
						runErr = ev.Terminal.Err
					}
				}
			}
		}
		_ = sess.Close()
	}
	if o.opts.FindingsForIntent != nil {
		findIDs = o.opts.FindingsForIntent(in.ID)
	}

	status := StatusDone
	errText := ""
	if runErr != nil {
		status = StatusFailed
		errText = runErr.Error()
	} else if reason != "" && reason != harness.ReasonCompleted {
		status = StatusBlocked
		errText = "worker stopped: " + string(reason)
	}
	result = truncate(strings.TrimSpace(result), 4000)
	if result == "" {
		result = "(no textual result)"
	}

	o.mu.Lock()
	if idx < len(o.state.Intents) {
		cur := o.state.Intents[idx]
		cur.Status = status
		cur.Result = result
		cur.Error = errText
		cur.FindingIDs = findIDs
		cur.UpdatedAt = time.Now().UTC()
		o.state.Intents[idx] = cur
		in = cur
	}
	_ = o.saveLocked()
	o.mu.Unlock()

	if o.opts.Memory != nil {
		o.opts.Memory.RecordIntent(in.Turn, in.Summary, findIDs)
	}
	if status == StatusDone {
		o.emit(Event{Kind: "intent_done", Message: fmt.Sprintf("%s (%d finding(s))", in.Summary, len(findIDs)), Intent: &in})
	} else {
		o.emit(Event{Kind: "intent_" + status, Message: in.Summary + ": " + errText, Intent: &in})
	}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
