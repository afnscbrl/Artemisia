package cli

import (
	"log"
	"sync"

	"github.com/Autumn-27/artemisia/rsi"
)

// rsiRuntime binds the database-free lesson store to one harness session.
type rsiRuntime struct {
	store     *rsi.Store
	extractor *rsi.Extractor
	tracker   *rsi.Tracker
	scope     string
	session   string

	mu        sync.Mutex
	mode      string
	lastBlock string
}

func newRSIRuntime(cfg Config, sessionID, workingDir string) *rsiRuntime {
	mode := rsi.NormalizeMode(cfg.RSIMode)
	if mode == rsi.ModeOff {
		return &rsiRuntime{mode: mode, session: sessionID}
	}
	// Lessons are global by default and generalized so they transfer between
	// projects. An explicit --rsi-scope still isolates a run.
	scope := rsi.AnonymizeScope(cfg.RSIScope)
	store, err := rsi.Open(cfg.RSIStore)
	if err != nil {
		log.Printf("[rsi] disabled: %v", err)
		return &rsiRuntime{mode: rsi.ModeOff, session: sessionID}
	}
	session := rsi.AnonymizeSession(sessionID)
	rt := &rsiRuntime{
		store:   store,
		tracker: rsi.NewTracker(store, scope, session),
		scope:   scope,
		session: session,
		mode:    mode,
	}
	rt.extractor = &rsi.Extractor{
		Store:   store,
		Scope:   scope,
		Session: session,
		AutoAdopt: func() bool {
			return rt.Mode() == rsi.ModeAuto
		},
	}
	return rt
}

func (r *rsiRuntime) enabled() bool {
	return r != nil && r.store != nil && r.Mode() != rsi.ModeOff
}

func (r *rsiRuntime) Mode() string {
	if r == nil {
		return rsi.ModeOff
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mode
}

func (r *rsiRuntime) SetMode(mode string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.mode = rsi.NormalizeMode(mode)
	r.lastBlock = ""
	r.mu.Unlock()
}

func (r *rsiRuntime) Scope() string {
	if r == nil {
		return ""
	}
	return r.scope
}

func (r *rsiRuntime) StorePath() string {
	if r == nil || r.store == nil {
		return ""
	}
	return r.store.Path()
}

func (r *rsiRuntime) BeginTurn(summary string) {
	if !r.enabled() {
		return
	}
	r.tracker.BeginTurn(summary)
}

func (r *rsiRuntime) RecordFinding(f Finding) {
	if !r.enabled() {
		return
	}
	if err := r.extractor.RecordFinding(f.rsiFinding()); err != nil {
		log.Printf("[rsi] record finding: %v", err)
	}
	r.tracker.RecordFinding(f.ID)
}

// ExtractFinding updates RSI lessons for a finding without touching the chat
// turn tracker. Orchestrator workers use this; the orchestrator records the
// intent turn itself.
func (r *rsiRuntime) ExtractFinding(f Finding) {
	if !r.enabled() {
		return
	}
	if err := r.extractor.RecordFinding(f.rsiFinding()); err != nil {
		log.Printf("[rsi] extract finding: %v", err)
	}
}

func (r *rsiRuntime) UpdateFindingStatus(old, updated Finding) {
	if !r.enabled() {
		return
	}
	if err := r.extractor.UpdateFindingStatus(old.rsiFinding(), updated.rsiFinding()); err != nil {
		log.Printf("[rsi] update finding: %v", err)
	}
}

func (r *rsiRuntime) RecordRetest(f Finding, verdict string) error {
	if !r.enabled() {
		return nil
	}
	return r.extractor.RecordRetest(f.rsiFinding(), verdict)
}

func (r *rsiRuntime) MaybeAdopt() []rsi.Lesson {
	if !r.enabled() || r.Mode() != rsi.ModeAuto {
		return nil
	}
	return r.tracker.MaybeAdopt()
}

func (r *rsiRuntime) Adopted() int {
	if r == nil || r.tracker == nil {
		return 0
	}
	return r.tracker.Adopted()
}

// Reminder renders the lessons block once per distinct content. Returning ""
// when nothing changed avoids re-injecting the same memory every turn.
func (r *rsiRuntime) Reminder() string {
	if !r.enabled() {
		return ""
	}
	mode := r.Mode()
	lessons := r.store.Visible(r.scope, mode)
	block, ids := rsi.Render(lessons, 1800)
	if block == "" {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if block == r.lastBlock {
		return ""
	}
	r.lastBlock = block
	if mode == rsi.ModeShadow {
		log.Printf("[rsi] shadow: would inject %d lesson(s): %v", len(ids), ids)
		return ""
	}
	return block
}

// RenderForPrompt returns the current lessons block without the per-turn
// deduplication used by the chat reminder. It is used as the fallback when no
// search query is available.
func (r *rsiRuntime) RenderForPrompt() string {
	if !r.enabled() {
		return ""
	}
	mode := r.Mode()
	if mode == rsi.ModeShadow {
		if block, ids := rsi.Render(r.store.Visible(r.scope, mode), 1800); block != "" {
			log.Printf("[rsi] shadow: would inject %d lesson(s): %v", len(ids), ids)
		}
		return ""
	}
	block, _ := rsi.Render(r.store.Visible(r.scope, mode), 1800)
	return block
}

// SearchForPrompt returns the lessons most relevant to query for a planner or
// worker prompt. Unlike RenderForPrompt it does not dump the global top-N:
// relevance to the current task decides what is injected.
func (r *rsiRuntime) SearchForPrompt(query string, limit int) string {
	if !r.enabled() {
		return ""
	}
	mode := r.Mode()
	if mode == rsi.ModeOff {
		return ""
	}
	if mode == rsi.ModeShadow {
		if block, ids := rsi.Render(r.store.Search(r.scope, mode, query, limit), 1800); block != "" {
			log.Printf("[rsi] shadow: would inject %d matched lesson(s): %v", len(ids), ids)
		}
		return ""
	}
	lessons := r.store.Search(r.scope, mode, query, limit)
	block, _ := rsi.Render(lessons, 1800)
	return block
}

// Search exposes the relevant lessons to the SearchLessons tool. Shadow mode
// never injects them; the operator can still list lessons explicitly.
func (r *rsiRuntime) Search(query string, limit int) []rsi.Lesson {
	if !r.enabled() {
		return nil
	}
	mode := r.Mode()
	if mode == rsi.ModeOff || mode == rsi.ModeShadow {
		return nil
	}
	return r.store.Search(r.scope, mode, query, limit)
}

func (r *rsiRuntime) All() []rsi.Lesson {
	if r == nil || r.store == nil {
		return nil
	}
	return r.store.All(r.scope)
}

// SessionLessons returns only the lessons this session created or strengthened.
// The TUI shows this subset; prompt injection still uses the full global set.
func (r *rsiRuntime) SessionLessons() []rsi.Lesson {
	if r == nil || r.store == nil || r.session == "" {
		return nil
	}
	return r.store.BySession(r.session)
}

func (r *rsiRuntime) Adopt(id string) error {
	if r == nil || r.store == nil {
		return nil
	}
	return r.store.SetStatusSession(id, rsi.StatusAdopted, r.session)
}

func (r *rsiRuntime) Retire(id string) error {
	if r == nil || r.store == nil {
		return nil
	}
	return r.store.SetStatusSession(id, rsi.StatusRetired, r.session)
}
