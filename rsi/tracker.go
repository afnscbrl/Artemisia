package rsi

// Tracker observes the harness turns of one session and periodically asks the
// store to adopt caution lessons from repeated dead-end directions.
type Tracker struct {
	store   *Store
	scope   string
	session string

	turn          int
	adopted       int
	maxPerSession int
}

// NewTracker returns a tracker for one session. maxPerSession caps autonomous
// adoptions, mirroring afnscbrl's rsiAutoMaxPerTask.
func NewTracker(store *Store, scope, session string) *Tracker {
	return &Tracker{store: store, scope: scope, session: session, maxPerSession: 2}
}

// BeginTurn records the user's direction for this turn and returns the turn
// number used to attribute findings.
func (t *Tracker) BeginTurn(summary string) int {
	if t == nil || t.store == nil {
		return 0
	}
	t.turn++
	if Directional(summary) {
		_ = t.store.RecordTurn(t.scope, t.session, t.turn, summary)
	}
	return t.turn
}

// RecordFinding marks the current turn as productive so it does not count as a
// dead end.
func (t *Tracker) RecordFinding(id string) {
	if t == nil || t.store == nil {
		return
	}
	_ = t.store.RecordTurnFinding(t.scope, t.session, t.turn, id)
}

// MaybeAdopt adopts caution lessons for repeated directions with no finding.
// It returns the lessons adopted in this call.
func (t *Tracker) MaybeAdopt() []Lesson {
	if t == nil || t.store == nil {
		return nil
	}
	remaining := t.maxPerSession - t.adopted
	if remaining <= 0 {
		return nil
	}
	adopted, err := t.store.AdoptStagnantSession(t.scope, t.session, remaining)
	if err != nil {
		return nil
	}
	t.adopted += len(adopted)
	return adopted
}

// Adopted returns how many autonomous adoptions this session has made.
func (t *Tracker) Adopted() int {
	if t == nil {
		return 0
	}
	return t.adopted
}
