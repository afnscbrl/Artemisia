package rsi

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Event is one line of the append-only RSI log.
type Event struct {
	Type    string    `json:"type"`
	At      time.Time `json:"at"`
	ID      string    `json:"id,omitempty"`
	Kind    string    `json:"kind,omitempty"`
	Scope   string    `json:"scope,omitempty"`
	Cue     string    `json:"cue,omitempty"`
	Action  string    `json:"action,omitempty"`
	Status  string    `json:"status,omitempty"`
	Ref     string    `json:"ref,omitempty"`
	Session string    `json:"session,omitempty"`
	Turn    int       `json:"turn,omitempty"`
	Summary string    `json:"summary,omitempty"`
	Finding string    `json:"finding,omitempty"`
}

type TurnRecord struct {
	Session string
	Turn    int
	Scope   string
	Summary string
	At      time.Time
}

const (
	// maxTurnEvents bounds the in-memory turn history used for stagnation
	// detection; older turns are dropped.
	maxTurnEvents = 5000
	// maxLogBytes triggers a best-effort compaction on Open when the append-only
	// log has grown beyond this size.
	maxLogBytes = 8 << 20
)

// Store is an append-only JSONL lesson/observation log. Multiple sessions may
// append to it; a process-local mutex serializes writers.
type Store struct {
	path string

	mu        sync.Mutex
	loaded    bool
	lessons   map[string]*Lesson
	evidence  map[string]map[string]bool
	sessions  map[string]map[string]bool // session -> lesson ids created/touched
	turns     []TurnRecord
	turnKeys  map[string]bool // retained session\x00turn keys
	turnFinds map[string]bool // session\x00turn
}

// Open loads (or creates on first write) the RSI log at path.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("rsi: empty store path")
	}
	s := &Store{
		path:      path,
		lessons:   map[string]*Lesson{},
		evidence:  map[string]map[string]bool{},
		sessions:  map[string]map[string]bool{},
		turnKeys:  map[string]bool{},
		turnFinds: map[string]bool{},
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	if info, err := os.Stat(s.path); err == nil && info.Size() > maxLogBytes {
		_ = s.compactLocked()
	}
	return s, nil
}

// Path returns the log path.
func (s *Store) Path() string { return s.path }

func (s *Store) load() error {
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.loaded = true
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		s.applyEvent(&ev)
	}
	s.loaded = true
	return sc.Err()
}

func (s *Store) applyEvent(ev *Event) {
	switch ev.Type {
	case "lesson":
		l := s.lessons[ev.ID]
		if l == nil {
			l = &Lesson{ID: ev.ID, CreatedAt: ev.At, UpdatedAt: ev.At}
			s.lessons[ev.ID] = l
			if s.evidence[ev.ID] == nil {
				s.evidence[ev.ID] = map[string]bool{}
			}
		}
		l.Kind = ev.Kind
		l.Scope = ev.Scope
		l.Cue = ev.Cue
		l.Action = ev.Action
		if ev.Status != "" {
			l.Status = ev.Status
		}
		l.UpdatedAt = ev.At
		s.markSessionLocked(ev.ID, ev.Session)
	case "evidence":
		l := s.lessons[ev.ID]
		if l == nil {
			return
		}
		if s.evidence[ev.ID] == nil {
			s.evidence[ev.ID] = map[string]bool{}
		}
		if !s.evidence[ev.ID][ev.Ref] {
			s.evidence[ev.ID][ev.Ref] = true
			if l.Status == StatusRetired {
				l.Status = StatusCandidate
			}
			l.UpdatedAt = ev.At
		}
		s.markSessionLocked(ev.ID, ev.Session)
	case "withdraw":
		if set := s.evidence[ev.ID]; set != nil {
			delete(set, ev.Ref)
			if l := s.lessons[ev.ID]; l != nil && l.Status == StatusCandidate && len(set) == 0 {
				l.Status = StatusRetired
			}
		}
	case "status":
		if l := s.lessons[ev.ID]; l != nil {
			l.Status = ev.Status
			l.UpdatedAt = ev.At
		}
		s.markSessionLocked(ev.ID, ev.Session)
	case "turn":
		key := turnKey(ev.Session, ev.Turn)
		s.turns = append(s.turns, TurnRecord{Session: ev.Session, Turn: ev.Turn, Scope: ev.Scope, Summary: ev.Summary, At: ev.At})
		s.turnKeys[key] = true
		for len(s.turns) > maxTurnEvents {
			old := s.turns[0]
			s.turns = s.turns[1:]
			oldKey := turnKey(old.Session, old.Turn)
			delete(s.turnKeys, oldKey)
			delete(s.turnFinds, oldKey)
		}
	case "turn_finding":
		key := turnKey(ev.Session, ev.Turn)
		if s.turnKeys[key] {
			s.turnFinds[key] = true
		}
	}
}

// markSessionLocked records that a lesson was created or touched by a session,
// so the TUI can show only the lessons learned in the current session.
func (s *Store) markSessionLocked(id, session string) {
	if id == "" || session == "" {
		return
	}
	if s.sessions[session] == nil {
		s.sessions[session] = map[string]bool{}
	}
	s.sessions[session][id] = true
}

func turnKey(session string, turn int) string {
	return session + "\x00" + strconv.Itoa(turn)
}

// compactLocked rewrites the append-only log with the current lessons,
// evidence and the bounded turn history. It is best-effort and only runs from
// Open, before a session starts touching the store.
func (s *Store) compactLocked() error {
	ids := make([]string, 0, len(s.lessons))
	for id := range s.lessons {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b []byte
	appendLine := func(ev Event) {
		if ev.At.IsZero() {
			ev.At = time.Now().UTC()
		}
		raw, err := json.Marshal(ev)
		if err == nil {
			b = append(b, raw...)
			b = append(b, '\n')
		}
	}
	for _, id := range ids {
		l := s.lessons[id]
		appendLine(Event{Type: "lesson", ID: id, Kind: l.Kind, Scope: l.Scope, Cue: l.Cue, Action: l.Action, Status: l.Status, At: l.UpdatedAt})
		refs := make([]string, 0, len(s.evidence[id]))
		for ref := range s.evidence[id] {
			refs = append(refs, ref)
		}
		sort.Strings(refs)
		for _, ref := range refs {
			appendLine(Event{Type: "evidence", ID: id, Ref: ref})
		}
	}
	for _, t := range s.turns {
		appendLine(Event{Type: "turn", Session: t.Session, Turn: t.Turn, Scope: t.Scope, Summary: t.Summary, At: t.At})
	}
	for key := range s.turnFinds {
		parts := strings.SplitN(key, "\x00", 2)
		if len(parts) != 2 {
			continue
		}
		turn, err := strconv.Atoi(parts[1])
		if err != nil {
			continue
		}
		appendLine(Event{Type: "turn_finding", Session: parts[0], Turn: turn})
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) appendLocked(ev Event) error {
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return nil
}

func (s *Store) upsertLocked(kind, scope, cue, action, status, session string) (*Lesson, bool, error) {
	cue = Clean(cue, cueMax)
	action = Clean(action, actionMax)
	if cue == "" || action == "" {
		return nil, false, nil
	}
	id := lessonID(kind, scope, cue, action)
	now := time.Now().UTC()
	l := s.lessons[id]
	if l == nil {
		l = &Lesson{ID: id, Kind: kind, Scope: scope, Cue: cue, Action: action, Status: status, CreatedAt: now, UpdatedAt: now}
		s.lessons[id] = l
		s.evidence[id] = map[string]bool{}
		if err := s.appendLocked(Event{Type: "lesson", ID: id, Kind: kind, Scope: scope, Cue: cue, Action: action, Status: status, Session: session}); err != nil {
			return nil, false, err
		}
		s.markSessionLocked(id, session)
		return l, status == StatusAdopted, nil
	}
	adoptedNow := false
	if status == StatusAdopted && l.Status != StatusAdopted {
		l.Status = StatusAdopted
		l.UpdatedAt = now
		adoptedNow = true
		if err := s.appendLocked(Event{Type: "status", ID: id, Status: StatusAdopted, Session: session}); err != nil {
			return nil, false, err
		}
	}
	s.markSessionLocked(id, session)
	return l, adoptedNow, nil
}

func (s *Store) addEvidenceLocked(id, ref, session string) (bool, error) {
	if ref == "" {
		return false, nil
	}
	l := s.lessons[id]
	if l == nil {
		return false, nil
	}
	if s.evidence[id] == nil {
		s.evidence[id] = map[string]bool{}
	}
	if s.evidence[id][ref] {
		s.markSessionLocked(id, session)
		return false, nil
	}
	if err := s.appendLocked(Event{Type: "evidence", ID: id, Ref: ref, Session: session}); err != nil {
		return false, err
	}
	s.evidence[id][ref] = true
	if l.Status == StatusRetired {
		l.Status = StatusCandidate
	}
	l.UpdatedAt = time.Now().UTC()
	s.markSessionLocked(id, session)
	return true, nil
}

func (s *Store) withdrawLocked(id, ref string) (bool, error) {
	set := s.evidence[id]
	if set == nil || !set[ref] {
		return false, nil
	}
	if err := s.appendLocked(Event{Type: "withdraw", ID: id, Ref: ref}); err != nil {
		return false, err
	}
	delete(set, ref)
	if l := s.lessons[id]; l != nil {
		if l.Status == StatusCandidate && len(set) == 0 {
			l.Status = StatusRetired
		}
		l.UpdatedAt = time.Now().UTC()
	}
	return true, nil
}

// Upsert creates or updates a lesson (without evidence).
func (s *Store) Upsert(kind, scope, cue, action, status string) (*Lesson, bool, error) {
	return s.UpsertSession("", kind, scope, cue, action, status)
}

// UpsertSession is Upsert attributed to a session (for the per-session TUI view).
func (s *Store) UpsertSession(session, kind, scope, cue, action, status string) (*Lesson, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.upsertLocked(kind, scope, cue, action, status, session)
}

// AddEvidence attaches a deduplicated evidence reference to a lesson.
func (s *Store) AddEvidence(id, ref string) (bool, error) {
	return s.AddEvidenceSession(id, ref, "")
}

// AddEvidenceSession is AddEvidence attributed to a session.
func (s *Store) AddEvidenceSession(id, ref, session string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addEvidenceLocked(id, ref, session)
}

// Withdraw removes an evidence reference.
func (s *Store) Withdraw(id, ref string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withdrawLocked(id, ref)
}

// SetStatus changes a lesson status.
func (s *Store) SetStatus(id, status string) error {
	return s.SetStatusSession(id, status, "")
}

// SetStatusSession is SetStatus attributed to a session.
func (s *Store) SetStatusSession(id, status, session string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.lessons[id]
	if l == nil {
		return fmt.Errorf("rsi: unknown lesson %s", id)
	}
	if err := s.appendLocked(Event{Type: "status", ID: id, Status: status, Session: session}); err != nil {
		return err
	}
	l.Status = status
	l.UpdatedAt = time.Now().UTC()
	s.markSessionLocked(id, session)
	return nil
}

// Get returns one lesson with its live support/evidence.
func (s *Store) Get(id string) (Lesson, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.lessons[id]
	if l == nil {
		return Lesson{}, false
	}
	return s.copyLocked(l), true
}

func (s *Store) copyLocked(l *Lesson) Lesson {
	cp := *l
	cp.Support = len(s.evidence[l.ID])
	cp.Evidence = make([]string, 0, len(s.evidence[l.ID]))
	for ref := range s.evidence[l.ID] {
		cp.Evidence = append(cp.Evidence, ref)
	}
	sort.Strings(cp.Evidence)
	return cp
}

// AdoptCaution records (or strengthens) an adopted caution lesson.
func (s *Store) AdoptCaution(scope, cue, action string, refs []string) (Lesson, bool, error) {
	return s.AdoptCautionSession(scope, "", cue, action, refs)
}

// AdoptCautionSession is AdoptCaution attributed to a session.
func (s *Store) AdoptCautionSession(scope, session, cue, action string, refs []string) (Lesson, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, adoptedNow, err := s.upsertLocked(KindCaution, scope, cue, action, StatusAdopted, session)
	if err != nil || l == nil {
		return Lesson{}, false, err
	}
	added := false
	for _, ref := range refs {
		ok, err := s.addEvidenceLocked(l.ID, ref, session)
		if err != nil {
			return Lesson{}, false, err
		}
		added = added || ok
	}
	return s.copyLocked(l), adoptedNow || added, nil
}

// RecordTurn appends one turn direction.
func (s *Store) RecordTurn(scope, session string, turn int, summary string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	summary = SafeTopic(summary)
	ev := Event{Type: "turn", Scope: scope, Session: session, Turn: turn, Summary: summary}
	if err := s.appendLocked(ev); err != nil {
		return err
	}
	s.applyEvent(&ev)
	return nil
}

// RecordTurnFinding marks that a turn produced a finding.
func (s *Store) RecordTurnFinding(scope, session string, turn int, findingID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev := Event{Type: "turn_finding", Scope: scope, Session: session, Turn: turn, Finding: AnonymizeRef(findingID)}
	if err := s.appendLocked(ev); err != nil {
		return err
	}
	s.applyEvent(&ev)
	return nil
}

// Visible returns the lessons relevant to scope under mode: adopted only in
// auto, every non-retired lesson in inject/shadow, nothing in off.
func (s *Store) Visible(scope, mode string) []Lesson {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mode == ModeOff {
		return nil
	}
	var out []Lesson
	for _, l := range s.lessons {
		if l.Scope != "" && l.Scope != scope {
			continue
		}
		switch mode {
		case ModeAuto:
			if l.Status != StatusAdopted {
				continue
			}
		default:
			if l.Status == StatusRetired {
				continue
			}
		}
		out = append(out, s.copyLocked(l))
	}
	rank := map[string]int{KindPositive: 0, KindNegative: 1, KindCaution: 2}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Kind] != rank[out[j].Kind] {
			return rank[out[i].Kind] < rank[out[j].Kind]
		}
		if out[i].Support != out[j].Support {
			return out[i].Support > out[j].Support
		}
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// All returns every non-retired lesson in scope (for the /rsi listing).
func (s *Store) All(scope string) []Lesson {
	return s.Visible(scope, ModeInject)
}

// AdoptStagnant turns repeated finished directions with no finding into adopted
// caution lessons. It returns the lessons newly adopted in this call, capped at
// max. It is the harness equivalent of afnscbrl's Loop B+ adoption.
func (s *Store) AdoptStagnant(scope string, max int) ([]Lesson, error) {
	return s.AdoptStagnantSession(scope, "", max)
}

// AdoptStagnantSession is AdoptStagnant attributed to a session. Directions are
// generalized before grouping so dead-ends carry over between projects.
func (s *Store) AdoptStagnantSession(scope, session string, max int) ([]Lesson, error) {
	if max <= 0 {
		max = 2
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	type group struct {
		summary string
		rows    []TurnRecord
	}
	groups := map[string]*group{}
	var order []string
	for _, t := range s.turns {
		if t.Scope != scope {
			continue
		}
		general := Generalize(t.Summary)
		norm := NormalizeDirection(general)
		if norm == "" {
			continue
		}
		g := groups[norm]
		if g == nil {
			g = &group{summary: general}
			groups[norm] = g
			order = append(order, norm)
		}
		g.rows = append(g.rows, t)
	}

	adoptedCues := map[string]bool{}
	for _, l := range s.lessons {
		if l.Kind == KindCaution && l.Status == StatusAdopted {
			adoptedCues[NormalizeDirection(Generalize(l.Cue))] = true
		}
	}

	var adopted []Lesson
	for _, norm := range order {
		g := groups[norm]
		if len(g.rows) < 3 || adoptedCues[norm] {
			continue
		}
		produced := false
		refs := make([]string, 0, len(g.rows))
		for _, r := range g.rows {
			if s.turnFinds[turnKey(r.Session, r.Turn)] {
				produced = true
				break
			}
			refs = append(refs, fmt.Sprintf("turn:%s:%d", r.Session, r.Turn))
		}
		if produced {
			continue
		}
		action := "This direction repeatedly produced no finding: do not re-dispatch the same approach; change hypothesis class or gather the missing evidence first."
		l, adoptedNow, err := s.upsertLocked(KindCaution, scope, g.summary, action, StatusAdopted, session)
		if err != nil {
			return adopted, err
		}
		if l == nil {
			continue
		}
		for _, ref := range refs {
			if _, err := s.addEvidenceLocked(l.ID, ref, session); err != nil {
				return adopted, err
			}
		}
		if adoptedNow {
			adoptedCues[norm] = true
			adopted = append(adopted, s.copyLocked(l))
			if len(adopted) >= max {
				break
			}
		}
	}
	return adopted, nil
}

// BySession returns the non-retired lessons that were created or strengthened by
// one session. The TUI uses it to show only what this session learned, while the
// prompts still draw on the full global lesson set.
func (s *Store) BySession(session string) []Lesson {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := s.sessions[session]
	if len(ids) == 0 {
		return nil
	}
	out := make([]Lesson, 0, len(ids))
	for id := range ids {
		l := s.lessons[id]
		if l == nil || l.Status == StatusRetired {
			continue
		}
		out = append(out, s.copyLocked(l))
	}
	sortLessons(out)
	return out
}

func sortLessons(out []Lesson) {
	rank := map[string]int{KindPositive: 0, KindNegative: 1, KindCaution: 2}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Kind] != rank[out[j].Kind] {
			return rank[out[i].Kind] < rank[out[j].Kind]
		}
		if out[i].Support != out[j].Support {
			return out[i].Support > out[j].Support
		}
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].ID < out[j].ID
	})
}
