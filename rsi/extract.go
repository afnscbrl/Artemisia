package rsi

import (
	"fmt"
	"strings"
)

// Extractor turns findings and retests into evidence-gated lessons. It mirrors
// afnscbrl's rules but writes to the JSONL store instead of PostgreSQL.
type Extractor struct {
	Store   *Store
	Scope   string
	Session string
	// AutoAdopt, when non-nil and true, promotes a candidate lesson to adopted
	// once corroboration reaches autoAdoptSupport. This is the Hermes-like
	// cross-session memory: one observation is a candidate, repeated evidence
	// becomes standing guidance. Nil keeps afnscbrl's owner-approval behavior.
	AutoAdopt func() bool
}

// autoAdoptSupport is how many independent evidence rows promote a candidate in
// auto mode. One finds a lead; two corroborate it.
const autoAdoptSupport = 2

func (e *Extractor) maybeAutoAdopt(id string) error {
	if e == nil || e.Store == nil || e.AutoAdopt == nil || !e.AutoAdopt() {
		return nil
	}
	l, ok := e.Store.Get(id)
	if !ok || l.Status != StatusCandidate || l.Support < autoAdoptSupport {
		return nil
	}
	return e.Store.SetStatus(id, StatusAdopted)
}

func positiveAction(f Finding) string {
	return fmt.Sprintf("Confirmed %s: reuse the validated assessment path and evidence gate for this class", classOf(f))
}

func negativeAction(f Finding) string {
	status := strings.ToLower(strings.TrimSpace(f.Status))
	if status == "" {
		status = "unknown"
	}
	return fmt.Sprintf("Do not re-report %s without new mechanics (prior %s)", classOf(f), status)
}

func reproducedAction(f Finding) string {
	return fmt.Sprintf("Reproduced %s on retest: reuse the retest evidence gate", classOf(f))
}

func recheckAction(f Finding, verdict string) string {
	return fmt.Sprintf("Recheck before reporting %s: a prior retest was %s", classOf(f), verdict)
}

func actionFor(kind string, f Finding) string {
	switch kind {
	case KindNegative:
		return negativeAction(f)
	default:
		return positiveAction(f)
	}
}

func cleanedAction(kind string, f Finding) string {
	return Clean(Generalize(actionFor(kind, f)), actionMax)
}

// RecordFinding proposes/strengthens a positive or negative lesson.
func (e *Extractor) RecordFinding(f Finding) error {
	if e == nil || e.Store == nil {
		return nil
	}
	kind := kindForStatus(f.Status)
	if kind == "" {
		return nil
	}
	l, _, err := e.Store.UpsertSession(e.Session, kind, e.Scope, classOf(f), cleanedAction(kind, f), StatusCandidate)
	if err != nil || l == nil {
		return err
	}
	if _, err := e.Store.AddEvidenceSession(l.ID, findingRef(f.ID), e.Session); err != nil {
		return err
	}
	return e.maybeAutoAdopt(l.ID)
}

// UpdateFindingStatus withdraws the old disposition's evidence and records the
// new one. A negative disposition also withdraws retest cautions for the same
// finding.
func (e *Extractor) UpdateFindingStatus(old, updated Finding) error {
	if e == nil || e.Store == nil {
		return nil
	}
	oldKind := kindForStatus(old.Status)
	newKind := kindForStatus(updated.Status)
	if oldKind != "" {
		oldID := lessonID(oldKind, e.Scope, classOf(old), cleanedAction(oldKind, old))
		if _, err := e.Store.Withdraw(oldID, findingRef(old.ID)); err != nil {
			return err
		}
	}
	if newKind != "" {
		l, _, err := e.Store.UpsertSession(e.Session, newKind, e.Scope, classOf(updated), cleanedAction(newKind, updated), StatusCandidate)
		if err != nil {
			return err
		}
		if l != nil {
			if _, err := e.Store.AddEvidenceSession(l.ID, findingRef(updated.ID), e.Session); err != nil {
				return err
			}
			if err := e.maybeAutoAdopt(l.ID); err != nil {
				return err
			}
		}
	}
	if newKind == KindNegative {
		cue := classOf(updated)
		for _, verdict := range []string{"fixed", "inconclusive"} {
			id := lessonID(KindCaution, e.Scope, cue, Clean(recheckAction(updated, verdict), actionMax))
			if _, err := e.Store.Withdraw(id, retestRef(updated.ID, verdict)); err != nil {
				return err
			}
		}
	}
	return nil
}

// RecordRetest records the retest lesson rules:
//   - reproduced on a positive finding  -> positive lesson
//   - fixed/inconclusive on a positive  -> caution lesson
func (e *Extractor) RecordRetest(f Finding, verdict string) error {
	if e == nil || e.Store == nil {
		return nil
	}
	if kindForStatus(f.Status) != KindPositive {
		return nil
	}
	verdict = strings.ToLower(strings.TrimSpace(verdict))
	switch verdict {
	case "reproduced":
		l, _, err := e.Store.UpsertSession(e.Session, KindPositive, e.Scope, classOf(f),
			Clean(Generalize(reproducedAction(f)), actionMax), StatusCandidate)
		if err != nil || l == nil {
			return err
		}
		if _, err := e.Store.AddEvidenceSession(l.ID, retestRef(f.ID, "reproduced"), e.Session); err != nil {
			return err
		}
		return e.maybeAutoAdopt(l.ID)
	case "fixed", "inconclusive":
		l, _, err := e.Store.UpsertSession(e.Session, KindCaution, e.Scope, classOf(f),
			Clean(Generalize(recheckAction(f, verdict)), actionMax), StatusCandidate)
		if err != nil || l == nil {
			return err
		}
		if _, err := e.Store.AddEvidenceSession(l.ID, retestRef(f.ID, verdict), e.Session); err != nil {
			return err
		}
		return e.maybeAutoAdopt(l.ID)
	default:
		return fmt.Errorf("rsi: unknown retest verdict %q (use reproduced|fixed|inconclusive)", verdict)
	}
}

func findingRef(id string) string { return "finding:" + AnonymizeRef(id) }

func retestRef(id, verdict string) string {
	return "retest:" + AnonymizeRef(id) + ":" + verdict
}
