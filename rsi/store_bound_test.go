package rsi

import (
	"path/filepath"
	"testing"
)

func TestTurnHistoryIsBounded(t *testing.T) {
	s := &Store{
		lessons:   map[string]*Lesson{},
		evidence:  map[string]map[string]bool{},
		sessions:  map[string]map[string]bool{},
		turnKeys:  map[string]bool{},
		turnFinds: map[string]bool{},
	}
	for i := 1; i <= maxTurnEvents+10; i++ {
		s.applyEvent(&Event{Type: "turn", Session: "s", Turn: i, Summary: "direction"})
	}
	if len(s.turns) != maxTurnEvents {
		t.Fatalf("turns=%d, want %d", len(s.turns), maxTurnEvents)
	}
	if s.turns[0].Turn != 11 {
		t.Fatalf("oldest retained turn=%d, want 11", s.turns[0].Turn)
	}
	if len(s.turnKeys) != maxTurnEvents {
		t.Fatalf("turnKeys=%d, want %d", len(s.turnKeys), maxTurnEvents)
	}
}

func TestCompactionPreservesLessonsAndTurns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lessons.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l, _, err := s.UpsertSession("s1", KindPositive, GlobalScope, "idor", "Confirmed idor: x", StatusAdopted)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddEvidenceSession(l.ID, "finding:f1", "s1"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordTurn(GlobalScope, "s1", 1, "enumerate endpoints"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordTurnFinding(GlobalScope, "s1", 1, "f1"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	err = s.compactLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := again.Get(l.ID)
	if !ok || got.Support != 1 || got.Status != StatusAdopted {
		t.Fatalf("lesson lost in compaction: %+v ok=%v", got, ok)
	}
	if len(again.turns) != 1 || !again.turnFinds[turnKey("s1", 1)] {
		t.Fatalf("turn state lost in compaction: turns=%v finds=%v", again.turns, again.turnFinds)
	}
}
