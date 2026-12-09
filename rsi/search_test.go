package rsi

import (
	"path/filepath"
	"testing"
)

func TestSearchRanksRelevantLessons(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "lessons.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	idor, _, err := store.UpsertSession("s1", KindPositive, GlobalScope, "idor", "Confirmed idor: cross-tenant read on /api/users", StatusAdopted)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddEvidenceSession(idor.ID, "finding:1", "s1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.UpsertSession("s1", KindPositive, GlobalScope, "ssrf", "Confirmed ssrf: fetch metadata service", StatusAdopted); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.UpsertSession("s1", KindCaution, GlobalScope, "dead end", "Do not re-dispatch the same approach", StatusAdopted); err != nil {
		t.Fatal(err)
	}

	got := store.Search(GlobalScope, ModeAuto, "IDOR cross tenant /api/users", 3)
	if len(got) == 0 || got[0].Cue != "idor" {
		t.Fatalf("IDOR search = %+v", got)
	}
	got = store.Search(GlobalScope, ModeAuto, "SSRF metadata service", 3)
	if len(got) == 0 || got[0].Cue != "ssrf" {
		t.Fatalf("SSRF search = %+v", got)
	}
}

func TestSearchRespectsModeScopeAndLimit(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "lessons.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.UpsertSession("s1", KindPositive, GlobalScope, "idor", "Confirmed idor: x", StatusAdopted); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.UpsertSession("s1", KindPositive, GlobalScope, "idor", "Confirmed idor: candidate", StatusCandidate); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.UpsertSession("s1", KindPositive, "project-a", "idor", "Confirmed idor: project", StatusAdopted); err != nil {
		t.Fatal(err)
	}

	auto := store.Search(GlobalScope, ModeAuto, "idor", 10)
	if len(auto) != 1 || auto[0].Action != "Confirmed idor: x" {
		t.Fatalf("auto search = %+v", auto)
	}
	inject := store.Search(GlobalScope, ModeInject, "idor", 10)
	if len(inject) != 2 {
		t.Fatalf("inject search = %+v", inject)
	}
	if got := store.Search(GlobalScope, ModeAuto, "idor", 1); len(got) != 1 {
		t.Fatalf("limit search = %+v", got)
	}
	if got := store.Search("project-a", ModeAuto, "idor", 10); len(got) != 1 || got[0].Action != "Confirmed idor: project" {
		t.Fatalf("scope search = %+v", got)
	}
	if got := store.Search(GlobalScope, ModeAuto, "totally unrelated", 10); len(got) != 0 {
		t.Fatalf("unrelated search = %+v", got)
	}
}
