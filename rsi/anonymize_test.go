package rsi

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestLessonsDoNotRetainFindingData(t *testing.T) {
	s, path := newTestStore(t)
	ex := &Extractor{Store: s, Scope: GlobalScope}
	f := Finding{
		ID:        "f1",
		Title:     "IDOR for Acme Corp (john.doe@acme.com, +55 11 99999-9999) at https://acme.example/users/42",
		Summary:   "tenant acme-corp exposed user john.doe",
		VulnClass: "Acme Corp IDOR",
		Status:    "confirmed",
	}
	if err := ex.RecordFinding(f); err != nil {
		t.Fatal(err)
	}
	lessons := s.Visible(GlobalScope, ModeInject)
	if len(lessons) != 1 {
		t.Fatalf("lessons = %+v", lessons)
	}
	got := lessons[0].Cue + " " + lessons[0].Action
	for _, bad := range []string{"Acme", "acme", "Corp", "john", "99999", "acme.example", "users/42"} {
		if strings.Contains(got, bad) {
			t.Fatalf("lesson leaked %q: %q", bad, got)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"Acme", "acme", "john", "99999", "acme.example", "users/42"} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("JSONL log leaked %q: %s", bad, raw)
		}
	}
}

func TestTurnsAreAnonymizedBeforeStorage(t *testing.T) {
	s, path := newTestStore(t)
	if err := s.RecordTurn(GlobalScope, "s1", 1, "Enumerate endpoints for Acme Corp as john.doe@acme.com at https://acme.example/api/42"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"Acme", "acme", "john", "42", "acme.example"} {
			if strings.Contains(ev.Summary, bad) {
				t.Fatalf("turn log leaked %q: %+v", bad, ev)
			}
		}
	}
	if len(s.turns) != 1 || strings.Contains(s.turns[0].Summary, "john") {
		t.Fatalf("in-memory turn leaked: %+v", s.turns)
	}
}

func TestSanitizeClassKeepsOnlySafeVocabulary(t *testing.T) {
	cases := map[string]string{
		"Acme Corp IDOR":   "idor",
		"business-logic":   "business-logic",
		"john.doe":         "issue",
		"SSRF metadata":    "ssrf-metadata",
		"tenant=acme idor": "tenant-idor",
	}
	for in, want := range cases {
		if got := SanitizeClass(in); got != want {
			t.Errorf("SanitizeClass(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestAnonymizeSessionIsStableAndOpaque(t *testing.T) {
	first := AnonymizeSession("client-acme/session-42")
	second := AnonymizeSession("client-acme/session-42")
	if first != second || !strings.HasPrefix(first, "sess-") {
		t.Fatalf("session = %q / %q", first, second)
	}
	if strings.Contains(first, "acme") || strings.Contains(first, "42") || strings.Contains(first, "client") {
		t.Fatalf("session leaked: %q", first)
	}
	if AnonymizeSession("") != "" {
		t.Fatal("empty session was altered")
	}
}

func TestAnonymizeScopeIsStableAndOpaque(t *testing.T) {
	first := AnonymizeScope("Acme Corp / client-42")
	second := AnonymizeScope("Acme Corp / client-42")
	if first != second || !strings.HasPrefix(first, "scope-") {
		t.Fatalf("scope = %q / %q", first, second)
	}
	if strings.Contains(first, "acme") || strings.Contains(first, "Acme") || strings.Contains(first, "42") {
		t.Fatalf("scope leaked: %q", first)
	}
	if AnonymizeScope("") != GlobalScope || AnonymizeScope(GlobalScope) != GlobalScope {
		t.Fatal("global scope was altered")
	}
}

func TestGeneralizeRedactsCommonIdentifiers(t *testing.T) {
	in := "user=john.doe company=Acme client=Contoso email=john@acme.com " +
		"Authorization: Bearer abcdefghijklmnop 550e8400-e29b-41d4-a716-446655440000 " +
		"+55 (11) 99999-9999 deadbeef12345678"
	got := Generalize(in)
	for _, bad := range []string{"john", "Acme", "Contoso", "john@acme.com", "abcdefghijklmnop",
		"550e8400", "99999", "deadbeef12345678"} {
		if strings.Contains(got, bad) {
			t.Fatalf("Generalize kept %q in %q", bad, got)
		}
	}
}

func TestSafeTopicFallbackIsOpaque(t *testing.T) {
	got := SafeTopic("Acme Corp internal launch")
	if strings.Contains(strings.ToLower(got), "acme") || strings.Contains(strings.ToLower(got), "launch") {
		t.Fatalf("unsafe topic = %q", got)
	}
	if !strings.HasPrefix(got, "direction-") {
		t.Fatalf("fallback = %q", got)
	}
}
