package rsi

import (
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lessons.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return s, path
}

func TestNormalizeDirectionGroupsIDs(t *testing.T) {
	a := NormalizeDirection("Enumerate endpoints on https://target/api/v2")
	b := NormalizeDirection("enumerate endpoints on https://target/api/v9")
	if a != b {
		t.Fatalf("digits did not normalize: %q != %q", a, b)
	}
}

func TestExtractFindingAndWithdrawOnStatusChange(t *testing.T) {
	s, _ := newTestStore(t)
	ex := &Extractor{Store: s, Scope: "dir:/work"}
	f := Finding{ID: "f1", Title: "IDOR on /users", VulnClass: "idor", Status: "confirmed"}
	if err := ex.RecordFinding(f); err != nil {
		t.Fatal(err)
	}
	posID := lessonID(KindPositive, ex.Scope, classOf(f), cleanedAction(KindPositive, f))
	pos, ok := s.Get(posID)
	if !ok || pos.Support != 1 || pos.Status != StatusCandidate {
		t.Fatalf("positive lesson = %+v ok=%v", pos, ok)
	}

	updated := f
	updated.Status = "false_positive"
	if err := ex.UpdateFindingStatus(f, updated); err != nil {
		t.Fatal(err)
	}
	pos, _ = s.Get(posID)
	if pos.Support != 0 || pos.Status != StatusRetired {
		t.Fatalf("positive after negative disposition = %+v", pos)
	}
	negID := lessonID(KindNegative, ex.Scope, classOf(updated), cleanedAction(KindNegative, updated))
	neg, ok := s.Get(negID)
	if !ok || neg.Support != 1 || neg.Kind != KindNegative {
		t.Fatalf("negative lesson = %+v ok=%v", neg, ok)
	}

	// Re-confirming restores the positive evidence and retires the negative one.
	confirmed := updated
	confirmed.Status = "confirmed"
	if err := ex.UpdateFindingStatus(updated, confirmed); err != nil {
		t.Fatal(err)
	}
	pos, _ = s.Get(posID)
	if pos.Support != 1 {
		t.Fatalf("positive support after re-confirm = %d", pos.Support)
	}
	neg, _ = s.Get(negID)
	if neg.Support != 0 || neg.Status != StatusRetired {
		t.Fatalf("negative after re-confirm = %+v", neg)
	}
}

func TestRecordRetestRules(t *testing.T) {
	s, _ := newTestStore(t)
	ex := &Extractor{Store: s, Scope: "dir:/work"}
	f := Finding{ID: "f2", Title: "SSRF in webhook", VulnClass: "ssrf", Status: "confirmed"}
	if err := ex.RecordRetest(f, "reproduced"); err != nil {
		t.Fatal(err)
	}
	repID := lessonID(KindPositive, ex.Scope, classOf(f), Clean(reproducedAction(f), actionMax))
	if l, ok := s.Get(repID); !ok || l.Support != 1 {
		t.Fatalf("reproduced lesson = %+v ok=%v", l, ok)
	}
	if err := ex.RecordRetest(f, "fixed"); err != nil {
		t.Fatal(err)
	}
	cauID := lessonID(KindCaution, ex.Scope, classOf(f), Clean(recheckAction(f, "fixed"), actionMax))
	if l, ok := s.Get(cauID); !ok || l.Support != 1 || l.Kind != KindCaution {
		t.Fatalf("caution lesson = %+v ok=%v", l, ok)
	}
	if err := ex.RecordRetest(f, "nonsense"); err == nil {
		t.Fatal("unknown verdict should fail")
	}
}

func TestAdoptStagnantDirections(t *testing.T) {
	s, _ := newTestStore(t)
	scope := "dir:/work"
	for i := 1; i <= 3; i++ {
		if err := s.RecordTurn(scope, "s1", i, "Enumerate endpoints on https://t/api/"+itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	adopted, err := s.AdoptStagnant(scope, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(adopted) != 1 || adopted[0].Status != StatusAdopted || adopted[0].Support != 3 {
		t.Fatalf("adopted = %+v", adopted)
	}
	// A fourth repeat of an already-adopted direction must not create a duplicate.
	_ = s.RecordTurn(scope, "s1", 4, "Enumerate endpoints on https://t/api/4")
	if again, _ := s.AdoptStagnant(scope, 2); len(again) != 0 {
		t.Fatalf("duplicate caution adopted: %+v", again)
	}
	// A finding on one of the turns disarms the direction.
	s2, _ := newTestStore(t)
	for i := 1; i <= 3; i++ {
		_ = s2.RecordTurn(scope, "s2", i, "Test checkout on https://t/cart/"+itoa(i))
	}
	_ = s2.RecordTurnFinding(scope, "s2", 2, "f9")
	adopted, _ = s2.AdoptStagnant(scope, 2)
	if len(adopted) != 0 {
		t.Fatalf("productive direction must not be adopted: %+v", adopted)
	}
}

func TestGenericPromptsDoNotAdopt(t *testing.T) {
	s, _ := newTestStore(t)
	tr := NewTracker(s, "dir:/work", "s")
	for i := 0; i < 3; i++ {
		tr.BeginTurn("continue")
	}
	if adopted := tr.MaybeAdopt(); len(adopted) != 0 {
		t.Fatalf("generic prompts adopted: %+v", adopted)
	}
}

func TestAdoptStagnantCapsPerCall(t *testing.T) {
	s, _ := newTestStore(t)
	scope := "dir:/work"
	for _, topic := range []string{"alpha", "beta", "gamma"} {
		for i := 1; i <= 3; i++ {
			_ = s.RecordTurn(scope, "s", i, topic+" "+itoa(i))
		}
	}
	adopted, err := s.AdoptStagnant(scope, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(adopted) != 2 {
		t.Fatalf("adopted %d, want cap 2", len(adopted))
	}
}

func TestRenderPriorOutcomesAndUTF8Safe(t *testing.T) {
	lessons := []Lesson{
		{ID: "l1", Kind: KindPositive, Cue: "xss\x00", Action: "Confirmed xss: " + strings.Repeat("验", 60), Support: 2},
		{ID: "l2", Kind: KindNegative, Cue: "ssrf", Action: "Do not\nre-report", Support: 1},
	}
	block, ids := Render(lessons, 400)
	if block == "" || len(ids) == 0 {
		t.Fatal("expected a rendered block")
	}
	if !strings.Contains(block, "Prior outcomes") {
		t.Fatalf("missing data-not-instructions header: %s", block)
	}
	if strings.Contains(block, "\x00") {
		t.Fatalf("control character survived: %q", block)
	}
	if !utf8.ValidString(block) {
		t.Fatal("rendered block is not valid UTF-8")
	}
}

func TestStorePersistsAcrossOpen(t *testing.T) {
	s, path := newTestStore(t)
	ex := &Extractor{Store: s, Scope: "dir:/work"}
	f := Finding{ID: "f3", Title: "Reflected XSS", VulnClass: "xss", Status: "confirmed"}
	if err := ex.RecordFinding(f); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AdoptCaution("dir:/work", "stuck", "change approach", []string{"turn:s:1"}); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	all := reopened.All("dir:/work")
	if len(all) != 2 {
		t.Fatalf("reopened lessons = %d, want 2: %+v", len(all), all)
	}
	adopted := reopened.Visible("dir:/work", ModeAuto)
	if len(adopted) != 1 || adopted[0].Cue != "stuck" {
		t.Fatalf("auto-visible = %+v", adopted)
	}
}

func TestGeneralizeStripsProjectSpecifics(t *testing.T) {
	in := "IDOR on https://api.acme.com/users/42 for bob@acme.com from 10.1.2.3 in /srv/app/handler.go id deadbeef12345678"
	got := Generalize(in)
	for _, bad := range []string{"acme.com", "10.1.2.3", "bob@", "users/42", "handler.go", "deadbeef12345678"} {
		if strings.Contains(got, bad) {
			t.Fatalf("generalize kept %q in %q", bad, got)
		}
	}
	for _, want := range []string{"<url>", "<email>", "<ip>", "<path>", "<id>"} {
		if !strings.Contains(got, want) {
			t.Fatalf("generalize missing %q in %q", want, got)
		}
	}
}

func TestGlobalLessonsDedupAndPerSessionView(t *testing.T) {
	s, _ := newTestStore(t)
	auto := true
	ex1 := &Extractor{Store: s, Scope: GlobalScope, Session: "s1", AutoAdopt: func() bool { return auto }}
	ex2 := &Extractor{Store: s, Scope: GlobalScope, Session: "s2", AutoAdopt: func() bool { return auto }}

	// Two project-specific findings of the same class must fold into one lesson.
	if err := ex1.RecordFinding(Finding{ID: "f1", Title: "IDOR on /users/1", VulnClass: "idor", Status: "confirmed"}); err != nil {
		t.Fatal(err)
	}
	if err := ex2.RecordFinding(Finding{ID: "f2", Title: "IDOR on /api/accounts/9", VulnClass: "idor", Status: "confirmed"}); err != nil {
		t.Fatal(err)
	}
	all := s.Visible(GlobalScope, ModeInject)
	if len(all) != 1 {
		t.Fatalf("lessons = %d, want 1 (deduped): %+v", len(all), all)
	}
	if all[0].Support != 2 || all[0].Status != StatusAdopted {
		t.Fatalf("expected adopted support 2: %+v", all[0])
	}
	if got := s.BySession("s1"); len(got) != 1 {
		t.Fatalf("s1 lessons = %d, want 1", len(got))
	}
	if got := s.BySession("s2"); len(got) != 1 {
		t.Fatalf("s2 lessons = %d, want 1", len(got))
	}
	if got := s.BySession("other"); len(got) != 0 {
		t.Fatalf("unrelated session saw %d lessons", len(got))
	}
}

func TestBySessionPersistsAcrossOpen(t *testing.T) {
	s, path := newTestStore(t)
	ex := &Extractor{Store: s, Scope: GlobalScope, Session: "sess-x"}
	if err := ex.RecordFinding(Finding{ID: "f1", Title: "SSRF on /fetch", VulnClass: "ssrf", Status: "confirmed"}); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.BySession("sess-x"); len(got) != 1 || got[0].Cue != "ssrf" {
		t.Fatalf("session lessons after reopen = %+v", got)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestAutoAdoptOnCorroboration(t *testing.T) {
	s, _ := newTestStore(t)
	auto := true
	ex := &Extractor{Store: s, Scope: "dir:/work", AutoAdopt: func() bool { return auto }}
	id := lessonID(KindPositive, ex.Scope, "xss", cleanedAction(KindPositive, Finding{ID: "f1", Title: "Reflected XSS", VulnClass: "xss", Status: "confirmed"}))

	f1 := Finding{ID: "f1", Title: "Reflected XSS", VulnClass: "xss", Status: "confirmed"}
	if err := ex.RecordFinding(f1); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.Get(id); l.Status != StatusCandidate {
		t.Fatalf("one observation adopted too early: %+v", l)
	}
	f2 := Finding{ID: "f2", Title: "Reflected XSS", VulnClass: "xss", Status: "confirmed"}
	if err := ex.RecordFinding(f2); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.Get(id); l.Status != StatusAdopted || l.Support != 2 {
		t.Fatalf("corroborated lesson = %+v, want adopted support 2", l)
	}

	// With auto-adoption off, corroboration stays a candidate.
	auto = false
	s2, _ := newTestStore(t)
	ex2 := &Extractor{Store: s2, Scope: "dir:/work", AutoAdopt: func() bool { return auto }}
	_ = ex2.RecordFinding(f1)
	_ = ex2.RecordFinding(f2)
	id2 := lessonID(KindPositive, ex2.Scope, "xss", cleanedAction(KindPositive, f1))
	if l, _ := s2.Get(id2); l.Status != StatusCandidate {
		t.Fatalf("auto off adopted a lesson: %+v", l)
	}
}
