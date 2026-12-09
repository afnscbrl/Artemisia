package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func writeSourceFiles(t *testing.T, dir string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d.go", i)), []byte("package x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEngagementBudgetScalesWithRepo(t *testing.T) {
	small := t.TempDir()
	writeSourceFiles(t, small, 5)
	big := t.TempDir()
	writeSourceFiles(t, big, 400)

	rs, ts := engagementBudget(small, "", 0, 0)
	rb, tb := engagementBudget(big, "", 0, 0)
	if rb <= rs || tb <= ts {
		t.Fatalf("budget did not grow with repo size: small=(%d rounds,%d intents) big=(%d,%d)", rs, ts, rb, tb)
	}
}

func TestEngagementBudgetOverrides(t *testing.T) {
	dir := t.TempDir()
	writeSourceFiles(t, dir, 5)
	r, total := engagementBudget(dir, "", 9, 50)
	if r != 9 || total != 50 {
		t.Fatalf("overrides = (%d,%d), want (9,50)", r, total)
	}
}

func TestEngagementBudgetMobile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.apk"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, total := engagementBudget(dir, "", 0, 0)
	if r < 4 || total < 12 {
		t.Fatalf("mobile budget too small: (%d,%d)", r, total)
	}
}
