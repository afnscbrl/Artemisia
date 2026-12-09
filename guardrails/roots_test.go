package guardrails

import (
	"path/filepath"
	"testing"
)

func TestAddRootsLiveAndRelative(t *testing.T) {
	p, work := testPolicy(t, nil)

	extra := t.TempDir()
	target := filepath.Join(extra, "x.txt")

	if d := p.CheckPath("Write", target, true); d.Action != ActionDeny {
		t.Fatalf("write outside roots should be denied first: %+v", d)
	}
	if d := p.CheckPath("Read", target, false); d.Action != ActionDeny {
		t.Fatalf("read outside roots should be denied first: %+v", d)
	}

	root, err := p.AddWriteRoot(extra)
	if err != nil {
		t.Fatal(err)
	}
	if root != extra {
		t.Fatalf("normalised root=%q, want %q", root, extra)
	}
	if d := p.CheckPath("Write", target, true); d.Action != ActionAllow {
		t.Fatalf("writable root not applied: %+v", d)
	}

	// Adding a write root does not silently grant a read root.
	if d := p.CheckPath("Read", target, false); d.Action != ActionDeny {
		t.Fatalf("read should still be denied without a read root: %+v", d)
	}
	if _, err := p.AddReadRoot(extra); err != nil {
		t.Fatal(err)
	}
	if d := p.CheckPath("Read", target, false); d.Action != ActionAllow {
		t.Fatalf("readable root not applied: %+v", d)
	}

	// Duplicate add is a no-op.
	before := len(p.WritableRoots())
	if _, err := p.AddWriteRoot(extra); err != nil {
		t.Fatal(err)
	}
	if got := len(p.WritableRoots()); got != before {
		t.Fatalf("duplicate root added: %d -> %d", before, got)
	}

	// Relative roots resolve against the working directory.
	rel, err := p.AddReadRoot("sub")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(work, "sub"); rel != want {
		t.Fatalf("relative root=%q, want %q", rel, want)
	}

	if _, err := p.AddWriteRoot("   "); err == nil {
		t.Fatal("blank root should be rejected")
	}
}
