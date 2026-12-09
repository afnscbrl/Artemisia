package guardrails

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRootSlashAllowsSubpaths(t *testing.T) {
	base := t.TempDir()
	p, err := NewPolicy(Config{
		WorkDir:    "/",
		SessionDir: filepath.Join(base, "sess"),
		HarnessDir: filepath.Join(base, "harness"),
		HomeDir:    filepath.Join(base, "home"),
		Noise:      NewNoise("off"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.underAny("/etc/hosts", []string{"/"}) {
		t.Fatal(`underAny("/etc/hosts", ["/"]) is false`)
	}
	if d := p.CheckPath("Read", "/etc/hosts", false); d.Action != ActionAllow {
		t.Fatalf("read under / denied: %+v", d)
	}
}

func TestSandboxBindsExtraWritableRoots(t *testing.T) {
	s, err := DetectSandbox("auto")
	if err != nil || !s.Enabled {
		t.Skip("bubblewrap not available")
	}
	base := t.TempDir()
	work := filepath.Join(base, "work")
	session := filepath.Join(base, "session")
	home := filepath.Join(base, "home")
	tmp := filepath.Join(base, "tmp")
	extra := filepath.Join(base, "extra")
	for _, d := range []string{work, session, home, tmp, extra} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	marker := filepath.Join(extra, "written.txt")
	cmd := "echo ok > " + marker
	wrapped := s.WrapWithRoots(work, session, home, tmp, []string{extra}, cmd, false)
	if out, err := exec.Command("/bin/bash", "-c", wrapped).CombinedOutput(); err != nil {
		t.Fatalf("sandbox command failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("extra writable root was not bind-mounted: %v", err)
	}
}
