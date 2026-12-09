package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExplicitMissingConfigIsAnError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "artemisia.json"), []byte(`{"provider":"openai","model":"from-cwd"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)

	if _, _, err := loadConfig(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("explicit missing config path was silently ignored")
	}
}
