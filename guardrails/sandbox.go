package guardrails

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Sandbox wraps Bash commands in bubblewrap when it is available. The root
// filesystem is read-only; only the working directory and the session sandbox
// are writable. HOME/TMPDIR point at session-owned directories.
type Sandbox struct {
	Mode      string
	Enabled   bool
	Available bool
	Path      string
}

// DetectSandbox resolves the sandbox mode: off, auto (default) or on.
func DetectSandbox(mode string) (*Sandbox, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "auto"
	}
	s := &Sandbox{Mode: mode}
	if mode == "off" {
		return s, nil
	}
	path, err := exec.LookPath("bwrap")
	if err != nil {
		if mode == "on" {
			return nil, errors.New("sandbox=on but bubblewrap (bwrap) is not installed")
		}
		return s, nil
	}
	s.Path = path
	s.Available = true
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", "/bin/true")
	if err := cmd.Run(); err == nil {
		s.Enabled = true
	} else if mode == "on" {
		return nil, errors.New("sandbox=on but bubblewrap cannot create the namespace: " + err.Error())
	}
	return s, nil
}

// Wrap returns the command wrapped in bwrap, or the original command when the
// sandbox is disabled.
func (s *Sandbox) Wrap(workDir, sessionDir, sandboxHome, sandboxTmp, command string, offline bool) string {
	return s.WrapWithRoots(workDir, sessionDir, sandboxHome, sandboxTmp, nil, command, offline)
}

// WrapWithRoots is Wrap plus extra writable roots (--allow-path and roots added
// live in the Guardrails tab). They are bind-mounted read-write after the
// read-only root so tools can actually use them.
func (s *Sandbox) WrapWithRoots(workDir, sessionDir, sandboxHome, sandboxTmp string, extraRoots []string, command string, offline bool) string {
	if s == nil || !s.Enabled {
		return command
	}
	for _, d := range []string{sandboxHome, sandboxTmp} {
		_ = os.MkdirAll(d, 0o755)
	}
	args := []string{
		s.Path,
		"--die-with-parent",
		"--new-session",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--tmpfs", "/tmp",
		"--tmpfs", "/home",
		"--tmpfs", "/root",
	}
	if workDir != "" && workDir != "/" {
		args = append(args, "--bind", workDir, workDir)
	}
	if sessionDir != "" {
		args = append(args, "--bind", sessionDir, sessionDir)
	}
	args = append(args, "--bind", sandboxHome, sandboxHome)
	args = append(args, "--bind", sandboxTmp, sandboxTmp)
	seen := map[string]bool{workDir: true, sessionDir: true, sandboxHome: true, sandboxTmp: true}
	for _, root := range extraRoots {
		if root == "" || root == string(os.PathSeparator) || seen[root] {
			continue
		}
		if _, err := os.Stat(root); err != nil {
			continue
		}
		seen[root] = true
		args = append(args, "--bind", root, root)
	}
	args = append(args, "--chdir", workDir)
	args = append(args, "--setenv", "HOME", sandboxHome)
	args = append(args, "--setenv", "TMPDIR", sandboxTmp)
	args = append(args, "--setenv", "TMP", sandboxTmp)
	args = append(args, "--setenv", "TEMP", sandboxTmp)
	if offline {
		args = append(args, "--unshare-net")
	}
	args = append(args, "--", "/bin/bash", "-lc", command)
	return strings.Join(shellQuoteAll(args), " ")
}

func shellQuoteAll(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = shellQuote(a)
	}
	return out
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n\r'\"\\$`!*?[](){};&|<>#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// SandboxInfo is a short human-readable status for the banner.
func (s *Sandbox) SandboxInfo() string {
	if s == nil {
		return "off"
	}
	if s.Enabled {
		return "bwrap"
	}
	if s.Mode == "off" {
		return "off"
	}
	return "unavailable (guards only)"
}
