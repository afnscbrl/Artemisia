package orchestrator

import (
	"path/filepath"
	"sort"
	"strings"
)

// CanonicalTarget reduces a working directory and an engagement scope to stable
// comparison keys. The workdir becomes absolute+clean; the scope becomes a
// trimmed, lowercased, order-independent list. Persisted runs record these keys
// so a session id reused against another target is never silently resumed.
func CanonicalTarget(workDir, scope string) (string, string) {
	w := strings.TrimSpace(workDir)
	if w != "" {
		if abs, err := filepath.Abs(w); err == nil {
			w = abs
		}
		w = filepath.Clean(w)
	}
	parts := strings.Split(strings.ToLower(strings.TrimSpace(scope)), ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return w, strings.Join(out, ",")
}

// sameTarget reports whether a persisted state belongs to the current
// engagement. Legacy states that predate WorkDir are allowed through and the
// caller backfills the field.
func sameTarget(st *State, opts Options) bool {
	if st == nil {
		return false
	}
	stWork, stScope := CanonicalTarget(st.WorkDir, st.Scope)
	if stWork == "" {
		return true
	}
	optWork, optScope := CanonicalTarget(opts.WorkDir, opts.Scope)
	return stWork == optWork && stScope == optScope
}
