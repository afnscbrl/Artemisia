package cli

import (
	"io/fs"
	"path/filepath"
	"strings"
)

// repoProfile is a cheap, bounded size estimate of the target tree. It never
// reads file contents: it counts source files and sums their sizes, so startup
// stays fast even on a large tree.
type repoProfile struct {
	SourceFiles int
	SourceBytes int64
	Mobile      bool
}

// scanRepo walks the working tree (skipping dependency/build/vendor dirs and
// dotdirs, capped) and returns a size profile.
func scanRepo(root string) repoProfile {
	p := repoProfile{}
	if strings.TrimSpace(root) == "" {
		root = "."
	}
	visited := 0
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if visited++; visited > 20000 {
			return fs.SkipAll
		}
		if d.IsDir() {
			if path != root {
				name := strings.ToLower(d.Name())
				if skipSourceDirs[name] || strings.HasPrefix(name, ".") {
					return fs.SkipDir
				}
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		if strings.HasSuffix(name, ".apk") || strings.HasSuffix(name, ".aab") || strings.HasSuffix(name, ".ipa") {
			p.Mobile = true
		}
		if sourceExtensions[strings.ToLower(filepath.Ext(name))] {
			p.SourceFiles++
			if info, err := d.Info(); err == nil {
				p.SourceBytes += info.Size()
			}
		}
		return nil
	})
	return p
}

// engagementBudget sizes the initial autonomous run to the target: more rounds
// and a larger total intent budget for bigger surfaces. Exhaustive mode grows
// both budgets until every testable source file is reviewed, so these are starting
// estimates, not stop conditions. The per-round intent count is NOT fixed here —
// the planner chooses what each round needs. An explicit --rounds /
// --max-intents overrides the initial estimate.
func engagementBudget(root, contextText string, overrideRounds, overrideTotal int) (rounds, total int) {
	p := scanRepo(root)
	contextLines := strings.Count(contextText, "\n")

	switch {
	case p.Mobile:
		rounds, total = 4, 12
	case p.SourceFiles == 0:
		rounds, total = 2, 4
	case p.SourceFiles <= 20:
		rounds, total = 2, 6
	case p.SourceFiles <= 80:
		rounds, total = 3, 10
	case p.SourceFiles <= 300:
		rounds, total = 5, 18
	case p.SourceFiles <= 1200:
		rounds, total = 7, 28
	default:
		rounds, total = 9, 40
	}

	// More source volume and a richer recon context mean more surface to cover.
	if p.SourceBytes > 2<<20 && total < 40 {
		total += 4
	}
	if contextLines > 40 && total < 40 {
		total += 2
	}

	rounds = clampInt(rounds, 1, 12)
	total = clampInt(total, 2, 60)
	if overrideRounds > 0 {
		rounds = clampInt(overrideRounds, 1, 100)
	}
	if overrideTotal > 0 {
		total = clampInt(overrideTotal, 1, 500)
	}
	return rounds, total
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
