package rsi

import (
	"regexp"
	"sort"
	"strings"
)

var searchTokenRE = regexp.MustCompile(`[a-z0-9]+`)

var searchStopWords = map[string]bool{
	"a": true, "an": true, "and": true, "are": true, "as": true, "at": true,
	"be": true, "but": true, "by": true, "can": true, "could": true, "do": true,
	"for": true, "from": true, "has": true, "have": true, "if": true, "in": true,
	"into": true, "is": true, "it": true, "its": true, "may": true, "not": true,
	"of": true, "on": true, "or": true, "our": true, "should": true, "that": true,
	"the": true, "their": true, "this": true, "to": true, "use": true, "using": true,
	"via": true, "was": true, "were": true, "when": true, "with": true, "would": true,
	"your": true,
}

// Search returns the lessons visible in scope/mode that best match the query,
// ranked by cue/action token overlap, exact cue match, support and recency. It
// is deterministic and performs no model call.
func (s *Store) Search(scope, mode, query string, limit int) []Lesson {
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	visible := s.Visible(scope, mode)
	if len(visible) == 0 {
		return nil
	}
	q := searchTokens(query)
	if len(q) == 0 {
		if len(visible) > limit {
			visible = visible[:limit]
		}
		return visible
	}
	normQuery := NormalizeDirection(Generalize(strings.ToLower(query)))
	type scored struct {
		lesson Lesson
		score  int
	}
	var matches []scored
	for _, l := range visible {
		score := searchScore(q, normQuery, l)
		if score > 0 {
			matches = append(matches, scored{lesson: l, score: score})
		}
	}
	rank := map[string]int{KindPositive: 0, KindNegative: 1, KindCaution: 2}
	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		li, lj := matches[i].lesson, matches[j].lesson
		if rank[li.Kind] != rank[lj.Kind] {
			return rank[li.Kind] < rank[lj.Kind]
		}
		if li.Support != lj.Support {
			return li.Support > lj.Support
		}
		if !li.UpdatedAt.Equal(lj.UpdatedAt) {
			return li.UpdatedAt.After(lj.UpdatedAt)
		}
		return li.ID < lj.ID
	})
	if len(matches) > limit {
		matches = matches[:limit]
	}
	out := make([]Lesson, 0, len(matches))
	for _, m := range matches {
		out = append(out, m.lesson)
	}
	return out
}

func searchScore(query map[string]bool, normQuery string, l Lesson) int {
	cue := searchTokens(l.Cue)
	action := searchTokens(l.Action)
	score := 0
	for token := range query {
		if cue[token] {
			score += 6
		}
		if action[token] {
			score++
		}
	}
	cueNorm := NormalizeDirection(Generalize(strings.ToLower(l.Cue)))
	if cueNorm != "" && strings.Contains(normQuery, cueNorm) {
		score += 8
	}
	if score == 0 {
		return 0
	}
	if l.Support > 5 {
		score += 5
	} else {
		score += l.Support
	}
	switch l.Kind {
	case KindPositive:
		score += 2
	case KindNegative:
		score++
	}
	return score
}

func searchTokens(s string) map[string]bool {
	s = strings.ToLower(Generalize(s))
	out := map[string]bool{}
	for _, token := range searchTokenRE.FindAllString(s, -1) {
		if len(token) < 2 || searchStopWords[token] {
			continue
		}
		out[token] = true
	}
	return out
}
