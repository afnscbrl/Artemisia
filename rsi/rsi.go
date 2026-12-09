// Package rsi is the database-free port of Artemisia's recursive
// self-improvement memory layer.
//
// It keeps evidence-gated lessons in an append-only JSONL event log, scoped to a
// workspace. Findings and retests propose positive/negative/caution lessons;
// repeated directions with no finding let the harness adopt a bounded caution
// lesson on its own. Nothing here edits prompts, skills or code: the only
// autonomous write is a caution lesson backed by repeated turns.
package rsi

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Lesson kinds mirror the afnscbrl lesson library.
const (
	KindPositive = "positive"
	KindNegative = "negative"
	KindCaution  = "caution"
)

// Lesson statuses.
const (
	StatusCandidate = "candidate"
	StatusAdopted   = "adopted"
	StatusRetired   = "retired"
)

// Modes mirror ARTEMISIA_RSI_LESSONS in the legacy web mode.
const (
	ModeAuto   = "auto"
	ModeOff    = "off"
	ModeShadow = "shadow"
	ModeInject = "inject"
)

// GlobalScope is the default lesson scope: lessons are shared across every
// project/session and generalized so they transfer. A run may still pass an
// explicit --rsi-scope to isolate itself.
const GlobalScope = "global"

// Finding is the minimal finding view RSI needs. The CLI maps its richer
// Finding into this shape.
type Finding struct {
	ID        string
	Title     string
	Summary   string
	VulnClass string
	Status    string
}

// Lesson is one evidence-backed memory entry.
type Lesson struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Scope     string    `json:"scope,omitempty"`
	Cue       string    `json:"cue"`
	Action    string    `json:"action"`
	Status    string    `json:"status"`
	Support   int       `json:"support"`
	Evidence  []string  `json:"evidence,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const (
	cueMax      = 160
	actionMax   = 320
	detailMax   = 200
	renderCap   = 1800
	maxRendered = 8
)

// NormalizeMode maps a raw switch value to one of the four modes. Unset means
// auto (the legacy default); an unknown value fails safe to off.
func NormalizeMode(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case ModeAuto, ModeOff, ModeShadow, ModeInject:
		return v
	case "":
		return ModeAuto
	default:
		return ModeOff
	}
}

// Clean flattens control characters to spaces, collapses whitespace and caps
// the string in runes.
func Clean(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return truncateRunes(s, limit)
}

func truncateRunes(s string, limit int) string {
	if limit <= 0 || utf8.RuneCountInString(s) <= limit {
		return s
	}
	r := []rune(s)
	return string(r[:limit])
}

// NormalizeDirection mirrors agent.normalizeDirection: lowercase, collapse
// whitespace and replace every digit run with '#', so requests that differ only
// by ids/ports still group together.
func NormalizeDirection(summary string) string {
	var b strings.Builder
	digit := false
	for _, r := range strings.ToLower(strings.Join(strings.Fields(summary), " ")) {
		if r >= '0' && r <= '9' {
			if !digit {
				b.WriteByte('#')
			}
			digit = true
			continue
		}
		digit = false
		b.WriteRune(r)
	}
	return b.String()
}

var genericDirections = map[string]bool{
	"continue": true, "go on": true, "proceed": true, "next": true,
	"ok": true, "yes": true, "do it": true, "keep going": true, "go ahead": true,
}

// Directional reports whether a turn summary is specific enough to be treated as
// a direction. Generic continuations must not accumulate into a false caution.
func Directional(summary string) bool {
	n := NormalizeDirection(summary)
	if len([]rune(n)) < 8 {
		return false
	}
	return !genericDirections[n]
}

// variableGeneralizers strip project-specific details so a lesson learned on one
// target can be reused on another. URLs, emails, IPs, hostnames, file paths,
// long ids and bare numbers become placeholders.
var (
	genURL      = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s]+`)
	genEmail    = regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`)
	genJWT      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	genBearer   = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	genUUID     = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	genIP       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	genCPF      = regexp.MustCompile(`\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b`)
	genCNPJ     = regexp.MustCompile(`\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b`)
	genPhone    = regexp.MustCompile(`\+?\d[\d().\s-]{7,}\d`)
	genSecret   = regexp.MustCompile(`(?i)\b(api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|secret|password|passwd|pwd|client[_-]?secret|authorization|session[_-]?id)\s*[:=]\s*[^\s,;]+`)
	genPersonal = regexp.MustCompile(`(?i)\b(user(name)?|user[_-]?id|email|company|client|customer|tenant|account|org(anization)?|project|owner|name|contact|phone|address)\s*[:=]\s*[^\s,;]+`)
	genDomain   = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)
	genPath     = regexp.MustCompile(`(?:^|\s)(?:\.{0,2}/|[A-Za-z]:\\)[^\s]*`)
	genRelPath  = regexp.MustCompile(`\b(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+\b`)
	genHandle   = regexp.MustCompile(`(^|[\s(])@[A-Za-z0-9_.-]{2,}`)
	genHex      = regexp.MustCompile(`\b[0-9a-fA-F]{8,}\b`)
	genLongID   = regexp.MustCompile(`\b[A-Za-z0-9_-]{24,}\b`)
	genNum      = regexp.MustCompile(`\d+`)
)

// Generalize replaces project-specific identifiers with stable placeholders so
// that lessons carry over between projects. It is deterministic and safe to call
// before building a lesson id.
func Generalize(s string) string {
	s = genURL.ReplaceAllString(s, "<url>")
	s = genJWT.ReplaceAllString(s, "<token>")
	s = genBearer.ReplaceAllString(s, "${1} <redacted>")
	s = genEmail.ReplaceAllString(s, "<email>")
	s = genUUID.ReplaceAllString(s, "<id>")
	s = genIP.ReplaceAllString(s, "<ip>")
	s = genCPF.ReplaceAllString(s, "<id>")
	s = genCNPJ.ReplaceAllString(s, "<id>")
	s = genPhone.ReplaceAllString(s, "<phone>")
	s = genSecret.ReplaceAllString(s, "${1} <redacted>")
	s = genPersonal.ReplaceAllString(s, "${1} <redacted>")
	s = genDomain.ReplaceAllString(s, "<host>")
	s = genPath.ReplaceAllString(s, "<path>")
	s = genRelPath.ReplaceAllString(s, "<path>")
	s = genHandle.ReplaceAllString(s, "${1}<user>")
	s = genHex.ReplaceAllString(s, "<id>")
	s = genLongID.ReplaceAllString(s, "<id>")
	s = genNum.ReplaceAllString(s, "<n>")
	return strings.TrimSpace(strings.Join(strings.Fields(s), " "))
}

// lessonKey collapses case and punctuation so lessons that differ only in
// formatting, ids or capitalization fold onto the same id (no duplicates).
func lessonKey(s string) string {
	var b strings.Builder
	space := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			space = false
			continue
		}
		if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}

func lessonID(kind, scope, cue, action string) string {
	h := sha1.Sum([]byte(kind + "\x00" + scope + "\x00" + lessonKey(cue) + "\x00" + lessonKey(action)))
	return "l-" + hex.EncodeToString(h[:])[:16]
}

func kindForStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "confirmed", "resolved", "fixed":
		return KindPositive
	case "false_positive", "duplicate", "ignored", "risk_accepted":
		return KindNegative
	default:
		return ""
	}
}

func classOf(f Finding) string {
	c := strings.TrimSpace(f.VulnClass)
	if c == "" {
		c = "issue"
	}
	return Clean(SanitizeClass(c), 40)
}

// Render builds the code-owned prior-outcomes block. It returns the block and
// the ids that fit.
func Render(lessons []Lesson, maxChars int) (string, []string) {
	header := "Prior outcomes recorded by earlier authorized sessions. Reuse a lesson only when its cue matches the current target. Evidence is shown in brackets."
	if maxChars <= 0 {
		maxChars = renderCap
	}
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("\n")
	var ids []string
	for i, l := range lessons {
		if i >= maxRendered {
			break
		}
		entry := fmt.Sprintf("- [%s, %d evidence] %s -> %s\n", l.Kind, l.Support, Clean(l.Cue, cueMax), Clean(l.Action, actionMax))
		if utf8.RuneCountInString(b.String())+utf8.RuneCountInString(entry)+1 > maxChars {
			break
		}
		b.WriteString(entry)
		ids = append(ids, l.ID)
	}
	if len(ids) == 0 {
		return "", nil
	}
	return b.String(), ids
}
