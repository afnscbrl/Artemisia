package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// listRetests returns the revalidation verdicts recorded for one finding, in
// the order they were written.
func (f *findingStore) listRetests(findingID string) ([]Retest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, err := os.ReadFile(f.retestPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Retest
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec Retest
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec.FindingID != findingID {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

// reportPathFor returns the Markdown report path for a finding. The name is
// derived from the stable finding id plus a title slug, so revalidation
// rewrites the same file instead of creating duplicates.
func (f *findingStore) reportPathFor(rec Finding) string {
	if f == nil || strings.TrimSpace(f.reportDir) == "" {
		return ""
	}
	return filepath.Join(f.reportDir, findingReportName(rec))
}

// writeReportFor (re)renders the Markdown report for a finding. It is
// best-effort: the JSONL record is already durable, and a report write failure
// must not fail the tool call.
func (f *findingStore) writeReportFor(id string) {
	if f == nil || strings.TrimSpace(f.reportDir) == "" {
		return
	}
	rec, err := f.get(id)
	if err != nil {
		return
	}
	retests, _ := f.listRetests(id)
	md := renderFindingReport(rec, retests)
	if err := os.MkdirAll(f.reportDir, 0o700); err != nil {
		return
	}
	_ = os.WriteFile(f.reportPathFor(rec), []byte(md), 0o600)
}

func findingReportName(f Finding) string {
	id := strings.TrimSpace(f.ID)
	if id == "" {
		id = "finding"
	}
	raw := strings.ToLower(id + "-" + f.Title)
	var b strings.Builder
	dash := false
	for _, r := range raw {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			dash = false
		case r == '.' || r == '-' || r == '_':
			if b.Len() > 0 && !dash {
				b.WriteByte('-')
				dash = true
			}
		default:
			if b.Len() > 0 && !dash {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		s = "finding"
	}
	if len(s) > 100 {
		s = strings.Trim(s[:100], "-")
	}
	return s + ".md"
}

func findingLocation(f Finding) string {
	file := strings.TrimSpace(f.File)
	if file == "" {
		return "not recorded"
	}
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", file, f.Line)
	}
	return file
}

func renderFindingReport(f Finding, retests []Retest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(orDefault(f.Severity, "info")), orDefault(f.Title, "Untitled finding"))
	fmt.Fprintf(&b, "**Location:** `%s`\n\n", findingLocation(f))

	b.WriteString("| Field | Value |\n| --- | --- |\n")
	rows := [][2]string{
		{"ID", f.ID},
		{"Severity", orDefault(f.Severity, "info")},
		{"Confidence", f.Confidence},
		{"Status", orDefault(f.Status, "confirmed")},
		{"Status note", f.Notes},
		{"Vulnerability class", f.VulnClass},
		{"CWE", f.CWE},
		{"Proof basis", f.ProofBasis},
		{"Second role", boolCell(f.SecondRole)},
		{"Evidence reference", f.EvidenceRef},
		{"Asset", f.Asset},
		{"Endpoint", f.Endpoint},
		{"File", f.File},
		{"Line", lineNumber(f.Line)},
		{"Created", f.CreatedAt},
		{"Updated", f.UpdatedAt},
	}
	for _, row := range rows {
		if strings.TrimSpace(row[1]) == "" {
			continue
		}
		fmt.Fprintf(&b, "| %s | %s |\n", row[0], tableCell(row[1]))
	}
	b.WriteString("\n")

	textSection(&b, "Description", f.Description)
	textSection(&b, "Impact", f.Impact)
	textSection(&b, "Evidence", f.Evidence)
	textSection(&b, "Counterevidence", f.CounterEvidence)
	if poc := derivePoC(f); poc != "" {
		codeSection(&b, "Proof of Concept", "bash", poc)
	}
	codeSection(&b, "Request", "http", f.Request)
	codeSection(&b, "Response", "http", f.Response)
	textSection(&b, "Remediation", f.Remediation)

	if len(f.References) > 0 {
		b.WriteString("## References\n\n")
		for _, ref := range f.References {
			ref = strings.TrimSpace(ref)
			if ref == "" {
				continue
			}
			fmt.Fprintf(&b, "- %s\n", ref)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Revalidation\n\n")
	if len(retests) == 0 {
		b.WriteString("_No retests recorded yet._\n")
		return b.String()
	}
	b.WriteString("| Date | Verdict | Notes |\n| --- | --- | --- |\n")
	for _, r := range retests {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", tableCell(r.CreatedAt), tableCell(r.Verdict), tableCell(r.Notes))
	}
	b.WriteString("\n")
	return b.String()
}

func textSection(b *strings.Builder, title, body string) {
	body = strings.TrimSpace(body)
	if body == "" {
		return
	}
	fmt.Fprintf(b, "## %s\n\n%s\n\n", title, body)
}

func codeSection(b *strings.Builder, title, lang, body string) {
	body = strings.TrimSpace(body)
	if body == "" {
		return
	}
	fence := "```"
	for strings.Contains(body, fence) {
		fence += "`"
	}
	fmt.Fprintf(b, "## %s\n\n%s%s\n%s\n%s\n\n", title, fence, lang, body, fence)
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func orNone(v string) string {
	if strings.TrimSpace(v) == "" {
		return "none"
	}
	return v
}

func lineNumber(line int) string {
	if line <= 0 {
		return ""
	}
	return fmt.Sprintf("%d", line)
}

func boolCell(v bool) string {
	if v {
		return "yes"
	}
	return ""
}

// tableCell keeps free text on one Markdown table row.
func tableCell(v string) string {
	v = strings.ReplaceAll(v, "\n", " ")
	v = strings.ReplaceAll(v, "|", "\\|")
	return strings.TrimSpace(v)
}
