package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDerivePoCFromRawRequest(t *testing.T) {
	f := Finding{
		Request: "POST https://app.example.com/api/users/7 HTTP/1.1\n" +
			"Authorization: Bearer secret-token\n" +
			"Content-Type: application/json\n" +
			"Content-Length: 9\n" +
			"\n" +
			`{"a":"b'c"}` + "\n",
	}
	poc := derivePoC(f)
	for _, want := range []string{
		"curl -sS -i --path-as-is -X 'POST' 'https://app.example.com/api/users/7'",
		"-H 'Authorization: Bearer secret-token'",
		"-H 'Content-Type: application/json'",
		`--data-raw '{"a":"b'\''c"}'`,
	} {
		if !strings.Contains(poc, want) {
			t.Fatalf("poC missing %q:\n%s", want, poc)
		}
	}
	if strings.Contains(poc, "Content-Length") {
		t.Fatalf("curl must not pin Content-Length:\n%s", poc)
	}
}

func TestDerivePoCFromSavedExchangeWithHost(t *testing.T) {
	dir := t.TempDir()
	exchange := filepath.Join(dir, "1-POST-req.exchange.txt")
	body := ">>> REQUEST\n" +
		"POST /api/orders HTTP/1.1\n" +
		"Host: 127.0.0.1:8080\n" +
		"X-Artemisia-Role: tenant-b\n" +
		"Content-Type: application/x-www-form-urlencoded\n" +
		"\n" +
		"qty=1&owner=tenant-a\n\n" +
		"<<< RESPONSE\nHTTP/1.1 200 OK\n"
	if err := os.WriteFile(exchange, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	poc := derivePoC(Finding{EvidenceRef: exchange, Endpoint: "/api/orders"})
	for _, want := range []string{
		"-X 'POST' 'http://127.0.0.1:8080/api/orders'",
		"-H 'Content-Type: application/x-www-form-urlencoded'",
		"--data-raw 'qty=1&owner=tenant-a'",
	} {
		if !strings.Contains(poc, want) {
			t.Fatalf("poC missing %q:\n%s", want, poc)
		}
	}
	if strings.Contains(poc, "X-Artemisia-Role") {
		t.Fatalf("internal role marker leaked into the PoC:\n%s", poc)
	}
}

func TestDerivePoCPrefersExplicitAndPassesCurlThrough(t *testing.T) {
	if got := derivePoC(Finding{PoC: "python3 poc.py --target x", Request: "GET https://x/ HTTP/1.1"}); got != "python3 poc.py --target x" {
		t.Fatalf("explicit PoC lost: %q", got)
	}
	curl := "curl -sS 'https://app.example.com/x'"
	if got := derivePoC(Finding{Request: curl}); got != curl {
		t.Fatalf("curl request should pass through, got %q", got)
	}
	if got := derivePoC(Finding{Evidence: "static trace only"}); got != "" {
		t.Fatalf("static finding without HTTP proof must not invent a PoC, got %q", got)
	}
}

func TestRecordFindingStoresDerivedPoC(t *testing.T) {
	store := newTestFindingStore(t)
	tl := newRecordFindingTool(store, nil)
	raw := `{
		"title":"Reflected XSS in search",
		"severity":"high",
		"description":"q is reflected unescaped",
		"file":"app/search.go",
		"line":42,
		"vulnclass":"xss",
		"evidence":"response contains the unescaped marker",
		"proof_basis":"executed",
		"request":"GET https://app.example.com/search?q=%3Cb%3Emarker%3C/b%3E HTTP/1.1\nAccept: */*\n\n",
		"response":"HTTP/1.1 200 OK"
	}`
	res, err := tl.Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("finding rejected: %s", res.Flatten())
	}
	items, err := store.list("")
	if err != nil || len(items) != 1 {
		t.Fatalf("findings = %d, err = %v", len(items), err)
	}
	if !strings.Contains(items[0].PoC, "curl -sS") || !strings.Contains(items[0].PoC, "'https://app.example.com/search?q=%3Cb%3Emarker%3C/b%3E'") {
		t.Fatalf("stored finding missing derived PoC: %q", items[0].PoC)
	}
	report := readFile(t, store.reportPathFor(items[0]))
	if !strings.Contains(report, "## Proof of Concept") || !strings.Contains(report, "curl -sS") {
		t.Fatalf("report missing PoC section:\n%s", report)
	}
}

func TestFindingReportDerivesPoCForLegacyRecords(t *testing.T) {
	rec := Finding{
		Title:    "Legacy finding",
		Severity: "medium",
		File:     "app/x.go",
		Line:     1,
		Request:  "GET /api/x HTTP/1.1\nHost: app.example.com\n\n",
	}
	report := renderFindingReport(rec, nil)
	if !strings.Contains(report, "## Proof of Concept") || !strings.Contains(report, "https://app.example.com/api/x") {
		t.Fatalf("legacy report missing derived PoC:\n%s", report)
	}
}
