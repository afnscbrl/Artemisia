package cli

import (
	"fmt"
	"net"
	"os"
	"strings"
)

// derivePoC returns the finding's proof of concept. An explicitly recorded PoC
// always wins; otherwise it is derived from the raw HTTP request or from the
// saved exchange behind evidence_ref. It returns "" when the finding has no
// replayable HTTP proof (for example a static-only finding), in which case the
// report simply omits the section.
func derivePoC(f Finding) string {
	if poc := strings.TrimSpace(f.PoC); poc != "" {
		return poc
	}
	raw := strings.TrimSpace(f.Request)
	if raw == "" {
		if ref := strings.TrimSpace(f.EvidenceRef); ref != "" {
			if b, err := os.ReadFile(ref); err == nil {
				raw = string(b)
			}
		}
	}
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(raw), "curl ") {
		return strings.TrimSpace(raw)
	}
	req, ok := parseRawHTTPRequest(raw)
	if !ok {
		return ""
	}
	url := pocRequestURL(req, f.Endpoint)
	if url == "" {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "curl -sS -i --path-as-is -X %s %s", shellQuote(req.Method), shellQuote(url))
	for _, h := range req.Headers {
		b.WriteString(" \\\n  -H " + shellQuote(h))
	}
	if req.Body != "" {
		b.WriteString(" \\\n  --data-raw " + shellQuote(req.Body))
	}
	return b.String()
}

// pocRawRequest is the parsed request half of an HTTP exchange.
type pocRawRequest struct {
	Method  string
	Target  string
	Host    string
	Headers []string // rendered "Name: value", Host/Content-Length/internal markers excluded
	Body    string
}

// parseRawHTTPRequest parses either an Artemisia saved exchange (>>> REQUEST
// block) or a bare raw request ("METHOD target\nHeader: value\n\nbody").
func parseRawHTTPRequest(raw string) (pocRawRequest, bool) {
	var req pocRawRequest
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	if i := strings.Index(s, ">>> REQUEST\n"); i >= 0 {
		s = s[i+len(">>> REQUEST\n"):]
	}
	if i := strings.Index(s, "\n\n<<< RESPONSE"); i >= 0 {
		s = s[:i]
	}
	lines := strings.Split(s, "\n")
	idx := 0
	for idx < len(lines) && strings.TrimSpace(lines[idx]) == "" {
		idx++
	}
	if idx >= len(lines) {
		return req, false
	}
	fields := strings.Fields(lines[idx])
	switch len(fields) {
	case 0:
		return req, false
	case 1:
		if !strings.HasPrefix(fields[0], "http://") && !strings.HasPrefix(fields[0], "https://") {
			return req, false
		}
		req.Method, req.Target = "GET", fields[0]
	default:
		req.Method, req.Target = strings.ToUpper(fields[0]), fields[1]
	}
	idx++
	for ; idx < len(lines); idx++ {
		line := lines[idx]
		if strings.TrimSpace(line) == "" {
			idx++
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if name == "" {
			continue
		}
		switch strings.ToLower(name) {
		case "host":
			req.Host = value
		case "content-length", "connection", "x-artemisia-role":
			// curl sets these itself; the role marker is internal bookkeeping.
		default:
			req.Headers = append(req.Headers, name+": "+value)
		}
	}
	if idx < len(lines) {
		req.Body = strings.TrimRight(strings.Join(lines[idx:], "\n"), "\n")
	}
	return req, true
}

// pocRequestURL resolves the request target to an absolute URL, using the Host
// header or the finding endpoint when the request line only carries a path.
func pocRequestURL(req pocRawRequest, endpoint string) string {
	target := strings.TrimSpace(req.Target)
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return target
	}
	if target == "" {
		return ""
	}
	host := strings.TrimSpace(req.Host)
	scheme := "https"
	ep := strings.TrimSpace(endpoint)
	if strings.HasPrefix(ep, "http://") {
		scheme = "http"
	} else if strings.HasPrefix(ep, "https://") {
		scheme = "https"
	} else if pocIsLoopback(host) {
		scheme = "http"
	}
	if host == "" {
		if u, ok := strings.CutPrefix(ep, "http://"); ok {
			host, scheme = u, "http"
		} else if u, ok := strings.CutPrefix(ep, "https://"); ok {
			host = u
		} else {
			host = ep
		}
		host = strings.TrimRight(host, "/")
		if i := strings.IndexByte(host, '/'); i >= 0 {
			host = host[:i]
		}
	}
	if host == "" {
		return ""
	}
	if !strings.HasPrefix(target, "/") {
		target = "/" + target
	}
	return scheme + "://" + host + target
}

func pocIsLoopback(host string) bool {
	h := strings.TrimSpace(host)
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	h = strings.Trim(h, "[]")
	return h == "localhost" || h == "::1" || strings.HasPrefix(h, "127.")
}

// shellQuote wraps s in single quotes for safe paste into a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
