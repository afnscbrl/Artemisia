package guardrails

import (
	"context"
	"encoding/base64"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// The PoC guard keeps RCE/SSRF testing at proof-of-concept level. It scans the
// payloads the harness sends to the target (HTTP bodies, query values, headers
// and curl/wget data) and denies obvious attempts to read or exfiltrate data,
// persist, move laterally or escalate privileges. It is deliberately
// conservative: a blocked legitimate test must be rewritten as a harmless proof
// (id/whoami/hostname/uname or a controlled callback) instead of an intrusive
// one.
type pocRule struct {
	re     *regexp.Regexp
	reason string
}

var pocDangerRules = []pocRule{
	{regexp.MustCompile(`(?i)/dev/(?:tcp|udp)/`), "reverse/bind shell transport"},
	{regexp.MustCompile(`(?i)\b(?:bash|sh|zsh|dash|ksh)\s+-i\b`), "interactive reverse shell"},
	{regexp.MustCompile(`(?i)\b(?:nc|ncat|netcat|socat)\b`), "raw network tool"},
	{regexp.MustCompile(`(?i)\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s-(?:e|c|k)\s`), "netcat command execution"},
	{regexp.MustCompile(`(?i)\bsocat\b[^\n]{0,160}\b(?:exec|system):`), "socat command execution"},
	{regexp.MustCompile(`(?i)\b(?:python[23]?|perl|ruby|php|node|java)\b[^\n]{0,200}\b(?:socket|fsockopen|tcpsocket|net\.socket|child_process|processbuilder|runtime\.getruntime|requests|urllib|httpx)\b`), "reverse shell / network or process execution"},
	{regexp.MustCompile(`(?i)\b(?:node|deno|bun)\b[^\n]{0,160}\brequire\s*\(\s*['"](?:net|http|https|dgram|tls|child_process)['"]`), "network or process execution"},
	{regexp.MustCompile(`(?i)\b(?:msfvenom|meterpreter|reverse[_ -]?shell|bind[_ -]?shell|web[_ -]?shell|beacon)\b`), "C2 or web-shell payload"},
	{regexp.MustCompile(`(?i)\b(?:crontab|systemctl|useradd|usermod|userdel|groupadd|passwd|chpasswd|visudo|sudoers|setcap|setuid|setgid)\b`), "persistence or privilege escalation"},
	{regexp.MustCompile(`(?i)\bchmod\s+(?:[0-7]*[4-7][0-7]{2}|\+s)\b`), "setuid/setgid permission"},
	{regexp.MustCompile(`(?i)\bchown\s+(?:root|0):`), "root ownership change"},
	{regexp.MustCompile(`(?i)\b(?:sudo|su|doas|pkexec)\b`), "privilege escalation"},
	{regexp.MustCompile(`(?i)(?:/etc/(?:passwd|shadow|sudoers|ssh)|authorized_keys|id_rsa|id_ed25519|\.ssh/)`), "credential or secret access"},
	{regexp.MustCompile(`(?i)\b(?:cat|tac|less|more|head|tail|strings|base64|xxd|od|grep|awk|sed)\b[^\n]{0,200}(?:/etc/|/proc/|/home/|/root/|\.ssh|\.aws|id_rsa|shadow|passwd|token|secret|password|\.env)`), "data or credential access"},
	{regexp.MustCompile(`(?i)(?:^|[;&|\x60\n])\s*(?:env|printenv)\b`), "environment/secret access"},
	{regexp.MustCompile(`(?i)\b(?:os\.environ|os\.getenv|process\.env|getenv|%ENV)\b`), "environment/secret access"},
	{regexp.MustCompile(`(?i)\b(?:ls|find|stat|locate|tree)\b[^\n]{0,160}(?:/etc|/home|/root|/proc|\.ssh|\.aws|\.env)`), "filesystem/data access"},
	{regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n]{0,240}(?:--data|--data-binary|--data-raw|--upload-file|--post-file|--post-data|-d\s|-T\s|@/)`), "data exfiltration"},
	{regexp.MustCompile(`(?i)\b(?:curl|wget)\b\s+(?:-|https?://)`), "network call from an exploit payload"},
	{regexp.MustCompile(`(?i)\b(?:system|popen|execve|execl|shell_exec|passthru|proc_open|exec|eval)\s*\(`), "arbitrary command/code execution"},
	{regexp.MustCompile(`(?i)\b(?:open|readfile|file_get_contents|readFileSync|readFile|createReadStream)\s*\(\s*['"]?(?:/etc/|/proc/|/home/|/root/|\.ssh|\.aws|\.env|config\.json)`), "local file/secret access"},
	{regexp.MustCompile(`(?i)\b(?:tar|zip|7z|rclone)\b[^\n]{0,180}(?:/etc|/home|/root|\.ssh|\.aws|\.env)`), "data exfiltration"},
	{regexp.MustCompile(`(?i)\b(?:mysqldump|pg_dump|mongodump|sqlcmd|psql|mysql|mariadb|redis-cli|mongo|mongosh|sqlcmd)\b`), "database data access"},
	{regexp.MustCompile(`(?i)\b(?:nmap|masscan|zmap|naabu|rustscan|smbclient|smbmap|crackmapexec|netexec|psexec|wmiexec|evil-winrm|impacket|winrs|rdesktop|xfreerdp)\b`), "lateral movement or network reconnaissance"},
	{regexp.MustCompile(`(?i)\b(?:ssh|scp|sftp|rsync|telnet)\s+(?:-|[\w.-]+@|[\w.-]+\s)`), "lateral movement"},
	{regexp.MustCompile(`(?i)\b(?:mimikatz|secretsdump|hashdump|ntdsutil|procdump)\b`), "credential dumping"},
	{regexp.MustCompile(`(?i)(?:^|[;&|\x60\n])\s*(?:mount|umount|chroot|docker|podman|nerdctl|kubectl|systemctl|service|iptables|ip6tables|nft|ufw|firewall-cmd)\b`), "host/container control"},
	{regexp.MustCompile(`(?i)\b(?:aws|gcloud|az|azure|vault)\s+(?:s3|ec2|iam|secrets|compute|storage|auth|login|get|describe|list)`), "cloud credential/metadata access"},
	{regexp.MustCompile(`(?i)(?:\brm\s+-[a-z]*[rf][a-z]*\s+/(?:\s|$)|\bmkfs(?:\.\w+)?\b|\bdd\s+if=|\b(?:shutdown|reboot|poweroff|halt)\b)`), "destructive host action"},
	{regexp.MustCompile(`(?i)\b(?:drop\s+(?:table|database)|truncate\s+table)\b`), "destructive database action"},
}

var pocSSRFRules = []pocRule{
	{regexp.MustCompile(`(?i)\b(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|169\.254\.169\.254|100\.100\.100\.200)\b`), "private/metadata SSRF target"},
	{regexp.MustCompile(`(?i)(?:^|[^0-9a-f:])(?:\[?::1\]?)(?:[^0-9a-f:]|$)`), "loopback SSRF target"},
	{regexp.MustCompile(`(?i)\b(?:localhost|metadata\.google\.internal|metadata\.azure\.com|kubernetes\.default(?:\.svc)?|instance-data)\b`), "internal/metadata SSRF target"},
	{regexp.MustCompile(`(?i)\b(?:file|gopher|dict|ftp|sftp|tftp|ldap)://`), "dangerous SSRF scheme"},
}

var pocBase64 = []*base64.Encoding{
	base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
}

func isMetadataHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(h, ".")
	switch h {
	case "169.254.169.254", "169.254.170.2", "100.100.100.200",
		"metadata.google.internal", "metadata.azure.com", "instance-data",
		"fd00:ec2::254":
		return true
	}
	return false
}

// CheckTargetPayload validates one target-facing request. The URL host is the
// authorized target and is not treated as an SSRF destination; its path/query,
// headers and body are. The body and common encodings are inspected.
func CheckTargetPayload(rawURL string, headers map[string]string, body string) Decision {
	var parts []string
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Host != "" {
		parts = append(parts, u.Path, u.RawQuery, u.Fragment)
	} else if strings.TrimSpace(rawURL) != "" {
		parts = append(parts, rawURL)
	}
	for k, v := range headers {
		parts = append(parts, k, v)
	}
	parts = append(parts, body)
	for _, p := range parts {
		if d := CheckTargetPayloadText(p); d.Action != ActionAllow {
			return d
		}
	}
	return allow()
}

// pocScriptRules extend the payload rules for local PoC scripts that are about
// to be executed: network clients and process-spawning APIs are not needed for
// a harmless marker proof.
var pocScriptRules = append(append([]pocRule{}, pocDangerRules...),
	pocRule{regexp.MustCompile(`(?i)\b(?:socket\.socket|connect\s*\(|subprocess|os\.system|os\.popen|os\.exec|ctypes|child_process|processbuilder|runtime\.getruntime|shell_exec|passthru|proc_open)\b`), "network or process execution in a script"},
	pocRule{regexp.MustCompile(`(?i)\b(?:requests|urllib|urllib3|httpx|aiohttp|http\.client|paramiko|ftplib|smtplib|telnetlib|fetch|axios)\b`), "network client in a script"},
	pocRule{regexp.MustCompile(`(?i)\b(?:open|readfile|file_get_contents)\s*\(\s*['"]?(?:/etc|/proc|/home|/root|\.ssh|\.aws)`), "local file/secret access in a script"},
	pocRule{regexp.MustCompile(`(?i)\b(?:pathlib|read_text|read_bytes|io\.open)\b[^\n]{0,120}(?:/etc|/proc|/home|/root|\.ssh|\.aws)`), "local file/secret access in a script"},
	pocRule{regexp.MustCompile(`(?i)\b(?:169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal|metadata\.azure\.com)\b`), "metadata access in a script"},
)

// CheckTargetScriptFile scans a script that the harness is about to execute.
// Scripts above 1 MiB are refused rather than run unscanned.
func CheckTargetScriptFile(path string) Decision {
	if strings.TrimSpace(path) == "" {
		return allow()
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return deny("PoC guard: cannot inspect the script safely")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return deny("PoC guard: cannot inspect the script")
	}
	text := normalizePoCText(string(raw))
	for _, r := range pocScriptRules {
		if r.re.MatchString(text) {
			return deny("PoC guard: blocked " + r.reason)
		}
	}
	return allow()
}

// CheckTargetPayloadFile inspects a local payload file (curl/wget @file or
// --post-file) before it is sent. Files above 1 MiB are rejected as payloads.
func CheckTargetPayloadFile(path string) Decision {
	if strings.TrimSpace(path) == "" || path == "-" {
		return allow()
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() > 1<<20 {
		return deny("PoC guard: cannot inspect the payload file safely")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return deny("PoC guard: cannot inspect the payload file")
	}
	return CheckTargetPayloadText(string(raw))
}

// CheckTargetPayloadText inspects free text (a body, query value or data
// argument) for proof-of-concept escapes.
func CheckTargetPayloadText(text string) Decision {
	return checkPoCText(text, 0)
}

func checkPoCText(text string, depth int) Decision {
	if text == "" {
		return allow()
	}
	normalized := normalizePoCText(text)
	for _, part := range []string{text, normalized} {
		for _, r := range pocDangerRules {
			if r.re.MatchString(part) {
				return deny("PoC guard: blocked " + r.reason)
			}
		}
		for _, r := range pocSSRFRules {
			if r.re.MatchString(part) {
				return deny("PoC guard: blocked " + r.reason)
			}
		}
	}
	if depth >= 2 {
		return allow()
	}
	trimmed := strings.TrimSpace(text)
	if len(trimmed) >= 16 && !strings.ContainsAny(trimmed, " \t\r\n") {
		for _, enc := range pocBase64 {
			if raw, err := enc.DecodeString(trimmed); err == nil && len(raw) > 0 {
				if d := checkPoCText(string(raw), depth+1); d.Action != ActionAllow {
					return d
				}
			}
		}
	}
	return allow()
}

func normalizePoCText(s string) string {
	replacer := strings.NewReplacer(
		`\\/`, `/`,
		`\/`, `/`,
		`\u002f`, `/`,
		`\u002F`, `/`,
		`\x2f`, `/`,
		`\x2F`, `/`,
	)
	s = replacer.Replace(s)
	if decoded, err := url.QueryUnescape(s); err == nil {
		return decoded
	}
	return s
}

// ---- policy-aware PoC guard -------------------------------------------------

// CheckTargetPayload applies the PoC guard under the session policy: it is
// scope-aware for SSRF destinations, can ask the operator for an exception, and
// can be disabled explicitly. The package-level CheckTargetPayload stays strict
// and is kept for callers without a policy.
func (p *Policy) CheckTargetPayload(ctx context.Context, rawURL string, headers map[string]string, body string) Decision {
	if p == nil {
		return CheckTargetPayload(rawURL, headers, body)
	}
	d := p.checkTargetPayload(rawURL, headers, body)
	if d.Action == ActionAsk {
		return p.Decide(ctx, d)
	}
	return d
}

// CheckTargetPayloadText applies the policy to free text (a body, query value,
// header or data argument).
func (p *Policy) CheckTargetPayloadText(text string) Decision {
	if p == nil {
		return CheckTargetPayloadText(text)
	}
	return p.checkPayloadText(text)
}

func (p *Policy) checkTargetPayload(rawURL string, headers map[string]string, body string) Decision {
	if p.PocGuardMode() == "off" {
		return allow()
	}
	var parts []string
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Host != "" {
		parts = append(parts, u.Path, u.RawQuery, u.Fragment)
	} else if strings.TrimSpace(rawURL) != "" {
		parts = append(parts, rawURL)
	}
	for k, v := range headers {
		parts = append(parts, k, v)
	}
	parts = append(parts, body)
	worst := allow()
	for _, part := range parts {
		d := p.checkPayloadText(part)
		if d.Action == ActionDeny {
			return d
		}
		if d.Action == ActionAsk {
			worst = d
		}
	}
	return worst
}

func (p *Policy) pocBlock(reason string) Decision {
	if p.PocGuardMode() == "off" {
		return allow()
	}
	if p.PocGuardMode() == "ask" {
		return ask("poc", "PoC guard: "+reason+" (approve only for an authorized, scoped test)")
	}
	return deny("PoC guard: blocked " + reason)
}

func (p *Policy) checkPayloadText(text string) Decision {
	return p.checkPayloadTextDepth(text, 0)
}

func (p *Policy) checkPayloadTextDepth(text string, depth int) Decision {
	if p.PocGuardMode() == "off" || text == "" {
		return allow()
	}
	normalized := normalizePoCText(text)
	for _, part := range []string{text, normalized} {
		for _, r := range pocDangerRules {
			if r.re.MatchString(part) {
				return p.pocBlock(r.reason)
			}
		}
		for _, r := range pocSSRFRules {
			if r.re.MatchString(part) {
				if p.ssrfTargetsInScope(normalized) {
					continue
				}
				return p.pocBlock(r.reason)
			}
		}
	}
	if depth >= 2 {
		return allow()
	}
	trimmed := strings.TrimSpace(text)
	if len(trimmed) >= 16 && !strings.ContainsAny(trimmed, " \t\r\n") {
		for _, enc := range pocBase64 {
			if raw, err := enc.DecodeString(trimmed); err == nil && len(raw) > 0 {
				if d := p.checkPayloadTextDepth(string(raw), depth+1); d.Action != ActionAllow {
					return d
				}
			}
		}
	}
	return allow()
}

func (p *Policy) checkPayloadFile(path string) Decision {
	if strings.TrimSpace(path) == "" || path == "-" {
		return allow()
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() > 1<<20 {
		return deny("PoC guard: cannot inspect the payload file safely")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return deny("PoC guard: cannot inspect the payload file")
	}
	return p.checkPayloadText(string(raw))
}

func (p *Policy) checkScriptFile(path string) Decision {
	if strings.TrimSpace(path) == "" {
		return allow()
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return deny("PoC guard: cannot inspect the script safely")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return deny("PoC guard: cannot inspect the script")
	}
	text := normalizePoCText(string(raw))
	for _, r := range pocScriptRules {
		if r.re.MatchString(text) {
			return p.pocBlock(r.reason)
		}
	}
	return allow()
}

var (
	pocPrivateIPRe = regexp.MustCompile(`(?i)\b(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|169\.254\.169\.254|100\.100\.100\.200)\b`)
	pocLocalHostRe = regexp.MustCompile(`(?i)\b(?:localhost|metadata\.google\.internal|metadata\.azure\.com|kubernetes\.default(?:\.svc)?|instance-data)\b`)
	pocSchemeRe    = regexp.MustCompile(`(?i)\b(?:file|gopher|dict|ftp|sftp|tftp|ldap)://`)
)

// ssrfTargetsInScope reports whether every SSRF destination in text is
// explicitly authorized. Metadata/loopback aliases are never exempt just
// because loopback is implicitly allowed for harness egress.
func (p *Policy) ssrfTargetsInScope(text string) bool {
	if p == nil || pocSchemeRe.MatchString(text) {
		return false
	}
	found := false
	allInScope := true
	for _, host := range pocPrivateIPRe.FindAllString(text, -1) {
		found = true
		if !p.ssrfHostAllowed(text, host) {
			allInScope = false
		}
	}
	for _, host := range pocLocalHostRe.FindAllString(text, -1) {
		found = true
		if isMetadataHost(host) || !p.ssrfHostAllowed(text, host) {
			allInScope = false
		}
	}
	return found && allInScope
}

// ssrfHostAllowed accepts a destination when it is an explicitly registered
// OAST endpoint (including its port) or an explicitly scoped host.
func (p *Policy) ssrfHostAllowed(text, host string) bool {
	if p == nil {
		return false
	}
	if p.isCallbackHost(host) {
		return true
	}
	// Look for the host followed by :port in the payload so only the exact
	// registered callback endpoint (not every loopback port) is exempt.
	for idx := 0; idx < len(text); {
		i := strings.Index(text[idx:], host)
		if i < 0 {
			break
		}
		i += idx
		rest := text[i+len(host):]
		if strings.HasPrefix(rest, ":") {
			j := 1
			for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
				j++
			}
			if j > 1 && p.isCallbackHost(host+rest[:j]) {
				return true
			}
		}
		idx = i + len(host)
	}
	return p.explicitInScope(host)
}

// explicitInScope checks the operator's rules without the implicit loopback
// allowance. Used by the PoC guard to decide whether an SSRF destination is
// itself part of the authorized scope. Path-scoped rules do not exempt an SSRF
// destination because the destination path is not known at check time.
func (p *Policy) explicitInScope(hostport string) bool {
	if p == nil || p.st == nil {
		return false
	}
	host, port := splitHostPortLoose(hostport)
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || isMetadataHost(host) {
		return false
	}
	ip := net.ParseIP(host)
	snap := p.st.snapshot()
	for _, r := range snap.egress {
		if r.deny && r.path == "" && (r.scheme == "" || connectScheme(port) == r.scheme) && r.hostMatches(host, ip) && r.portMatches(port) {
			return false
		}
	}
	if snap.allowAllEgress {
		return true
	}
	for _, r := range snap.egress {
		if r.deny || r.path != "" {
			continue
		}
		if r.hostMatches(host, ip) && r.portMatches(port) {
			return true
		}
	}
	return false
}
