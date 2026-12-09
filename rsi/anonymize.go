package rsi

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// safeTopicWords is the vocabulary allowed in lesson cues and dead-end topics.
// Anything else (client names, users, companies, business-specific labels) is
// dropped; an unrecognised topic falls back to an opaque direction hash.
var safeTopicWords = map[string]bool{
	"access": true, "account": true, "acl": true, "aes": true, "api": true,
	"app": true, "application": true, "artifact": true, "assignment": true,
	"audit": true, "auth": true, "authentication": true, "authorization": true,
	"authz": true, "backup": true, "bfla": true, "binary": true, "bola": true, "business": true,
	"broken": true, "brute": true, "buffer": true, "bypass": true, "cache": true,
	"check": true, "ci": true, "cleartext": true, "clickjacking": true,
	"command": true, "component": true, "config": true, "configuration": true,
	"container": true, "control": true, "cookie": true, "cors": true,
	"corruption": true, "crypto": true, "cryptography": true, "csrf": true,
	"cve": true, "cwe": true, "debug": true, "debuggable": true, "deep": true,
	"deeplink": true, "denial": true, "dependency": true, "deserialization": true,
	"deserialize": true, "diff": true, "directory": true, "disclosure": true,
	"docker": true, "domain": true, "dos": true, "email": true, "encoding": true,
	"endpoint": true, "endpoints": true, "enumeration": true, "enumerate": true,
	"env": true, "environment": true, "error": true, "evidence": true,
	"exception": true, "exposure": true, "exploit": true, "exported": true,
	"external": true, "file": true, "filter": true, "finding": true,
	"force": true, "forgery": true, "format": true, "free": true, "gather": true,
	"gateway": true, "graphql": true, "handler": true, "hardcoded": true,
	"hash": true, "header": true, "host": true, "id": true, "identify": true,
	"idor": true, "insecure": true, "information": true, "injection": true,
	"input": true, "inspect": true, "integer": true, "intent": true,
	"isolation": true, "issue": true, "json": true, "jwt": true, "key": true,
	"kubernetes": true, "ldap": true, "leak": true, "lfi": true, "library": true,
	"limit": true, "link": true, "list": true, "log": true, "logging": true,
	"logic": true, "machine": true, "map": true, "mass": true, "memory": true,
	"metadata": true, "middleware": true, "misconfiguration": true, "mobile": true,
	"nosql": true, "nosqli": true, "oauth": true, "object": true, "oidc": true,
	"open": true, "otp": true, "output": true, "overflow": true, "package": true,
	"parsing": true, "parser": true, "password": true, "patch": true,
	"path": true, "payload": true, "permission": true, "pinning": true,
	"poisoning": true, "policy": true, "pollution": true, "privilege": true,
	"probe": true, "prototype": true, "proxy": true, "rate": true, "rce": true,
	"recon": true, "reconnaissance": true, "redirect": true, "reference": true,
	"registry": true, "release": true, "request": true, "reset": true,
	"retest": true, "reproduce": true, "rfi": true, "role": true, "route": true,
	"routes": true, "rsa": true, "runtime": true, "sanitization": true,
	"scan": true, "secret": true, "secrets": true, "serializer": true,
	"server": true, "service": true, "session": true, "side": true,
	"smuggling": true, "smtp": true, "source": true, "sql": true, "sqli": true,
	"ssrf": true, "sso": true, "ssl": true, "ssti": true, "stack": true,
	"storage": true, "string": true, "stuffing": true, "subdomain": true,
	"supply": true, "takeover": true, "template": true, "tenant": true,
	"test": true, "testing": true, "time": true, "timing": true,
	"tls": true, "token": true, "trace": true, "traversal": true,
	"uaf": true, "upload": true, "url": true, "use": true, "user": true,
	"username": true, "users": true, "validation": true, "verify": true,
	"version": true, "vertical": true, "vuln": true, "vulnerability": true,
	"web": true, "webhook": true, "websocket": true, "webview": true,
	"workflow": true, "xpath": true, "xss": true, "xxe": true, "yaml": true,
}

// SanitizeClass turns a free-form vulnerability class into a safe cue. Only
// recognised security/technical words survive; unknown words (which may be a
// client, company or user label) are dropped.
func SanitizeClass(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return "issue"
	}
	var out []string
	seen := map[string]bool{}
	for _, token := range searchTokenRE.FindAllString(raw, -1) {
		if !safeTopicWords[token] || seen[token] {
			continue
		}
		seen[token] = true
		out = append(out, token)
	}
	if len(out) == 0 {
		return "issue"
	}
	return strings.Join(out, "-")
}

// SafeTopic reduces a direction to allowed topic words. If nothing safe
// survives, it returns an opaque hash so dead-end grouping still works without
// retaining the original text.
func SafeTopic(summary string) string {
	raw := strings.ToLower(Generalize(summary))
	var out []string
	seen := map[string]bool{}
	for _, token := range searchTokenRE.FindAllString(raw, -1) {
		if !safeTopicWords[token] || seen[token] {
			continue
		}
		seen[token] = true
		out = append(out, token)
	}
	if len(out) > 0 {
		return Clean(strings.Join(out, " "), cueMax)
	}
	sum := sha1.Sum([]byte(NormalizeDirection(raw)))
	var b strings.Builder
	b.WriteString("direction-")
	for _, x := range sum[:6] {
		b.WriteByte(byte('a' + x%26))
	}
	return b.String()
}

// AnonymizeRef hashes an evidence identifier (finding/retest id) before it is
// written into the RSI log.
func AnonymizeRef(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:8])
}

// AnonymizeSession hashes an operator-supplied session id before it is written
// into RSI evidence or lesson attribution.
func AnonymizeSession(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return "sess-" + hex.EncodeToString(sum[:8])
}

// AnonymizeScope keeps the global scope stable and hashes any explicit scope so
// a client/project label used with --rsi-scope is not written to the log. The
// same input still maps to the same scope, so isolation keeps working.
func AnonymizeScope(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == GlobalScope {
		return GlobalScope
	}
	sum := sha256.Sum256([]byte(raw))
	return "scope-" + hex.EncodeToString(sum[:8])
}
