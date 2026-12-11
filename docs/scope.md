# Scope, exclusions and path rules

`--scope` and `--allow-egress` accept the same entries. An entry can be:

| Form | Meaning |
| --- | --- |
| `app.example.com` | Exact host (an exact IP becomes a /32 or /128 rule). |
| `*.example.com` | Any subdomain; `example.com` itself is not matched by the wildcard. |
| `10.0.0.0/8` | IPv4/IPv6 CIDR. |
| `https://app.example.com` | Scheme + host; HTTP is not allowed by this entry. |
| `https://app.example.com:8443` | Scheme + host + port. |
| `https://app.example.com/api` | Scheme + host + path prefix. `/api` also matches `/api` and `/api/users`, not `/apix`. |
| `app.example.com:8443` | Host + exact port; any scheme. |
| `!entry` | Deny/exclude. Deny rules win over every allow rule. |

Examples:

```bash
./artemisia \
  --scope 'https://app.example.test' \
  --scope 'https://app.example.test/api' \
  --scope '!https://app.example.test/api/admin' \
  --scope '!10.20.30.0/24'
```

## Enforcement

- `HttpRequest`, `WebFetch`, redirects and the PoC payload guard use the full
  URL matcher: scheme, host, port and path, with deny first.
- Bash HTTP(S) goes through the local egress proxy. Plain HTTP requests are
  matched on the full URL. HTTPS is tunneled with `CONNECT`, which cannot see a
  path; **path-scoped allow entries do not authorize CONNECT traffic, and
  path-scoped deny entries cannot block CONNECT traffic**. Add a host-level
  allow/deny for tools that tunnel TLS, or drive the test through
  `HttpRequest`/`WebFetch`.
- Loopback is implicitly allowed unless a host-level deny rule matches. Cloud
  metadata endpoints are always blocked.
- `--allow-all-egress` disables the allowlist but explicit deny rules still win.
- `--offline` denies all target network access (model calls have their own
  `--llm-proxy`).
- The PoC guard is scope-aware: an SSRF destination that is explicitly in scope
  is allowed (for example an internal API included with a CIDR). Metadata,
  loopback aliases and dangerous schemes remain blocked.
- The scope gates do not cover MCP servers or the browser unless those tools
  honour the guard proxy; keep MCP servers trusted and configure the browser
  deliberately.

## TUI

The **Guardrails** tab edits the same scope and allowlist entries; the new
syntax is accepted there without a restart.
