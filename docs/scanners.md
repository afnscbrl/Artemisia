# Deterministic scanners (opt-in)

`--scanners` enables the hybrid workflow: deterministic scanners generate
leads, and the agent verifies each one against the finding gates. Scanners are
off by default.

```
./artemisia --scanners nuclei,ffuf,semgrep,gitleaks,sqlmap ...
ARTEMISIA_SCANNERS=nuclei,gitleaks ./artemisia ...
```

Enabled tools:

| Tool | Purpose |
| --- | --- |
| `RunScanner` | Runs one enabled scanner and stores normalized, deduplicated candidates. |
| `ListScanResults` | Lists/filters candidates for review. |
| `ImportScan` | Imports SARIF 2.1, nuclei JSONL, ffuf JSON, semgrep JSON or gitleaks JSON. |

## Adapters

| Scanner | Required input | Notes |
| --- | --- | --- |
| `nuclei` | `url` | `-jsonl`; optional safe flags (`-severity`, `-tags`, `-t`, timeouts/rate limits). |
| `ffuf` | `url` with `FUZZ`, `wordlist` | Runs with JSON output; content discovery only. |
| `sqlmap` | `url` | `--batch`, level ≤3, risk ≤2; conservative defaults. |
| `semgrep` | `path`, `config` | `--json`; `config` may be a local rule path. |
| `gitleaks` | `path` | `--redact`; secret matches are stored without the value. |

All network scanners pass the same `--scope` and payload checks as
`HttpRequest`; the scanner process also receives `HTTP(S)_PROXY` pointing at
the guard proxy (tools that honour proxy environment variables stay behind the
gate). Path scanners pass the read-root policy. The argument allowlist blocks
target/proxy/output overrides. A scanner that ignores proxy environment
variables is outside the egress gate; keep it on an isolated lab network.

## Candidates are not findings

`RunScanner`/`ImportScan` write `scanner-results.jsonl` with a dedup key
(scanner, rule, target, file/line, parameter). The output is a hypothesis:
verify it manually or with a minimal request, collect counterevidence, then call
`RecordFinding`. This keeps scanner noise out of the report and preserves the
finding gates (reachable, attacker-controlled, new capability, evidence,
second role for access control).

## Container

`ffuf`, `sqlmap` and other Debian-packaged tools can be added with the image's
`EXTRA_PACKAGES` build argument. `nuclei`, `gitleaks` and `semgrep` are not
Debian packages in the image; install pinned releases in a derived image (or on
the host) and keep them on `PATH`. The harness reports a clear error when a
requested scanner binary is missing.
