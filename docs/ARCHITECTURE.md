# Artemisia architecture (code-level companion)

This document describes the harness that is actually in this tree: a
database-free, terminal-first offensive AppSec agent for authorized web and
mobile testing. There is **no** PostgreSQL, HTTP server, web frontend, Docker
image or MITM traffic proxy here. (Older documents that mention those describe the
removed server product; see [`docs/README.md`](README.md).)

## 1. One process, no database

`cmd/artemisia/main.go` calls `cli.Run` (`cli/run.go`), which parses flags,
resolves `Config` (`cli/config.go`), builds one session and then drives a TUI, a
line REPL, a single prompt, or the autonomous loop. All state is append-only
files on disk:

```
<session>/                  # ~/.artemisia/sessions/<id> by default
  <id>.jsonl                # conversation transcript (resumable)
  context.md                # application context (Context tab)
  findings.jsonl            # findings (folded last-write-wins by id)
  retests.jsonl             # retest verdicts
  endpoints.jsonl           # mapped endpoints
  inputs.jsonl              # mapped inputs + source-to-sink flow
  coverage.jsonl            # Read-tool coverage events; file-level read/tested coverage excludes non-testable files
  orchestration.json        # planner/worker state (atomic tmp+rename)
  roles.json                # authenticated roles, headers, vars, persisted cookies (0600)
  http/*.exchange.txt       # captured HTTP exchanges
  websocket/                # WebSocket frame transcripts
  grpc/                     # grpcurl output/evidence
  oast/events.jsonl         # out-of-band callback events
  oast/<id>.txt             # per-callback transcript
  scanner-results.jsonl     # deduplicated deterministic-scanner candidates
  mobile/                   # manifest maps, pinning script, Frida logs
  tool-output/              # spilled oversized tool output
  auto/<intent>/...         # per-worker artifacts
  sandbox/{home,tmp}/       # sandbox-owned HOME/TMPDIR
```

RSI lessons live outside the session at `~/.artemisia/lessons.jsonl` and are
global by default; `--rsi-scope` isolates a run.

Anything the harness writes inside the target tree is grouped under
`<working dir>/artemisia/` (per-finding Markdown reports in
`artemisia/findings/`). The folder ships a self-ignoring `.gitignore` (`*`), so
the target repository's git status stays clean; `--findings-dir` overrides the
location and `--read-only` keeps reports in `<session>/reports/` instead.

## 2. Package map

| Package | Responsibility |
| --- | --- |
| `cmd/artemisia` | Process entry point; version injected via `-ldflags -X main.version`. |
| `config` | `BaseDir()`: anchors `artemisia.json`/`skills` next to the executable (or the CWD for `go run`). |
| `cli` | The harness: flag parsing, provider/model discovery and switching (`providers.go`, `models.go`), session assembly, TUI/REPL (scrollbar and `Ctrl+U`/`Ctrl+D`/`Home`/`End` scrolling), custom tools (HttpRequest, RecordFinding, RecordContext, endpoint/input mapping), orchestrator wiring, RSI runtime. |
| `guardrails` | The code-enforced safety layer: egress allowlist + local proxy, path/port/deny scope rules, configurable PoC guard, command parser/policy, path policy, bubblewrap sandbox, environment scrubbing, strict egress. |
| `oast` | Local out-of-band HTTP callback receiver with correlation tokens and an append-only event log. |
| `orchestrator` | Planner/worker loop with a JSON state artifact, live worker limit, resume. |
| `rsi` | Evidence-gated lesson memory in an append-only JSONL log. |
| `skills/` | `SKILL.md` procedure packs loaded at runtime. |

The LLM agent runtime (tool calling, permissions, compaction, transcript, MCP,
skills protocol) comes from the `norma` SDK (`go.mod`), not from this tree.
Artemisia is the AppSec domain layer on top of it.

## 3. Session assembly (`cli/session.go`)

`newHarness` resolves the provider and calls `newHarnessWithProvider` (the
model may be empty until chosen with `/models`; `/provider`, `/model` and
`/models` swap the backing provider at runtime), which:

1. Reconciles the session target (`target.json`): if the session id was last
   used with another working directory, the previous engagement state
   (`context.md`, surface, coverage, orchestration) is archived before any store
   is built or context is loaded.
2. Creates the per-session stores (findings, surface, RSI) and resolves paths.
3. Detects the sandbox (`guardrails.DetectSandbox`).
4. Builds a `guardrails.Policy` and starts the local egress proxy
   (`guardrails.StartProxy`); the proxy URL is injected into tools and the
   child environment.
5. Builds the toolset: `tool.DefaultTools()` plus `HttpRequest`, the finding
   tools, `RecordEndpoint`/`RecordInput` listing tools, `WebFetch`, optional
   `WebSearch`, and MCP tools.
6. Wraps the file/shell tools with `guardrails.Wrap` (Bash → `bashGuard`,
   Read/Write/Edit/Glob/Grep → `pathGuard`).
7. Creates the `agentcore.Session` with the AppSec system prompt, the runtime
   environment block, and the source-first directive.

Provider/model selection (`cli/providers.go`, `cli/models.go`): `--provider`
accepts `anthropic`, `openai`, `openai-responses`, `fireworks` and `codex`.
`fireworks` is an alias for the OpenAI wire format with base URL
`https://api.fireworks.ai/inference/v1` and credential `FIREWORKS_API_KEY`;
switching provider via the flag clears stale model/base URL inherited from a
different provider unless `--model`/`--base-url` are explicit, and applies
`FIREWORKS_API_KEY` for `fireworks` when set and `--api-key` is not explicit.
`/models` discovers models from connected profiles/endpoints (`/models`,
`/v1/models`, the OpenCode Go catalog, and Fireworks' serverless catalog),
falls back to each provider's configured model when discovery fails, and swaps
provider + model without restarting the session.

## 4. Tool layer

Custom tools added by the harness:

| Tool | Purpose | Guarded by |
| --- | --- | --- |
| `HttpRequest` | Precise HTTP(S) tests; saves the full exchange. | `Policy.CheckURL` before send and on every redirect; routes through the egress proxy. |
| `RecordFinding` / `UpdateFindingStatus` / `RetestFinding` / `ListFindings` | Findings store + per-finding Markdown report; stores an explicit or auto-derived `curl` PoC when HTTP proof exists. | Local artifacts only (`Permissions` allow; read-only safe). |
| `RecordEndpoint` / `RecordInput` / `UpdateInputStatus` / `ListEndpoints` / `ListInputs` | Surface map, source-to-sink flows and input dispositions (`safe`, `not_attackable`, `vulnerable`) for `/auto-input`. | Local artifacts only. |
| `RecordContext` | Fills/augments the Context tab (never overwrites operator text). | Local artifact only. |
| `ManageSession` | Named roles with headers, variables and cookie jars; set/delete/list/var/clear cookies. | Local artifact; secrets never echoed. |
| `ReplayAcross` | Replays one request as multiple roles and reports status/length/body-hash diffs. | Same scope/payload/egress checks as `HttpRequest`. |
| `WebSocket` | WebSocket frames with replies and saved transcript. | Scope/payload checks; guard proxy + CA. |
| `GRPC` | `grpcurl` list/describe/invoke. | Scope checks; proxy env; evidence saved. |
| `OASTURL` / `OASTEvents` / `OASTClear` | Blind-vulnerability callback URLs, event polling and clear. | Local listener; no target egress. |
| `Mobile` | Manifest surface map, device lab, proxy/CA, Frida pinning script. | `--mobile-lab` gates device mutations; path policy on files. |
| `RunScanner` / `ImportScan` / `ListScanResults` | Opt-in deterministic scanners; imported SARIF/JSON; dedup candidates. | Scope/path checks; candidates are not findings. |
| `SearchLessons` / `ListLessons` | Retrieve lessons relevant to an intent, or list all visible lessons. | Local artifact only. |

`tool.DefaultTools()` (Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash) are wrapped
by the path/command guards. MCP and `WebSearch` tools are appended without the
path/command wrapper.

## 5. Guardrails (`guardrails/`)

- **Egress** (`policy.go` + `proxy.go`): `AllowHost`/`CheckURL` accept loopback
  always (unless offline) and otherwise require `--scope`/`--allow-egress`
  (domain, `*.domain`, IP/CIDR, or URL). Bash HTTP(S) traffic and `HttpRequest`
  go through the local proxy, which re-checks the host and applies noise pacing.
- **Commands** (`CheckCommand`): real shell parse (`mvdan.cc/sh/syntax`),
  fail-closed on parse/substitution errors. A `hardDeny` set blocks privilege
  escalation, host/container/kernel/firewall control, partitioning, persistence,
  raw-network clients (`nc`, `nmap`, `telnet`, DB clients, `openssl s_client`)
  and `ssh`; installs and dangerous actions require the matching flags and/or
  approval. The dangerous set is **split into three independent categories**:
  `host` (`--allow-host-control`), `network` (`--allow-raw-network`), and
  `exec` (`--allow-inline-code`: inline interpreter code like `python -c` plus
  destructive `git push/reset/clean`). The legacy `--allow-dangerous` enables all
  three. A category that is **ON routes the command through the approval ask**
  (it never auto-allows); **OFF hard-denies without asking**. Inline code
  (`-c`/`-e`/attached flags, scriptless interpreters and shells reading stdin)
  is gated because it can bypass the egress proxy.
- **Paths** (`CheckPath`): resolves symlinks, confines reads/writes to allowed
  roots, blocks `.git` writes, session audit files, and secret material. Device
  sinks (`/dev/null`, `/dev/stdout`, …) are allowed as redirect targets. The
  writable/readable root lists are held in a lock-protected `fsState` shared by
  worker policy copies, so the Guardrails tab can add roots (`AddWriteRoot` /
  `AddReadRoot`) live while tools run.
- **Sandbox** (`sandbox.go`): bubblewrap with `/` read-only and `/tmp` tmpfs;
  the working/session sandbox and `--allow-path` roots are bind-mounted writable;
  `HOME`/`TMPDIR` move inside the sandbox.
- **Environment** (`env.go`): secret-looking vars are blanked and target HTTP(S)
  is forced through the guard proxy.
- **Strict egress** (`--strict-egress`): when a sandbox is active, Bash runs with
  `--unshare-net`, so subprocesses cannot open raw sockets and bypass `--scope`;
  testing then goes through `HttpRequest`. Without bwrap, Bash is refused rather
  than run unconfined.

## 6. Autonomous loop (`cli/auto.go` + `orchestrator/`)

1. **Bootstrap recon worker.** Before planning, one bounded read-only worker
   inventories the project and calls `RecordContext` to fill the Context tab. It
   never overwrites operator text: empty context is filled, non-empty context is
   only appended to (see `app.MergeContext`).
2. **Budget sizing and exhaustive coverage.** After recon, `engagementBudget`
   (`cli/budget.go`) scans the target (source files/bytes, mobile package, recon
   context) and sets the *initial* round count and total intent budget. The
   per-round intent count is left to the planner. `--rounds` / `--max-intents`
   override the initial estimate; `--intents` caps a round. `--auto` passes
   `Exhaustive: true` plus a `Coverage` reporter built from `coverageStore`
   (file-level: any successful Read) and the findings/surface stores (tested
   files). Tests, generated/docs/vendored files and `--coverage-exclude` globs
   are excluded from the denominator. In exhaustive
   mode `MaxRoundsHard`/`MaxTotalIntentsHard` become the practical ceiling
   (`exhaustiveBudgetCeiling`), so `extendRounds`/`applyPlan` grow the budgets
   until the planner finishes. An early `done` is deferred while
   `ReadFiles < TotalFiles` (testable files only); the planner input carries
   the reviewed/tested file counts, the excluded count and the unread/untested
   backlog. Three consecutive no-progress rounds end the
   run as `blocked` with the remaining backlog.
3. **Input-focused mode.** `/auto-input` sets `Options.InputFocus` and an
   `Inputs` reporter. The planner receives the direct/indirect input inventory
   and is told to map every input, trace its source-to-sink flow and test only
   those flows. `InputReport.Complete` gates done on flow-traced + triaged
   inputs; workers get the assigned input IDs and use `UpdateInputStatus`.
4. **Drain then plan.** Before each planning round, `Run` calls `runPending`
   to finish any intents still pending from earlier rounds (a resumed run, a
   manual retry, or an interrupted worker). Only then is the planner asked, so
   it always sees settled results and no old work runs behind the new plan.
5. **Planner** (`orchestrator.Plan`) returns JSON intents; the planner prompt
   includes the goal, application context, scope, source-first hint, facts,
   intent history and lessons retrieved for the current goal (not a fixed
   global block). Workers are instructed to call `SearchLessons` for their
   intent before acting.
6. **Workers** execute intents concurrently under a live-adjustable limit
   (`SetMaxWorkers`, Agents tab `−`/`+`). Each worker records findings and the
   intent result is written back to `orchestration.json`.
7. **Approvals.** Interactive auto runs route worker guardrail requests to the
   **Ask tab** (`tuiBridge.ask`); the worker blocks until the operator allows or
   denies, with no timeout. Non-interactive runs fail closed or rely on the
   `--allow-install`/`--allow-dangerous` flags.
8. **Operator steering.** The Chat tab stays live during a run: a typed message
   is forwarded to the orchestrator (`Orchestrator.Steer`) and injected into the
   next planner round and that round's worker prompts as authoritative guidance.
   Messages sent before the orchestrator attaches (during the bootstrap recon
   worker) are buffered by `app.SteerOrchestrator` and flushed on attach. The
   chat also mirrors concise planner events so it remains the operator/planner
   interface. A `/chat <prompt>` message is the exception: it runs one
   main-agent (`app.sess`) turn in parallel with its own cancel state and is not
   sent to the planner.
9. **Resolve.** Blocked/failed intents appear in the **Resolve** tab. Retry
   (`Orchestrator.RetryIntent`) resets one to pending so the next round
   re-dispatches it; accept (`ResolveIntent`) closes it as done. Both persist to
   `orchestration.json`; they act on the live run (there is no live loop after a
   run completes, so restart `/auto` with the same goal to resume).
10. **Pause/resume.** `/pause` marks the live orchestration `paused` before the
   UI cancels its context (`Orchestrator.Pause`); `/resume <session-id>` loads the
   session and continues a paused or interrupted running goal. Re-running
   `--auto` with the same goal also resumes an unfinished `orchestration.json`;
   interrupted workers are reset to pending.

## 7. RSI (`rsi/`)

Findings and retests propose positive/negative/caution lessons in an append-only
JSONL log (`~/.artemisia/lessons.jsonl`). Lessons are **global by default** (scope
`global`) and are **anonymized** before storage — finding titles/descriptions
are not stored, class/topics are restricted to a security vocabulary, URLs,
hosts, IPs, emails, paths, tokens, phone/CPF/CNPJ-style values, long ids and
numbers become placeholders, and explicit scopes/sessions are hashed — so they
carry over between projects without revealing the current target. Lesson ids are normalized (case/punctuation/ids collapsed) so
repeated observations strengthen one lesson instead of duplicating it. In `auto`
mode corroborated lessons are adopted and injected into later prompts; repeated
dead-end directions adopt a bounded caution lesson. Retrieval is lexical and
deterministic: `Store.Search` ranks visible lessons by cue/action overlap, exact
cue match, support, kind and recency. The planner queries with goal/context/facts
and each worker queries with its intent via `SearchLessons`; `ListLessons`
remains the unfiltered listing. The **TUI RSI tab shows only the lessons this
session created or strengthened** (`Store.BySession`), while prompt injection
draws on the full visible/global set. An explicit `--rsi-scope` isolates a run.
Modes: `auto|inject|shadow|off`; shadow never injects and disables search.

## 8. Trust boundaries and known limitations

| Boundary | Implementation |
| --- | --- |
| Egress (HTTP/S) | Egress allowlist + local proxy; `HttpRequest` re-checks every redirect. |
| Egress (raw sockets) | Only confined with `--strict-egress` + bwrap (`--unshare-net`); otherwise arbitrary code that opens raw sockets is not scope-checked. |
| Command → host | Parsed shell policy with `hardDeny` and install/dangerous gates; environment assignments, shell `-c` variants, heredocs/stdin, dynamic redirects, download flags and git global options are validated. |
| Target payloads | `CheckTargetPayload` scans HTTP body/query/header, curl/wget data/files and executed interpreter/shell scripts (including URL/base64 encodings) and blocks reverse/bind shells, persistence, secret/data access, exfiltration, lateral movement and privilege escalation. SSRF to metadata, unregistered loopback, out-of-scope private/internal services and local files is blocked; explicitly scoped internal destinations and registered OAST callbacks are allowed. `--poc-guard enforce|ask|off` selects the policy. |
| Filesystem | Path guards on file tools and common Bash read/write commands; Bash writes are fully confined only with bwrap. |
| Secrets → disk/log | Secret-file policy and environment scrubbing; MCP servers receive a scrubbed base environment but run as trusted host processes outside the command/path/egress wrappers. |
| Background tools | `Monitor`/`TaskOutput`/`TaskStop`/`TaskList` are disabled in every session because they would execute commands outside the guardrail wrapper. |
| OAST listener | Inbound HTTP callback receiver; bind loopback by default and expose only through an operator-controlled tunnel. Callback bodies are hostile data and are stored as evidence, not instructions. |
| Mobile lab | `Mobile` runs adb/frida from the harness process, outside the Bash netns; `--mobile-lab` is an explicit trust decision. Device traffic is scoped only through the `proxy` action. |
| Scanners | Optional external binaries enabled by `--scanners`; network targets pass the same scope/payload checks. Scanners and their templates are trusted local tooling. |
| MCP / browser | MCP servers run as trusted host processes and browser traffic does not automatically use the guard proxy; configure browser proxy and MCP roots deliberately. |

Tool output from target-facing tools is nonce-framed by Norma's per-tool
untrusted boundary (`UntrustedOutputTools`, default `--untrusted-framing
network`). `HttpRequest`, `WebFetch`, `Bash`, `WebSocket`, `GRPC`, `OASTEvents`
and MCP results are data-only blocks; `all` frames every tool and `off` disables
framing. Treat fetched content as hostile even with framing, and enable strict
egress plus a disposable VM/container when assessing untrusted targets.

## 9. Where to look next

- [`docs/README.md`](README.md) — which documents are current vs. legacy.
- [`roles.md`](roles.md) — authenticated roles, cookie jars, extraction and replay.
- [`scope.md`](scope.md) — scope syntax and deny/path rules.
- [`oast.md`](oast.md) — out-of-band callback receiver.
- [`protocols.md`](protocols.md) — HTTP/2, WebSocket, gRPC.
- [`mobile-lab.md`](mobile-lab.md) — manifest map, device lab, proxy/CA, pinning.
- [`scanners.md`](scanners.md) — opt-in deterministic scanners.
- [`coverage.md`](coverage.md) — file-level Code Read coverage and exclusions.
- [`input-focus.md`](input-focus.md) — `/auto-input` input-driven mode.
- [`docs/rsi-lessons.md`](rsi-lessons.md) — RSI behaviour.
- `scripts/verify.sh` — local checks.
