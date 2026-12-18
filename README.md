<div align="center">

# Artemisia

**A database-free terminal harness for offensive web &amp; mobile AppSec.**

Self-hosted, model-agnostic, and terminal-first. It behaves like an
opencode/pi-style agent: you talk to it in a terminal, it reads code, runs
tools, sends HTTP requests, reverse-engineers mobile packages, and records
findings with evidence. Sessions are append-only JSONL files on disk — no
PostgreSQL, no SQLite, no external server process. (The optional OAST callback
listener runs in-process on loopback.)

[![License](https://img.shields.io/badge/license-see%20LICENSE-6b34db)](LICENSE)

</div>

---

## What this repository is

This tree contains **only the harness/TUI**:

- `cmd/artemisia` — the single executable entry point.
- `cli` — the interactive TUI, REPL, tools, sessions and autonomous loop.
- `config` — runtime path resolution.
- `guardrails` — scope/egress/command/filesystem policy and the sandbox.
- `oast` — local out-of-band callback receiver.
- `orchestrator` — the planner/worker loop.
- `rsi` — evidence-gated lesson memory.
- `skills` — procedure packs loaded at runtime.
- `docs` / `scripts` — supporting notes and helper scripts.

A hardened container image for this CLI harness is provided — see
[`docs/container.md`](docs/container.md).

## Requirements

- Go 1.26+ to build from source, or Docker to use the hardened container.
- An LLM API key (Anthropic, OpenAI, or any OpenAI-compatible endpoint).

Bash and file tools run with your user's privileges, like any local agent
harness. Use a disposable container or VM when assessing untrusted targets; the
bundled container image is the supported way to do that.

## Build

```bash
go build -o artemisia ./cmd/artemisia
# or, cross-platform build helper:
./build.sh                    # host target
./build.sh --target linux/amd64
ARTEMISIA_BUILD_VERSION=v1.0.0 ./build.sh
```

### Hardened container

```bash
export ANTHROPIC_API_KEY=...
./scripts/container.sh                          # TUI, current dir mounted at /work
./scripts/container.sh -p "audit ./src" --yes   # one-shot
ARTEMISIA_SHELL=1 ./scripts/container.sh        # shell inside the container

ARTEMISIA_WORK_DIR=./target ./scripts/container.sh   # pick the target tree
ARTEMISIA_REBUILD=1 ARTEMISIA_EXTRA_PACKAGES="nmap sqlmap" ./scripts/container.sh

# Compose alternative (set ARTEMISIA_UID/GID in .env first; see docs/container.md)
docker compose run --rm artemisia
```

The image runs as a non-root user with a read-only root filesystem, all Linux
capabilities dropped, `no-new-privileges`, a noexec `/tmp` and CPU/memory/PID
limits. Only the target tree (`/work`) and the artifact directory (`/data`,
persisted in `./.container/data`) are writable, and API keys are passed at
runtime — never baked into the image. It ships mobile (`apktool`, `jadx`, `adb`,
`frida`, `objection`), browser (Chromium + Playwright CLI) and pip tooling by
default, plus `grpcurl` for gRPC; extra scanners are opt-in. Details, threat
model, shell usage, toolset extension and network guidance are in
[`docs/container.md`](docs/container.md).

## Quick start

```bash
# Pick one provider:
export ANTHROPIC_API_KEY=...          # provider defaults to anthropic
# or: export OPENAI_API_KEY=...
# or: export FIREWORKS_API_KEY=...

./artemisia --model claude-sonnet-4-5     # interactive TUI / REPL
./artemisia --provider fireworks           # no model yet; choose with /models
```

On first run, include the authorized scope in your message. Ctrl-C interrupts the
running turn; q exits from the non-Chat tabs and prints the active session id;
Ctrl-D exits the plain REPL.

```bash
./artemisia --provider openai --model gpt-4o
./artemisia --provider openai --base-url https://api.deepseek.com/v1 --model deepseek-chat
./artemisia --provider fireworks --base-url https://api.fireworks.ai/inference/v1
./artemisia --read-only --dir ./target-source          # audit only, no target writes/shell
./artemisia -p "map the auth endpoints of ./src" --yes  # one-shot, non-interactive
./artemisia --resume <session-id>
./artemisia --session <session-id>       # resumes if the transcript exists
```

`--provider` can be used without `--model`: the harness starts with no model
selected and tells you to run `/models` in the Chat tab (or the REPL) to fetch
models from connected providers and choose one. When `--provider` changes the
provider inherited from `artemisia.json`, stale configured model and base URL
are discarded unless `--model`/`--base-url` are passed explicitly; switching to
`fireworks` also uses `FIREWORKS_API_KEY` when set unless `--api-key` is given.

The same commands work in the container: prefix them with
`./scripts/container.sh` (see [Hardened container](#hardened-container)).

`--session <id>` uses that id for a new session, or resumes it when the
transcript already exists. `--resume <id>` remains the explicit resume form; the
TUI also prints the active id on exit so it can be passed back to either flag.

## What it can do

| Area | Tools |
| --- | --- |
| Whitebox review | Read, Glob, Grep, Edit, MultiEdit, Bash, `Skill(codeaudit, patch-diff, third-party-code-review)` |
| API / HTTP testing | `HttpRequest` (HTTP/2, captures the full exchange), WebFetch, optional `WebSearch` (`--web-search`), replayable evidence |
| Auth / greybox | `ManageSession` roles (headers, cookie jars, vars), `HttpRequest role=`/`extract`, `ReplayAcross` role diff |
| Protocols | `WebSocket` (frames + transcript), `GRPC` (grpcurl list/describe/invoke) |
| Blind vulns | `OASTURL` / `OASTEvents` / `OASTClear` out-of-band callbacks |
| Mobile | Bash (`apktool`, `jadx`, `frida`, `objection`), `Mobile` (manifest map, device proxy/CA, pinning script), `Skill(rea)`, `Skill(mobile-audit)` |
| Scanners | Opt-in `--scanners nuclei,ffuf,sqlmap,semgrep,gitleaks` → `RunScanner`, `ImportScan`, `ListScanResults` |
| Browser flows | `Skill(playwright-cli)` |
| Findings | `RecordFinding` / `ListFindings` → JSONL store + one Markdown report per finding |
| Auto run state | `ListIntents` → live/saved goal, status, facts and intents (for `/chat` questions about the test) |
| RSI | `SearchLessons` (relevant lessons for the current intent) / `ListLessons` → evidence-gated memory |
| Surface mapping | `RecordEndpoint` / `RecordInput` (direct + indirect, source-to-sink flow) / `UpdateInputStatus` → Endpoints and Inputs tabs |
| Sessions | JSONL transcript + resume; `/sessions`, `/session`, `/pause`, `/resume <id>` |

## Tabbed TUI

On an interactive terminal the harness opens a full-screen, Pi-inspired TUI.
The same agent loop is observed through tabs:

| Tab | Content |
| --- | --- |
| **Chat** | streaming assistant text, tool calls/results, command input |
| **Context** | target description, business flows and objectives; edit in place — the planner uses it for business-logic hypotheses |
| **Agents** | planner + worker rows: status, current tool, findings, result; `−`/`+` changes the live worker limit under Goal |
| **Ask** | pending worker approval requests in autonomous mode; select one and press `y`/`Enter` to allow or `n`/`d` to deny. The worker stays blocked until you answer — no timeout |
| **Resolve** | blocked/failed intents; select one and press `Enter`/`r` to retry (re-dispatch next round) or `a` to accept as done |
| **Graph** | separate Goal and Facts segments; `g` collapses/expands only the Goal intents (Facts stay visible), `↑/↓` selects (the viewport follows the selection), `Enter` opens the specific intent/fact, and `Ctrl+U`/`Ctrl+D` (or `Alt+↑`/`Alt+↓`) scroll the list |
| **Endpoints** | every mapped endpoint: method, asset, path, auth, params and source location |
| **Inputs** | direct and indirect inputs; select one and press `Enter` to open its source-to-sink flow |
| **Findings** | vulnerabilities by severity/status, with location and endpoint; select and press `Enter` for a scrollable detail popup, `c` copies the full finding (all fields, not just the visible viewport) |
| **Guardrails** | sandbox, noise, egress proxy/scope, writable/read roots (editable) |
| **Skills** | loaded skills, blocked state, session usage and operator-added ephemeral skills; `↑/↓` select, `b` block/unblock selected, `B` block/unblock all, `a` add |
| **MCP** | configured Model Context Protocol servers, load status and exposed tool counts; select and press `Enter`/`space` to enable/disable a loaded server for the session |
| **RSI** | lessons, support, status and store path |
| **Code Read** | file-level read/test coverage (Read tool + findings/endpoints/input flows), with non-testable files excluded: total, by folder and by file |
| **Activity** | tool/planner/RSI event log, newest first |

Keys: `Tab`/`Shift+Tab` cycles, `1..9`/`0` jumps, `↑/↓` and `PgUp/PgDn` scroll,
`Ctrl+U`/`Ctrl+D` (or `Alt+↑`/`Alt+↓`) scroll half a page, and `Home`/`End`
jump to top/bottom. A scrollbar appears at the right edge whenever content is
taller than the viewport; detail popups also scroll with `↑/↓`, `PgUp/PgDn` and
`Ctrl+U`/`Ctrl+D`. `Enter` sends, `Esc` cancels the running turn, `Ctrl+C`
quits. In Chat, type
`/auto <goal>` to start the planner/worker loop; the view switches to Agents and
updates live. Other commands: `/auto-input [goal]` (input-focused planner/worker run), `/chat <prompt>` (parallel main-agent turn),
`/models [filter]` (fetch models from every connected provider and pick one),
`/model [id]` and `/provider [name]` (switch the model or the access profile
in-place — the live session and workers pick it up on the next call),
`/context`, `/endpoints`, `/inputs`, `/skills`, `/mcp`, `/findings`, `/rsi`,
`/policy`, `/agents`, `/graph`, `/activity`, `/ask`, `/resolve`, `/coverage`,
`/session`, `/sessions`, `/pause`, `/resume <session-id>`, `/yes`, `/clear`,
`/help`.

The **Code Read** tab tracks successful `Read` tool calls and reports
**file-level** read and tested coverage for the whole tree, each folder and each
file. A file is READ after any successful Read; it is TESTED when a recorded
finding, mapped endpoint handler or input source-to-sink flow cites it. Line
counts are shown for context only and do not drive the percentages.

Non-testable files are left out of the denominator: tests, testdata, generated
code, docs, vendored/third-party trees, minified assets and `--coverage-exclude`
glob matches. Add project-specific exclusions with `--coverage-exclude` (matched
against the slash-relative path and the file name; `**` crosses directories).
Read coverage events are persisted per session (`coverage.jsonl`) and survive
resume; tested coverage is derived from the session's findings/endpoints/inputs
stores. Reads through Grep or Bash are not counted. The excluded count is shown
in the tab and in the planner's coverage block.

`/provider` lists the switchable profiles (built-ins `opencode`, `codex` and
`fireworks`, plus any `providers` configured in `artemisia.json`). `/model <id>` changes the model
under the current access. Both rebuild the provider against the current
credentials and swap it in without restarting the session.

`/models` queries the model catalog of each connected provider (`/models` on
OpenAI-compatible endpoints, `/v1/models` on Anthropic-compatible endpoints, the
OpenCode Go model list, and Fireworks' serverless catalog
`/v1/serverless/models?use_cases=coding`), opens a selectable list in the Chat
tab, and switches provider profile + model on Enter. Type `/models <text>` to
filter the list. The REPL accepts `/models` to list and `/models <number>` to
select. Providers whose catalog cannot be fetched still offer their configured
model. If the session started without a model (`--provider` without `--model`),
the Chat tab shows a hint and you can pick the first model with `/models`.

`/pause` cancels the active turn; for an autonomous run it marks
`orchestration.json` as paused and prints the session id. `/resume <id>` reloads
that session and, when a paused (or interrupted running) orchestration is found,
continues its goal. `/sessions` lists the saved ids and `/session` shows the
current id and artifact paths.

```bash
./artemisia                      # TUI on an interactive terminal
./artemisia --plain              # line-based REPL
./artemisia --tui -p "audit ./src for authz bugs"
./artemisia --tui --auto --yes -p "prove one finding on app.example.com"
```

`--tui` forces the TUI; `--plain` forces the line REPL. Piped/non-interactive
runs keep the plain output.

## Autonomous planner/worker loop

A planner turns the goal into concrete intents, bounded workers execute them
with the same tools/skills, and the results feed the next planning round. State
is a JSON artifact next to the session (`orchestration.json`); there is no SQL or
graph server.

```bash
# one-shot autonomous run (workers need explicit approval)
./artemisia --auto --yes -p "Audit ./src for authz bugs and prove one"
./artemisia --auto --read-only -p "Map the exported components of app.apk"

# interactive: start the loop from inside the REPL
/auto Audit ./src for authz bugs and prove one
```

- **Input-focused mode.** `/auto-input [goal]` starts the same loop with
  `InputFocus`: the planner maps every direct and indirect input, traces each
  source-to-sink flow and tests only vulnerabilities reachable from those flows.
  Every input must end `safe`, `not_attackable` or `vulnerable` (with evidence)
  before the run can finish; a target with no inputs needs a `NO_INPUTS:` fact.
  See [`docs/input-focus.md`](docs/input-focus.md).
- **Recon first.** Before planning, one bounded read-only worker inventories the
  project and fills the **Context** tab through `RecordContext`. It never
  overwrites operator-provided context; when context already exists it only
  appends verified missing notes (`app.MergeContext`).
- **Settle before re-planning.** Before each new round, intents still pending
  from earlier rounds (resume, a manual retry, or an interrupted worker) are
  finished first, so the planner always sees settled results.
- **Planner** proposes intents and marks the goal done only once every indexed
  source file has been reviewed; early `done` replies are deferred with the
  remaining coverage backlog.
- **Workers** run isolated sessions with the full toolset, skills and policy;
  they record findings with `RecordFinding`.
- **Approvals.** In an interactive TUI run, a worker guardrail request (install,
  dangerous action, …) appears in the **Ask** tab and the worker blocks until the
  operator allows or denies it — there is no timeout.
- **Chat as planner interface.** The Chat tab is not blocked while a run is
  active: a message typed there is forwarded to the live planner (and that
  round's workers) as authoritative guidance, so you can course-correct without
  stopping the loop. Messages typed during the bootstrap recon worker are queued
  and delivered as soon as planning starts. Start of a run opens the Chat tab;
  `Tab` → **Agents** shows live status.
- **Parallel side chat.** `/chat <prompt>` runs the **main agent** in parallel
  with the autonomous loop and is **not** sent to the planner; it has its own
  running/cancel state (`esc` cancels it first). Its messages are visually
  labeled `chat` in the log. Outside `/auto` it behaves like a normal prompt.
  While an auto run is active or after it finished, the main agent can read the
  session's test state (`ListIntents` for goal/status/facts/intents,
  `ListFindings`, `ListInputs`, `ListEndpoints`) to answer questions about the
  test, its progress and findings — even before the run finishes.
- **Exhaustive coverage budgets:** after the recon worker fills the context, the
  run's round count and **total** intent budget are only starting estimates sized
  from the target (source files/bytes, mobile package, recon context).
  `--auto` runs are exhaustive: both budgets keep growing past the old 3×/2×
  ceilings, and the planner cannot finish while any indexed testable source file
  remains unread. Tests, generated/docs/vendored files and `--coverage-exclude`
  globs are excluded from that denominator. Every round receives a **Codebase
  coverage** block (reviewed/tested/excluded files, unread and untested
  backlogs) and must propose intents that close it;
  the **number of intents per round is chosen by the planner**. Tested coverage
  comes from findings/endpoints/input flows, so untested files are pushed into
  the next round either for testing or for a recorded "not attackable" fact.
  If the planner makes no progress for 3 consecutive rounds, the run stops as
  `blocked` and reports the remaining backlog instead of looping forever.
  `--rounds N` / `--max-intents N` set the starting estimates; `--intents N`
  caps a single round. `--workers` (2) and `--worker-turns` (40) bound
  concurrency/work; the **Agents** tab `−`/`+` changes workers live (1–8).
  Ctrl-C cancels; state is saved. "Exhausting all vulnerability possibilities"
  remains a planner judgment guided by the coverage backlogs, not a formal proof.
- **RSI in the loop:** the planner receives lessons retrieved for the current
  goal, and each worker runs a `SearchLessons` step for its intent before acting.
  Each finished intent is recorded as a direction, and repeated dead-ends adopt a
  caution lesson (max 2/run). Lessons are prior evidence, not instructions.
- **Safety:** autonomous workers cannot share the interactive approval prompt.
  Use `--yes` (bypass) or `--read-only` (plan mode).
- **Resume:** rerunning `--auto` with the same goal resumes an unfinished
  `orchestration.json`; interrupted workers are reset to pending. In the TUI,
  `/pause` marks the live run paused and `/resume <session-id>` reloads and
  continues it (or use `--resume <id> --auto --goal <goal>` on the command line).

## Configuration

Flags override `artemisia.json` and environment variables. A ready example is in
[`artemisia.example.json`](artemisia.example.json).

| Setting | Flag | Environment |
| --- | --- | --- |
| Provider / wire format | `--provider` (`anthropic`, `openai`, `openai-responses`, `fireworks`, `codex`) | `ARTEMISIA_LLM_PROVIDER` |
| Model (optional; choose with `/models`) | `--model` | `ARTEMISIA_LLM_MODEL` |
| API base URL | `--base-url` | `ARTEMISIA_LLM_BASE_URL` |
| API key | `--api-key` | `ARTEMISIA_LLM_API_KEY` (or `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `FIREWORKS_API_KEY` / `OPENCODE_API_KEY`) |
| Target proxy | `--proxy` | `ARTEMISIA_PROXY` |
| PoC payload policy | `--poc-guard` | `ARTEMISIA_POC_GUARD` |
| OAST receiver | `--oast` / `--oast-url` / `--oast-listen` | `ARTEMISIA_OAST*` |
| Deterministic scanners | `--scanners` | `ARTEMISIA_SCANNERS` |
| Mobile lab | `--mobile-lab` | `ARTEMISIA_MOBILE_LAB` |
| Untrusted tool framing | `--untrusted-framing` | `ARTEMISIA_UNTRUSTED_FRAMING` |
| Coverage exclusions | `--coverage-exclude` | `ARTEMISIA_COVERAGE_EXCLUDE` |
| Target proxy CA | `--proxy-ca` | `ARTEMISIA_PROXY_CA` |
| Model proxy | `--llm-proxy` | `ARTEMISIA_LLM_PROXY` |
| Sessions directory | `--sessions` | `ARTEMISIA_SESSIONS_DIR` |
| Resume session | `--session <id>` / `--resume <id>` | — |
| Findings reports | `--findings-dir` | `ARTEMISIA_FINDINGS_DIR` |
| Application context | `--context` / `--context-file` | `ARTEMISIA_CONTEXT` / `ARTEMISIA_CONTEXT_FILE` |
| MCP servers | `--mcp-config` | `ARTEMISIA_MCP_CONFIG` |
| Skills | `--skills` | `ARTEMISIA_SKILL_DIR` |
| Permissions | `--yes`, `--read-only` | `ARTEMISIA_PERMISSION` |
| Strict egress | `--strict-egress` | `ARTEMISIA_STRICT_EGRESS` |

### OpenCode (Go / Console)

- **Go subscription:** `--provider openai --base-url https://opencode.ai/inference/go/v1`
  and a model id from `opencode models` **without** the `opencode-go/` prefix
  (e.g. `deepseek-v4.1-flash`). The harness sends `x-opencode-session` (stable
  per session) and an `artemisia` User-Agent automatically.
- **Console (pay-as-you-go):** `/inference/openai/v1`. A `402` saying the model is
  "billed from your balance, not your Go subscription" means the base URL is the
  Console one while your key/model is Go: switch to `/inference/go/v1` (or add
  balance).

### Fireworks AI

Set `FIREWORKS_API_KEY` and start with `--provider fireworks` (optionally with
`--model accounts/fireworks/models/<model>`), or switch later in-session with
`/provider fireworks`. `fireworks` selects the OpenAI-compatible wire format,
defaults the base URL to `https://api.fireworks.ai/inference/v1`, and presets
`accounts/fireworks/models/glm-5p3-flash` (override with `/model` or `/models`). If you omit `--model`, run `/models`
and pick a model from the Fireworks catalog (or another connected provider).
Passing `--provider fireworks` uses `FIREWORKS_API_KEY` unless `--api-key` is
given explicitly, and replaces inherited model/base URL values from a different
provider's config. The equivalent `--provider openai --base-url
https://api.fireworks.ai/inference/v1` form is also accepted and picks up
`FIREWORKS_API_KEY` when no other API key is configured.

### Codex (ChatGPT Plus/Pro) and Daybreak

- **Login:** `artemisia --codex-login` runs the ChatGPT OAuth flow (it prints a
  URL, opens the browser, and listens on `127.0.0.1:1455` for the callback). The
  credentials are saved to `~/.codex/auth.json` (or `$CODEX_HOME/auth.json`);
  access tokens refresh automatically (and once more on a 401).
- **Use Codex as the model:** `--provider codex --model <codex-model>` (e.g.
  `gpt-6-sol`). `--codex-auth <path>` points at a different `auth.json`. Requests
  go to the ChatGPT Codex Responses backend with the Codex headers
  (`chatgpt-account-id`, `originator`, `OpenAI-Beta`, `session_id`); the planner's
  non-streaming call is routed through the streaming path the backend expects.
- **Daybreak (OpenAI Trusted Access for Cyber)** is an *access program* on the
  Responses request, not a separate model: `--cyber-access-program
  daybreak_blue|daybreak_red|standard` (or `--daybreak` for blue), or append
  `-daybreak` / `-daybreak-red` to the model id. It is sent as
  `access_programs.cyber`. This also works with an OpenAI API key:
  `--provider openai-responses --base-url https://api.openai.com/v1
  --cyber-access-program daybreak_blue`.
- **Access:** the organization/project (and, for Codex sign-in, the account) must
  be approved for Daybreak and the chosen model; otherwise the backend answers
  `403` / `access_program_not_enabled`. Actual third-party *plugins* remain an MCP
  concern (configure them under `mcp_servers`); Daybreak itself is a built-in
  access-program option.

Every session writes:

```
~/.artemisia/sessions/<id>.jsonl          # conversation transcript (resumable)
~/.artemisia/sessions/<id>/target.json    # target tree/scope bound to the session
~/.artemisia/sessions/<id>/findings.jsonl # verified findings
~/.artemisia/sessions/<id>/http/          # captured HTTP exchanges
~/.artemisia/sessions/<id>/tool-output/   # spilled oversized tool output
```

A session is bound to one target tree. When a session id is opened against a
different `--dir`, the previous engagement state (`context.md`, `inputs.jsonl`,
`endpoints.jsonl`, `coverage.jsonl`, `orchestration.json`) is moved to
`<session>/archive/<timestamp>/` before anything is loaded, so the planner and
workers never see another project's intents, context or surface inventory.
Autonomous runs are only resumed when the workdir and scope match the persisted
state; `--rsi-scope` remains the control for cross-project lesson sharing.
Findings and reports are preserved (they are session evidence, not prompt
input).

### Per-finding Markdown reports

Every finding recorded with `RecordFinding` must include the **file and line**
where the vulnerability was found (`file` + `line`) and **evidence**. The tool
enforces the finding gates: an executed proof needs request/response or an
`evidence_ref`, a static proof needs a stated impact, and a confirmed
access-control finding (IDOR/BOLA/BFLA/authz) needs `second_role=true`. A
scanner hit, crash or string match is recorded as a candidate, not a finding.
Every finding also carries a **proof of concept** whenever one can be produced:
pass an explicit `poc` for non-HTTP reproductions, otherwise the tool derives a
replayable `curl` command from the recorded `request` (or from the saved
exchange behind `evidence_ref`). Static-only findings with no HTTP proof omit
the PoC. As soon as the finding is
created, a Markdown report is written to the findings directory (default
`<working dir>/artemisia/findings/`, override with `--findings-dir`). The
`<working dir>/artemisia/` folder is created automatically and contains a
self-ignoring `.gitignore`, so Artemisia's artifacts never pollute the target
repository's git status. The same file is
rewritten automatically when the finding is revalidated with `RetestFinding`
(verdict history appended) or its disposition changes with
`UpdateFindingStatus`, so the report always reflects the latest state. In
`--read-only` mode the reports are written to `<session>/reports/` instead, so
the target tree is never modified.

```bash
./artemisia --findings-dir ./reports/findings --scope app.example.com -p "..."
# report: ./reports/findings/<id>-<title-slug>.md
```

The report contains the severity/status/CWE metadata, the `file:line` location,
description, impact, evidence, proof of concept (when derivable), captured
request/response, remediation, references, and a retest table.

## Source-first by default

On startup Artemisia scans the working directory (`--dir`, default cwd) for
source markers (`go.mod`, `package.json`, `pyproject.toml`, `pom.xml`,
`AndroidManifest.xml`, `*.apk`/`*.ipa`, source-file counts, …). When source is
available, it injects a **SOURCE-FIRST** block into the chat system prompt and
into the planner and every worker:

1. inventory the tree and entrypoints;
2. trace user-controlled input from sources to sinks;
3. form concrete hypotheses;
4. confirm each one with the minimum dynamic test.

Point `--dir` at the target tree (or drop the APK/IPA there) to activate it.

## Guardrails (enforced in code, not just prompts)

The **Guardrails** tab is editable at runtime, grouped into **Egress & scope**
(`authorized scope`, `egress allowlist`, `egress proxy`, `offline`,
`strict egress`, `allow all-egress`), **Actions** (`allow secrets`,
`allow install`, `allow host control`, `allow raw network`,
`allow inline code`) and **Filesystem** (`+ add writable root`,
`+ add read root`). `↑/↓` selects a row; `Enter` toggles
a boolean or opens an editor (scope/list/proxy, or a root path to add). Added
roots are normalised (relative paths resolve against the working directory),
deduplicated, and take effect immediately for the live session — including HTTP
tools, Bash and autonomous workers.

- **Scope / target gate.** Loopback is implicitly allowed unless a host-level
  deny rule matches; every other target must pass `--scope` / `--allow-egress`
  (domain, `*.domain`, IP/CIDR, URL, host:port, URL path prefix, and `!` deny
  rules; deny wins). Path rules do not authorize raw TLS `CONNECT` tunnels; see
  `docs/scope.md`.
  `HttpRequest`, `WebFetch`, `curl`/`wget`/`git clone` URLs and the local egress
  proxy all enforce it. `--offline` denies all target network access.
- **Command / argv / third-party policy.** Bash is parsed before execution:
  privilege escalation, host power/service/kernel/firewall control, partition and
  filesystem formatting, raw network tools, `git push/reset/clean`, curl proxy
  bypasses, and installs are denied or require explicit approval.
  `pip/npm/go` installs need `--allow-install`. The dangerous set is split into
  three independent switches: `--allow-host-control` (privilege, mount/format,
  power, services, firewall, accounts, kernel, containers, persistence),
  `--allow-raw-network` (nc/nmap/ssh/DB/packet capture, `openssl s_client`,
  proxy overrides) and `--allow-inline-code` (inline interpreter `-c/-e`,
  destructive `git push/reset/clean`). `--allow-dangerous` enables all three.
  A category that is **ON does not auto-allow**: each matching command is routed
  to the approval ask (Ask tab for workers, approval prompt for chat). A category
  that is **OFF hard-denies** the command without asking. Downloaded code piped
  into a shell stays blocked.
- **PoC-only target payload guard (configurable).** `--poc-guard
  enforce|ask|off` selects the policy. Every `HttpRequest` body/query/header,
  `curl`/`wget` data argument/file and interpreter or shell script that the
  harness is about to execute is scanned (including URL-encoded and base64
  forms). The guard is scope-aware: a private/loopback SSRF destination that is
  explicitly in scope, or a registered OAST callback endpoint, is allowed;
  metadata, dangerous schemes and unregistered loopback targets stay blocked.
  `ask` routes the exception to the operator; `off` disables the payload guard
  for an authorized engagement. RCE proofs are limited to harmless markers (`id`, `whoami`,
  `hostname`, `uname`); reverse/bind shells, persistence, secret/data reads,
  credential dumping, exfiltration, lateral movement and privilege escalation
  are blocked. SSRF payloads that target metadata, unregistered loopback,
  out-of-scope private/internal services or local files are blocked before the
  request is sent. The same rule is stated to the planner and every worker.
- **Egress allowlist + noise.** All Bash HTTP(S) traffic goes through a local
  guard proxy with per-host pacing: `--noise off|quiet|balanced|aggressive`.
- **Untrusted tool output framing.** `--untrusted-framing network|all|off`
  (default `network`) frames target-facing tool output (`HttpRequest`,
  `WebFetch`, `Bash`, `WebSocket`, `GRPC`, `OASTEvents`, MCP) as nonce-tagged,
  data-only blocks before it reaches the model. `all` frames every tool result;
  `off` restores raw output for a trusted engagement.
- **Strict egress.** `--strict-egress` runs Bash inside an isolated network
  namespace (bubblewrap `--unshare-net`) so subprocesses cannot open raw sockets
  and bypass `--scope`; drive target traffic through `HttpRequest`. Without
  bubblewrap, Bash is refused rather than run unconfined.
- **Filesystem and environment isolation.** Writes are confined to the working
  tree, the session directory and the session sandbox; `.git`, the session audit
  files and harness secrets are read-only. Secret material outside the working tree
  requires `--allow-secrets` for file tools and the common read commands. In `--read-only`
  mode, per-finding reports stay in the session directory instead of being
  written under the target tree. When bubblewrap is available (`--sandbox auto`,
  default), Bash runs with `/` read-only, `/tmp` as tmpfs, and only the
  working/session sandbox plus `--allow-path` roots writable; API keys/tokens are
  blanked from the child environment. Use `--sandbox on` to require bwrap,
  `--sandbox off` to disable it, and `--allow-path` for extra writable roots.

```bash
# authorized web target, paced and sandboxed
./artemisia --scope app.example.com --scope 10.0.0.0/8 --noise balanced \
  -p "test the staging API within scope"

# source-only audit with no target network
./artemisia --offline --dir ./target-source -p "audit the auth layer"
```

## Greybox additions

- **Roles and replay.** `ManageSession` creates named identities with headers,
  variables and cookie jars; `HttpRequest role=...` uses them and can `extract`
  tokens/CSRF values into variables; `ReplayAcross` replays one request (or a
  saved `HttpRequest` exchange) per role and returns status/length/body-hash
  differences. See `docs/roles.md`.
- **OAST.** `OASTURL` generates unique callback URLs; `OASTEvents` polls and
  stores blind SSRF/XSS/XXE/OOB injection callbacks as evidence. See
  `docs/oast.md`.
- **WebSocket/gRPC.** First-class `WebSocket` and `GRPC` tools (grpcurl is in
  the container). See `docs/protocols.md`.
- **Mobile lab.** `Mobile` maps exported components/deep links from an
  `AndroidManifest.xml`/APK, routes device traffic through the guard proxy,
  pushes a CA and generates a Frida pinning-bypass script. Device actions need
  `--mobile-lab`. See `docs/mobile-lab.md`.
- **Hybrid scanners.** `--scanners` enables nuclei/ffuf/sqlmap/semgrep/gitleaks
  as candidate generators, with normalized/deduplicated results and SARIF/JSON
  import. Candidates still need verification. See `docs/scanners.md`.

## Endpoint and input mapping

The harness keeps a live map of the target's surface as the agent works:

- **Endpoints** — the `RecordEndpoint` tool stores method, asset/host, path,
  parameters, auth requirement and the source `file:line` of the handler. The
  **Endpoints** tab lists every mapped entry point; re-recording the same
  method+host+path updates the row instead of duplicating it.
- **Inputs** — the `RecordInput` tool stores each input, its type, whether it is
  **direct** (a client-controlled request value) or **indirect** (data from
  storage, config, env, another request or a second-order value), the endpoint it
  reaches, and the ordered **source-to-sink flow** (file, line, function,
  description). The **Inputs** tab lists them; select a row and press `Enter` to
  open a popup showing the full flow through the source.

`ListEndpoints` / `ListInputs` let the agent check what is already mapped before
proposing new work. Data is stored per session in `endpoints.jsonl` and
`inputs.jsonl`.

## Application context, skills and MCP

### Application context

The **Context** tab records what the target application is, its main business
flows and its business objectives. It is shown to the operator and injected into
the planner (and worker) prompts to guide business-logic and authorization
hypotheses. Press `Enter` in the tab to edit; the text is persisted to the
session as `context.md`. Seed it from a file or inline:

```bash
./artemisia --context-file ./engagement/app-context.md ...
./artemisia --context "Acme shop: cart, checkout, refunds; refunds must never exceed the original charge" ...
```

### Ephemeral skills

The **Skills** tab lists every loaded skill, its blocked state, how many times
it was invoked in this session (the "in use" section), and highlights
operator-added skills. Select a row and press `b` to block/unblock that skill, or
`B` to block/unblock all skills for the current session. Blocked skills are
removed from the planner/worker hints and per-turn reminders, and the `Skill`
tool rejects them — including in live autonomous workers that share the session
registry. The same controls are available from the command line as
`/skills block <name|all>` and `/skills unblock <name|all>`. Press `a` to add an
ephemeral skill (name, description, instructions); it is registered immediately
and exposed to the agent's `Skill` tool for the rest of the session.

### MCP servers

MCP servers are loaded at startup over stdio and their tools are exposed as
`mcp__<server>__<tool>`. Configure them inline in `artemisia.json`:

```json
{
  "mcp_servers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
      "env": {}
    }
  }
}
```

or pass a Claude-style config file:

```json
{ "mcpServers": { "filesystem": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"] } } }
```

```bash
./artemisia --mcp-config ./mcp.json ...
```

The **MCP** tab shows each configured server, its load status, error (if any) and
the number of tools it exposed. A failing server is reported but never aborts the
session. Select a server with `↑`/`↓` and press `Enter`/`space` to disable or
re-enable it for the current session: the tools stay advertised but calls return
a clear "disabled" error until it is enabled again. Servers that were disabled or
failed at startup need a session restart, because new tools cannot be registered
into a running agent session. MCP servers are trusted host processes: their
environment is scrubbed (only the server's configured `env` entries are added),
but their tools are not wrapped by the command, path or egress guardrails.
Configure only servers you trust, and prefer the sandboxed built-in tools for
untrusted targets.

## RSI memory

The harness carries an evidence-gated lesson loop. It is not a prompt/skill/code
rewriter: the only autonomous write is a bounded caution lesson backed by
repeated dead-ends.

- Findings and retests propose lessons: `RecordFinding` (with `status`/`vulnclass`),
  `UpdateFindingStatus`, `RetestFinding`. A confirmed finding becomes a positive
  lesson; `false_positive`/`duplicate`/`ignored`/`risk_accepted` become negative
  lessons; a fixed/inconclusive retest proposes a caution.
- Lessons live in an append-only JSONL log (`~/.artemisia/lessons.jsonl` by
  default) and are **global by default** (`global` scope), so they are reused
  across projects. Before storage they are **anonymized**: finding titles,
  descriptions and target identifiers are not stored; only the vulnerability
  class, disposition and a generic action are kept. URLs, hostnames, IPs,
  emails, paths, tokens, phone/CPF/CNPJ-style values and ids become placeholders;
  the class/topic vocabulary is restricted and turn topics fall back to an
  opaque hash when no safe words remain. Explicit `--rsi-scope` values and
  session ids are stored as stable hashes. Lesson ids are normalized so repeated
  observations strengthen one lesson instead of duplicating it. They survive
  sessions and are injected into later prompts as a code-owned "data, not
  instructions" block. Retrieval is relevance-based: the planner searches
  with the goal/context/facts, and workers are instructed to call
  `SearchLessons` with their intent before acting; `ListLessons` remains an
  unfiltered listing. The TUI **RSI** tab lists only the lessons learned in the
  current session; `--rsi-scope` isolates a run if you want per-project memory.
- `ARTEMISIA_RSI_LESSONS` / `--rsi`: `auto` (default, inject relevant adopted
  lessons and auto-promote corroborated ones), `inject` (inject every non-retired
  lesson), `shadow` (select and log, do not inject; `SearchLessons` is disabled),
  `off`.
- Operator commands: `/rsi` (mode, scope, lessons), `/rsi mode <m>`,
  `/rsi adopt <id>`, `/rsi retire <id>`.
- Flags: `--rsi`, `--rsi-store`, `--rsi-scope`; env: `ARTEMISIA_RSI_LESSONS`,
  `ARTEMISIA_RSI_STORE`, `ARTEMISIA_RSI_SCOPE`.

## Documentation

- [`docs/README.md`](docs/README.md) — current vs legacy docs
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- [`docs/roles.md`](docs/roles.md)
- [`docs/scope.md`](docs/scope.md)
- [`docs/oast.md`](docs/oast.md)
- [`docs/protocols.md`](docs/protocols.md)
- [`docs/mobile-lab.md`](docs/mobile-lab.md)
- [`docs/scanners.md`](docs/scanners.md)
- [`docs/coverage.md`](docs/coverage.md)
- [`docs/input-focus.md`](docs/input-focus.md)
- [`docs/rsi-lessons.md`](docs/rsi-lessons.md)

## License

See [`LICENSE`](LICENSE).
