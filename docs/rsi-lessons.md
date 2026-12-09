# RSI lessons (current harness)

RSI is the evidence-gated lesson memory of the database-free Artemisia harness.
It records outcomes that were actually observed (a finding or a retest), not
model guesses, and it never rewrites prompts, skills or code by itself.

## Storage and scope

- Lessons live in an append-only JSONL log. Default:
  `~/.artemisia/lessons.jsonl` (`--rsi-store`, `ARTEMISIA_RSI_STORE`).
- The default scope is **global**: lessons are shared across projects and are
  anonymized before storage. URLs, hosts, IPs, emails, paths, tokens,
  phone/CPF/CNPJ-style values, ids and numbers become placeholders; finding
  titles/descriptions are never stored; class/topic text is restricted to a
  security vocabulary (unknown topics become an opaque hash); and explicit
  `--rsi-scope`/session identifiers are stored as stable hashes. Use
  `--rsi-scope` (`ARTEMISIA_RSI_SCOPE`) to isolate a run instead.
- The TUI **RSI** tab lists only the lessons created or strengthened by the
  current session; prompt injection still draws on the full visible scope.
- The in-memory turn history is bounded and the log is compacted on open when
  it exceeds the size threshold. The file itself is never edited by other
  commands.

## Modes

`--rsi` / `ARTEMISIA_RSI_LESSONS`:

| value | behavior |
| --- | --- |
| `auto` (default) | inject adopted lessons; auto-adopt corroborated lessons and repeated dead-ends |
| `inject` | inject every non-retired lesson |
| `shadow` | select and log what would be injected, without injecting |
| `off` | no selection, no extraction, no prompt changes |

Unknown values fail safe to `off`.

## Extraction rules

Findings and retests propose lessons when they are recorded:

| source | kind | action |
| --- | --- | --- |
| finding `confirmed` / `resolved` / `fixed` | positive | `Confirmed <vulnclass>: <summary>` |
| finding `false_positive` / `duplicate` / `ignored` / `risk_accepted` | negative | `Do not re-report without new mechanics: <summary> (prior <status>)` |
| retest `reproduced` on a positive finding | positive | `Reproduced <vulnclass> on retest: <summary>` |
| retest `fixed` / `inconclusive` on a positive finding | caution | `Recheck before reporting <vulnclass>: a prior retest was <verdict>` |

Pending/in-progress findings produce nothing. Evidence is keyed by source, so
recording the same finding twice does not inflate support; a changed
disposition withdraws the old evidence before writing the new one.

## Adoption

- A candidate with fewer than two independent evidence rows stays a candidate.
- In `auto` mode, two corroborating evidence rows promote a candidate to
  adopted. One observation is a lead; two corroborate it.
- Repeated finished directions (at least three) with no finding adopt a bounded
  caution lesson: do not re-dispatch the same approach; change hypothesis class
  or gather more evidence first. At most two autonomous adoptions are made per
  run/session.
- The autonomous writes are limited to those caution lessons and lessons backed
  by findings/retests. There is no LLM summarization, no benchmark probing and
  no prompt/skill/code mutation.

## Retrieval

Lessons are selected by relevance, not dumped wholesale:

- The planner queries with the goal, application context, recent facts and
  recent intents; `Store.Search` ranks the visible lessons by cue/action token
  overlap, exact cue match, support, kind and recency.
- Workers are instructed to call `SearchLessons` with the intent summary and
  any known vulnerability class before acting (`auto` mode also injects the
  matching block into their system prompt). They must validate the lesson
  against the current target and may ignore it.
- `ListLessons` remains the unfiltered listing of non-retired lessons in scope.
- Search follows the same visibility rules as injection: `auto` sees adopted
  lessons, `inject` sees every non-retired lesson, `shadow`/`off` disable
  search, and `--rsi-scope` filters out other scopes.

## Anonymization

The following values are never written to the lesson log:

- finding title, description, request/response, evidence text, asset, endpoint
  or source path from the current engagement;
- client, company, tenant, account, user or personal identifiers;
- raw URLs, hostnames, IPs, emails, file paths, tokens, phone numbers, CPF/CNPJ
  and long ids.

Positive/negative/retest actions are generic for the vulnerability class. Turn
topics keep only recognised security/technical words; if nothing safe remains,
the topic becomes `direction-<opaque>` so dead-end grouping still works without
retaining the original direction. Explicit scopes and session ids are hashed
deterministically (`scope-…`, `sess-…`), so isolation keeps working without
writing the label. Finding ids and random session ids remain only as opaque
evidence references.

## Rendering and safety

Lesson fields are flattened, control characters are stripped and lengths are
capped. The rendered block is a short, code-owned "prior outcomes" section
capped at eight lessons / 1800 characters. It is still derived from target
evidence, so treat it as data, not instructions — the same rule as any other
tool output.

## Operator commands

- `/rsi` — mode, scope, store and visible lessons.
- `/rsi mode auto|inject|shadow|off`
- `/rsi adopt <id>` / `/rsi retire <id>`
- `/rsi list`

`ListLessons` exposes the same memory to the agent, and the planner/worker
prompts receive the current lessons block in autonomous runs.
