# Input-focused autonomous run (`/auto-input`)

`/auto-input [goal]` is an input-driven variant of the planner/worker loop. It
does not try to review the whole codebase; it maps every user-controllable input,
traces each source-to-sink flow and tests only vulnerabilities reachable from
those flows.

```
/auto-input
/auto-input test the multi-tenant invoice API
```

Start the TUI (`./artemisia`) and type the command in Chat. A one-shot CLI
`--auto-input` flag is not provided; the mode is a TUI/REPL command.

With no argument, the goal defaults to mapping every direct and indirect input,
tracing the flows and testing only those flows.

## What the planner does

1. **Inventory.** Direct inputs: query, body, JSON, form, header, cookie, path,
   file upload, GraphQL argument, deep link. Indirect inputs: database/cache/
   storage, config/env read at request time, another request, second-order data.
   Each is recorded with `RecordInput` (endpoint, source file:line, sink and the
   ordered flow).
2. **Trace.** Proposes flow-tracing intents for mapped inputs. The planner sees
   an **Input inventory** block with total direct/indirect counts, how many are
   flow-traced and triaged, and the untraced/untriaged backlog.
3. **Test.** Proposes focused test intents that name the input IDs in `inputs`.
   Workers are told to work only on those inputs; unrelated endpoints, broad
   recon and scanners are out of scope for the run.
4. **Disposition.** Before done, every input needs `UpdateInputStatus`:
   `safe` or `not_attackable` with a reason, or `vulnerable` after a finding that
   passes the finding gates. A test without a disposition keeps the input in
   the backlog.

If the target truly has no user-controllable inputs, the planner records a fact
starting with `NO_INPUTS:`; that is the only way a zero-input run may finish.
Otherwise it is deferred and eventually blocked with the remaining backlog.

## Tools

| Tool | Use |
| --- | --- |
| `RecordInput` | Map a direct/indirect input, sink and ordered flow. Status defaults to `mapped`, or `flow_traced` when a flow/sink is present. |
| `UpdateInputStatus` | Final disposition: `mapped|flow_traced|testing|safe|not_attackable|vulnerable|blocked`. `safe`/`not_attackable` require notes. |
| `ListInputs` | Retrieve IDs and full flows; workers use it for their assigned inputs. |
| `RecordEndpoint` | Map the entry point that carries the input. |
| `RecordFinding` | Record a verified vulnerability; the input must then be marked `vulnerable`. |

## Gate and UI

The orchestrator cannot finish while any input is missing a flow or a final
disposition. Progress advances when input counts change; three consecutive
no-progress rounds stop the run as `blocked` with the untraced/untriaged list.
The **Inputs** tab shows the status per input and the flow popup shows notes.
`InputFocus` is persisted in `orchestration.json`, so resuming via
`/resume <session-id>` keeps the mode.

Source coverage remains available in normal `/auto` runs; `/auto-input` is
deliberately narrower and does not require every source file to be read. Use it
when the goal is input-driven vulnerability analysis rather than a full audit.
