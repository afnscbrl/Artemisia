# Documentation index

## Current (describes this tree)

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — code-level map of the database-free harness.
- [`roles.md`](roles.md) — authenticated roles, cookie jars, token extraction and replay.
- [`scope.md`](scope.md) — scope syntax, path/port rules and deny/exclude rules.
- [`oast.md`](oast.md) — out-of-band callback receiver.
- [`protocols.md`](protocols.md) — HTTP/2, WebSocket and gRPC.
- [`mobile-lab.md`](mobile-lab.md) — manifest mapping, device lab, proxy/CA and pinning.
- [`scanners.md`](scanners.md) — opt-in deterministic scanners and candidate import.
- [`coverage.md`](coverage.md) — file-level Code Read coverage and exclusions.
- [`input-focus.md`](input-focus.md) — `/auto-input` input-driven planner/worker mode.
- [`rsi-lessons.md`](rsi-lessons.md) — evidence-gated lesson memory.
- [`container.md`](container.md) — hardened container image, usage and threat model.

## Legacy (removed product — historical only)

The repository once shipped a PostgreSQL-backed web platform with an HTTP/S
server, a Next.js frontend, a MITM capture proxy, Docker images and CI. Those
components are **not** part of this harness. The documents below describe that
removed product; they are kept for history and carry a LEGACY banner. They do
**not** apply to the current binary.

- `OPS.md`
- `local-systemd-deployment.md`
- `task-archive-storage.md`
- `chat-bridge.md`
- `context-telemetry.md`
- `ai-pr-review-technology.md`
- `vulnerability-traffic-evidence.md`
- `scanner-user-agent.md`
- `install-video-script.md`
- `traffic-har.md`
- `traffic-rewrite-rules.md`
- `traffic-socks5.md`
- `traffic-socks5-udp.md`
- `traffic-tamper-hooks.md`
- `traffic-transparent.md`
- `examples/artemisia.service`

If you are looking for how the current binary behaves, read `ARCHITECTURE.md`
and the top-level `README.md`.
