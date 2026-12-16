# Running Artemisia in a hardened container

Artemisia is a terminal harness that executes Bash commands and HTTP requests
under explicit guardrails. The container image in this repository runs it as an
unprivileged, read-only-root process with all Linux capabilities dropped, so a
compromised or misbehaving target cannot easily reach the host.

The container is the outer isolation boundary. The harness still enforces its
own scope, egress, command and filesystem policies inside it.

## Quick start

### Helper script (recommended)

```bash
# interactive TUI; the current directory is mounted at /work
export ANTHROPIC_API_KEY=...
./scripts/container.sh

# Fireworks AI (pick the model later with /models)
export FIREWORKS_API_KEY=...
./scripts/container.sh --provider fireworks

# one-shot against a target copy, with mutations allowed
ARTEMISIA_WORK_DIR=$PWD/target ./scripts/container.sh -p "map the auth endpoints" --yes

# force a rebuild (e.g. after changing EXTRA_PACKAGES)
ARTEMISIA_EXTRA_PACKAGES="nmap sqlmap gobuster" ARTEMISIA_REBUILD=1 ./scripts/container.sh
```

The script builds `artemisia:local` on first use and runs it with the same
hardening flags as the Compose service. Only `/work` (the target tree) and
`/data` (sessions, findings, RSI lessons, HOME) are writable.

### Docker Compose

```bash
printf 'ARTEMISIA_UID=%s\nARTEMISIA_GID=%s\n' "$(id -u)" "$(id -g)" > .env
mkdir -p .container/work .container/data
printf 'ANTHROPIC_API_KEY=%s\n' "$ANTHROPIC_API_KEY" > .env.container

docker compose build
docker compose run --rm artemisia                 # TUI
docker compose run --rm artemisia -p "audit ./src" --yes
```

`.env` and `.env.container` are gitignored. Compose interpolates the UID/GID so
the bind mounts stay writable without `chown`; without an `.env`, the service
runs as the image user `10001:10001` and `.container/data` must be owned by it.

### Plain Docker

```bash
mkdir -p target .container/data/{sessions,rsi,home}
docker build -t artemisia:local .
docker run --rm -it \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m \
  --pids-limit 512 --memory 4g --cpus 2 --shm-size 256m \
  --user "$(id -u):$(id -g)" \
  -e HOME=/data/home \
  -e ANTHROPIC_API_KEY \
  -v "$PWD/target:/work" \
  -v "$PWD/.container/data:/data" \
  -w /work \
  artemisia:local --scope app.example.com -p "test the staging API"
```

### Shell inside the container

```bash
ARTEMISIA_SHELL=1 ./scripts/container.sh   # hardened bash, /work and /data mounted
# inside:
artemisia --version
artemisia -p "map ./src" --yes
artemisia                                  # TUI
```

The shell keeps the same read-only root filesystem, dropped capabilities and
resource limits; only `/work` and `/data` are writable. Arguments are forwarded
to bash:

```bash
ARTEMISIA_SHELL=1 ./scripts/container.sh -c 'artemisia --version'
```

Equivalent raw command:

```bash
docker run --rm -it --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m \
  --user "$(id -u):$(id -g)" -e HOME=/data/home \
  -v "$PWD:/work" -v "$PWD/.container/data:/data" -w /work \
  --entrypoint /bin/bash artemisia:local
```

## What is in the image

| Component | Notes |
| --- | --- |
| Binary | Static Go build (`CGO_ENABLED=0`), `-trimpath`, stripped symbols |
| Base | `debian:13-slim` runtime, `golang:1.26.11-bookworm` builder |
| Base tools | `bash`, `curl`, `git`, `jq`, `openssl`, `dnsutils`, `file`, `python3`, `ripgrep`, `unzip`, `xz-utils`, `procps` |
| Mobile | `apktool` 3.0.3 and `jadx` 1.5.7 (pinned), `adb`, `aapt`/`aapt2`, `zipalign`, OpenJDK 21, `frida` 17.31 + `frida-tools` 14.13 + `objection` 1.12 in a venv |
| gRPC | `grpcurl` 1.9.3 (pinned), static build |
| Scanners | opt-in only: `ffuf`/`sqlmap` via `EXTRA_PACKAGES`; install nuclei/gitleaks/semgrep in a derived image. Enable with `--scanners`. |
| Browser | Debian Chromium 156, Node.js 20, `@playwright/cli` 0.1.25 (system Chromium, headless by default) |
| Python | `python3` 3.13 with `pip` and `venv`; extra packages belong in a venv |
| Skills | copied read-only to `/opt/artemisia/skills` |
| Config | `/etc/artemisia/artemisia.json` (dangerous switches off, no secrets) |
| User | `artemisia`, UID/GID `10001`, no password, no sudo |
| Init | `tini` as PID 1 for orphan reaping and signal forwarding |

Extra offensive scanners remain opt-in to keep the default surface predictable:

```bash
docker build -t artemisia:local \
  --build-arg EXTRA_PACKAGES="nmap sqlmap gobuster ffuf whatweb" .
```

`nuclei`, `subfinder`, `httpx` and `katana` are not Debian packages. Install
them in a derived image (pinned versions, verified checksums) or into
`/data/home` at runtime. Tool versions are build arguments:
`APKTOOL_VERSION`/`APKTOOL_SHA256`, `JADX_VERSION`/`JADX_SHA256`,
`PLAYWRIGHT_CLI_VERSION`, `FRIDA_VERSION`, `FRIDA_TOOLS_VERSION`,
`OBJECTION_VERSION`.

### Mobile and browser notes

- **Chromium has its sandbox disabled** (`--no-sandbox`) because the runtime
  drops all capabilities, sets `no-new-privileges` and strips setuid binaries
  (including `chrome-sandbox`). The container boundary is the sandbox; do not
  re-enable Chrome's sandbox inside this image without also granting the
  namespace privileges it needs. Playwright is preconfigured with
  `PLAYWRIGHT_MCP_BROWSER=chromium` and
  `PLAYWRIGHT_MCP_EXECUTABLE_PATH=/usr/bin/chromium`.
- If you prefer a Playwright-managed browser instead of the system Chromium,
  install it into the writable HOME and clear the executable override:
  `env -u PLAYWRIGHT_MCP_EXECUTABLE_PATH playwright-cli install-browser chromium`
  (browsers land in `/data/home/.cache/ms-playwright`).
- **Android USB devices are not reachable** from the container. Use static APK
  analysis (`apktool`, `jadx`) or `adb connect host:port` for network ADB. The
  `Mobile` tool's device actions (`connect`, `proxy`, `ca-install`,
  `pinning-apply`) require `--mobile-lab` and run adb/frida from the harness
  process, outside the Bash sandbox; keep the device on an isolated lab network.
- **iOS tooling** (`otool`, `xcrun`, codesign) is Apple-only and not included;
  analyze supplied IPAs with `unzip`/`strings`/rea, and use frida only against
  an authorized device.
- The venv (`/opt/artemisia/venv`) is root-owned and read-only; its CLIs
  (`frida*`, `objection`) are symlinked into `/usr/local/bin`. Debian's Python
  is externally managed, so install extra packages in your own venv, e.g.
  `python3 -m venv /data/home/venv && . /data/home/venv/bin/activate`.

## Hardening controls

### Image level (`Dockerfile`)

- Multi-stage build: no compiler, source or Go toolchain in the runtime image.
- Minimal package set, `--no-install-recommends`, apt lists and caches purged.
- All setuid/setgid bits stripped from the filesystem.
- Dedicated unprivileged user (UID/GID `10001`); no root password, no sudo.
- No credentials baked in: model keys are read from the environment.
- Harness defaults for dangerous actions stay off (`allow_install`,
  `allow_host_control`, `allow_raw_network`, `allow_inline_code`,
  `allow_all_egress`, `allow_secrets`).
- The harness itself blanks API keys/tokens from the environment of Bash
  subprocesses and confines writes to the target/session roots.

### Runtime level (`compose.yaml`, `scripts/container.sh`)

| Control | Setting |
| --- | --- |
| Root filesystem | `--read-only` |
| Capabilities | `--cap-drop ALL` |
| Privilege gain | `--security-opt no-new-privileges` |
| Seccomp | Docker default profile left enabled |
| User | host UID/GID via `--user` (never root) |
| Writable paths | `/work` (target) and `/data` (artifacts) only |
| `/tmp` | tmpfs `noexec,nosuid,nodev,size=256m` |
| Resources | `--pids-limit`, `--memory`, `--cpus`, `--shm-size 256m` |
| Network | default bridge; no `--network host` |
| Volumes | never mount the Docker socket, `$HOME`, SSH keys or cloud credentials |
| Restart | `no` — the container is disposable |

### Host-level recommendations

- Prefer rootless Docker or `userns-remap` so even a kernel/namespace bug does
  not expose host root.
- Run one engagement per container (`--rm`) and keep only `/data` for evidence.
- Apply network egress policy at the host/firewall level in addition to the
  harness `--scope`/`--allow-egress` rules, especially against untrusted
  targets. The harness routes Bash HTTP(S) through its guard proxy, but the
  container boundary should not be the only egress control.
- Keep the default seccomp profile; do not add `--privileged`, `--device`,
  `--network host` or extra capabilities for convenience.
- `--cap-drop ALL` also blocks raw-socket tools (`nmap -sS`, `ping`,
  packet capture). Add `--cap-add NET_RAW` only when raw network testing is
  explicitly in scope and the harness `--allow-raw-network` switch is enabled.
- Pin base images by digest and rebuild regularly for the Debian/Go security
  updates.

### Greybox, OAST and scanners in the container

- **OAST** is off by default; `--oast local` binds `127.0.0.1:<random>`. A target in the same container
  network can reach it only if you use a reachable address/public tunnel; set
  `--oast-public-url https://oast.example.test` when the target is remote and
  the tunnel routes back to the listener. Disable with `--oast off`.
- **Roles** live in `<session>/roles.json` (0600) under `/data`; back up or
  delete `/data` per engagement. Request evidence files also contain the headers
  that were sent; treat `/data` as sensitive.
- **Scanners** are opt-in and need the binary on `PATH`. Build a derived image or
  use `--scanners` only for tools you installed. `--mobile-lab` does not relax
  the Bash guardrails; it only enables the Mobile tool's device actions.

### Caveats

- The harness intentionally runs commands and can modify `/work`; that is its
  job. Never mount a directory you are not willing to have changed or read.
- `bubblewrap` is not installed. The in-process sandbox detection
  (`--sandbox auto`) therefore disables itself and Bash runs under the container
  boundary. Nested bwrap usually needs additional privileges/userns settings in
  Docker, so leaving the container as the sandbox is the safer default. Use
  `--sandbox on` only if you deliberately enable nested namespaces.
- Chromium and any Java/APK tooling share the container's process and memory
  budget. The default limits (`--memory 4g`, `--shm-size 256m`, 512 PIDs) suit
  one engagement; raise them deliberately for heavy browser fuzzing or large
  APK batches.
- The container mitigates host compromise, not model mistakes. For hostile or
  high-risk targets, run the container inside a disposable VM.
- HTTP(S) traffic and model traffic still need network access. For fully
  offline source review, the model API must be reachable through
  `--llm-proxy` or the provider endpoint; `--offline` only blocks target
  traffic.

## Persistence layout

```
/work                     target source tree (bind mount, writable)
/data                     artifact root (bind mount, writable)
├── sessions/             transcripts, findings, HTTP captures, tool output
├── rsi/lessons.jsonl     evidence-gated lesson memory
└── home/                 HOME (OAuth credentials, caches)
```

Per-finding Markdown reports default to `/work/artemisia/findings`. Use
`--findings-dir /data/findings` to keep them off the target tree. In
`--read-only` mode reports go to the session directory under `/data` instead.

## Configuration

`/etc/artemisia/artemisia.json` provides container defaults. Flags and
`ARTEMISIA_*` environment variables override it. The most useful ones:

| Variable | Purpose |
| --- | --- |
| `ARTEMISIA_LLM_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `FIREWORKS_API_KEY`, `OPENCODE_API_KEY` | model credentials (runtime only) |
| `ARTEMISIA_LLM_PROVIDER`, `ARTEMISIA_LLM_MODEL`, `ARTEMISIA_LLM_BASE_URL` | provider selection (`fireworks` maps to the OpenAI-compatible Fireworks endpoint; the model is optional until chosen with `/models`) |
| `ARTEMISIA_PROXY`, `ARTEMISIA_PROXY_CA`, `ARTEMISIA_LLM_PROXY` | target/LLM proxies |
| `ARTEMISIA_SCOPE`, `ARTEMISIA_ALLOW_EGRESS` | authorized target scope |
| `ARTEMISIA_PERMISSION` | `default`, `plan` (read-only) or `bypass` |
| `ARTEMISIA_SANDBOX` | `auto` (default), `on`, `off` |
| `ARTEMISIA_NOISE_PROFILE` | request pacing |

In the TUI/REPL, `/models` fetches the catalogs of connected providers
(OpenAI-compatible `/models`, Anthropic `/v1/models`, OpenCode Go and Fireworks
serverless) and lets you choose a provider/model without restarting the session.
`--provider` can be used without `--model`; the harness waits for a `/models`
selection before sending model requests.

Build-time overrides are also available: `ARTEMISIA_VERSION`,
`ARTEMISIA_EXTRA_PACKAGES`, `ARTEMISIA_IMAGE`, `ARTEMISIA_WORK_DIR`,
`ARTEMISIA_DATA_DIR`, `ARTEMISIA_REBUILD`, `ARTEMISIA_DOCKER_ARGS`. The
Playwright and Python toolchain paths can be overridden with
`PLAYWRIGHT_MCP_BROWSER`, `PLAYWRIGHT_MCP_EXECUTABLE_PATH` and `PATH`.

## Verifying the hardening

```bash
# image runs unprivileged
docker run --rm --entrypoint id artemisia:local
# uid=10001(artemisia) gid=10001(artemisia) groups=10001(artemisia)

# no setuid/setgid binaries remain (no output expected)
docker run --rm --entrypoint bash artemisia:local -lc \
  'find / -xdev -type f -perm /6000 -print'

# skills and config are present and read-only to the runtime user
docker run --rm --entrypoint bash artemisia:local -lc \
  'ls -ld /opt/artemisia/skills /etc/artemisia/artemisia.json'

# bundled toolchains
docker run --rm --entrypoint bash artemisia:local -lc \
  'apktool --version; jadx --version; frida --version; \
   chromium --version; playwright-cli --version; pip --version'

# version smoke test with the hardened flags
docker run --rm --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp \
  --user 10001:10001 -e HOME=/data/home \
  artemisia:local --version
```

## Building a derived image

Prefer `--build-arg EXTRA_PACKAGES="..."` for anything in Debian. For tools that
are not packaged, derive from this image, install a pinned release as root, strip
setuid bits again and return to the unprivileged user:

```dockerfile
FROM artemisia:local

USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends whatweb \
 && rm -rf /var/lib/apt/lists/* \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} +
USER 10001:10001

# keep the hardened entrypoint inherited from the base image
```

Do not add `sudo`, SSH daemons or setuid helpers to a derived image; extend the
tool list instead.
