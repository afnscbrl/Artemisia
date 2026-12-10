#!/usr/bin/env bash
# Run Artemisia in a hardened, disposable Docker container.
#
# Usage:
#   scripts/container.sh                           # TUI in the current directory
#   scripts/container.sh -p "audit ./src" --yes    # one-shot, non-interactive
#   ARTEMISIA_SHELL=1 scripts/container.sh         # shell inside the container
#   ARTEMISIA_WORK_DIR=./target scripts/container.sh
#   ARTEMISIA_REBUILD=1 scripts/container.sh
#
# Hardening applied here: unprivileged uid/gid, read-only root filesystem, all
# capabilities dropped, no-new-privileges, stock seccomp, noexec/nosuid tmpfs
# for /tmp, and PID/memory/CPU limits. Only the working tree (/work) and the
# artifact directory (/data) are writable.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${ARTEMISIA_IMAGE:-artemisia:local}"
WORK_DIR="${ARTEMISIA_WORK_DIR:-$PWD}"
DATA_DIR="${ARTEMISIA_DATA_DIR:-$ROOT/.container/data}"

die() { printf 'container.sh: %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || die "docker is required"

case "$WORK_DIR" in /*) ;; *) WORK_DIR="$PWD/$WORK_DIR" ;; esac
case "$DATA_DIR" in /*) ;; *) DATA_DIR="$PWD/$DATA_DIR" ;; esac

mkdir -p "$WORK_DIR" "$DATA_DIR/sessions" "$DATA_DIR/rsi" "$DATA_DIR/home"
chmod 700 "$DATA_DIR/sessions" "$DATA_DIR/rsi" "$DATA_DIR/home" 2>/dev/null || true

if [ "${ARTEMISIA_REBUILD:-0}" = "1" ] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build \
    --build-arg "VERSION=${ARTEMISIA_VERSION:-dev}" \
    --build-arg "EXTRA_PACKAGES=${ARTEMISIA_EXTRA_PACKAGES:-}" \
    -t "$IMAGE" "$ROOT"
fi

# Forward harness configuration and provider credentials that are exported in
# the host shell. Host-side runner settings are excluded.
env_args=()
while IFS= read -r name; do
  case "$name" in
    ARTEMISIA_IMAGE|ARTEMISIA_REBUILD|ARTEMISIA_DOCKER_ARGS|ARTEMISIA_EXTRA_PACKAGES|ARTEMISIA_VERSION|ARTEMISIA_UID|ARTEMISIA_GID|ARTEMISIA_WORK_DIR|ARTEMISIA_DATA_DIR|ARTEMISIA_SESSIONS_DIR|ARTEMISIA_RSI_STORE|ARTEMISIA_SKILL_DIR|ARTEMISIA_HARNESS_CONFIG|HOME)
      continue
      ;;
  esac
  case "$name" in
    ARTEMISIA_*|ANTHROPIC_API_KEY|OPENAI_API_KEY|OPENCODE_API_KEY|CODEX_HOME|TERM|HTTP_PROXY|HTTPS_PROXY|NO_PROXY|http_proxy|https_proxy|no_proxy)
      if [ -n "${!name:-}" ]; then
        env_args+=(-e "$name")
      fi
      ;;
  esac
done < <(compgen -e)

tty_args=(-i)
if [ -t 0 ] && [ -t 1 ]; then
  tty_args+=(-t)
fi

extra_args=()
if [ -n "${ARTEMISIA_DOCKER_ARGS:-}" ]; then
  read -r -a extra_args <<< "${ARTEMISIA_DOCKER_ARGS}"
fi

entry_args=()
if [ "${ARTEMISIA_SHELL:-0}" = "1" ]; then
  entry_args=(--entrypoint /bin/bash)
  if [ "$#" -eq 0 ]; then
    set -- -l
  fi
fi

exec docker run --rm "${tty_args[@]}" \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m \
  --pids-limit "${ARTEMISIA_PIDS_LIMIT:-512}" \
  --memory "${ARTEMISIA_MEMORY:-4g}" \
  --cpus "${ARTEMISIA_CPUS:-2}" \
  --shm-size 256m \
  --user "$(id -u):$(id -g)" \
  -e HOME=/data/home \
  -e ARTEMISIA_SESSIONS_DIR=/data/sessions \
  -e ARTEMISIA_RSI_STORE=/data/rsi/lessons.jsonl \
  "${env_args[@]}" \
  -v "$WORK_DIR:/work" \
  -v "$DATA_DIR:/data" \
  -w /work \
  "${extra_args[@]}" \
  "${entry_args[@]}" \
  "$IMAGE" "$@"
