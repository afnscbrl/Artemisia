#!/usr/bin/env bash
# Verify the database-free Artemisia harness locally.
#
# Usage:
#   scripts/verify.sh [--full] [--security] [--keep-going]
#
#   --full       also run `go test -race -p 1 ./...`
#   --security   run `govulncheck ./...` (requires govulncheck in PATH)
#   --keep-going continue after a failed step and report every failure at the end
#   -h, --help   show this help
#
# The default set is: gofmt, build, vet, tests, shellcheck when available and
# the shell/python checks. It does not need Docker or a database.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { sed -n '2,13p' "$0" | sed 's/^# \?//'; }

FULL=0
SECURITY=0
KEEP_GOING=0
while [ $# -gt 0 ]; do
  case "$1" in
    --full) FULL=1; shift ;;
    --security) SECURITY=1; shift ;;
    --keep-going) KEEP_GOING=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

FAILED=0
run_step() {
  local label="$1"
  shift
  printf '\n==> %s\n' "$label"
  if "$@"; then
    return 0
  fi
  printf 'FAILED: %s\n' "$label" >&2
  FAILED=1
  if [ "$KEEP_GOING" -eq 0 ]; then
    exit 1
  fi
  return 0
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'missing prerequisite: %s\n' "$1" >&2
    exit 127
  fi
}

require_cmd go

want=$(awk '/^go /{print $2; exit}' go.mod)
got=$(go env GOVERSION | sed 's/^go//')
version_ge() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    split(a, A, "."); split(b, B, ".")
    for (i = 1; i <= 3; i++) {
      if (A[i] + 0 > B[i] + 0) exit 0
      if (A[i] + 0 < B[i] + 0) exit 1
    }
    exit 0
  }'
}
if [ -z "$want" ] || [ -z "$got" ] || ! version_ge "$got" "$want"; then
  printf 'Go %s does not meet the go.mod floor %s\n' "$got" "$want" >&2
  exit 1
fi

check_gofmt() {
  local -a files=()
  local out
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    mapfile -t files < <(git ls-files '*.go')
  else
    mapfile -t files < <(find . -name '*.go' -not -path './.git/*')
  fi
  if [ "${#files[@]}" -eq 0 ]; then
    return 0
  fi
  out=$(gofmt -l "${files[@]}")
  if [ -n "$out" ]; then
    printf 'gofmt required:\n%s\n' "$out"
    return 1
  fi
}

run_step "gofmt" check_gofmt
run_step "go build" go build ./...
run_step "go vet" go vet ./...
run_step "go test -p 1" go test -p 1 ./...

if [ "$SECURITY" -eq 1 ]; then
  require_cmd govulncheck
  run_step "govulncheck" govulncheck ./...
fi

if [ "$FULL" -eq 1 ]; then
  run_step "go test -race -p 1" go test -race -p 1 ./...
fi

if command -v shellcheck >/dev/null 2>&1; then
  run_step "shellcheck" shellcheck -S warning \
    build.sh scripts/verify.sh scripts/container.sh scripts/extract-changelog-section.sh \
    scripts/test-extract-changelog-section.sh
else
  printf 'note: shellcheck is not installed; skipping the shellcheck step\n'
fi

require_cmd python3
run_step "posture check" python3 scripts/posture_check_test.py
run_step "benchmark tests" python3 -m unittest discover -s scripts/benchmark -p 'test_*.py' -v
run_step "changelog section tests" bash scripts/test-extract-changelog-section.sh

printf '\n'
if [ "$FAILED" -ne 0 ]; then
  printf 'verification FAILED (one or more steps above)\n' >&2
  exit 1
fi
printf 'verification passed\n'
