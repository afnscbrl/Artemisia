#!/usr/bin/env bash
# Artemisia harness builder (terminal/TUI only — no frontend, no Docker).
#
# Usage:
#   ./build.sh                         Build for the host OS/architecture
#   ./build.sh --target linux/amd64    Build one specific target
#   ./build.sh --release               Build and package all supported targets
#
# Environment variables:
#   ARTEMISIA_BUILD_VERSION=vX.Y.Z     Version embedded in the binary (default: dev)
#   ARTEMISIA_OUTPUT=/path/to/artemisia  Explicit binary path in single-target mode
#   ARTEMISIA_OUTPUT_DIR=dist          Directory for release builds (default: dist)
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[+]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./build.sh                         Build for the current OS and architecture
  ./build.sh --target linux/amd64    Build one specific target
  ./build.sh --release               Build and package all supported targets

Options:
  --target OS/ARCH       Set a single target, e.g. windows/amd64
  --release              Build linux/amd64, linux/arm64, darwin/amd64,
                         darwin/arm64 and windows/amd64 under dist/
  --version VERSION      Version to embed (default: env ARTEMISIA_BUILD_VERSION or "dev")
  -o, --output PATH      Output path in single-target mode
  -h, --help             Show this help
EOF
}

VERSION="${ARTEMISIA_BUILD_VERSION:-dev}"
OUTPUT="${ARTEMISIA_OUTPUT:-artemisia}"
OUTPUT_DIR="${ARTEMISIA_OUTPUT_DIR:-dist}"
TARGET="${ARTEMISIA_TARGET:-}"
RELEASE=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --target)   [ "$#" -ge 2 ] || die "--target needs OS/ARCH"; TARGET="$2"; shift 2 ;;
    --target=*) TARGET="${1#*=}"; shift ;;
    --release)  RELEASE=1; shift ;;
    --version)  [ "$#" -ge 2 ] || die "--version needs a value"; VERSION="$2"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    -o|--output) [ "$#" -ge 2 ] || die "$1 needs a path"; OUTPUT="$2"; shift 2 ;;
    --output=*) OUTPUT="${1#*=}"; shift ;;
    -h|--help)  usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

build_one() {
  local os="$1" arch="$2" out="$3"
  info "building $os/$arch -> $out"
  if [ "$os" = "windows" ]; then
    GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 \
      go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "${out}.exe" ./cmd/artemisia
  else
    GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 \
      go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$out" ./cmd/artemisia
  fi
  ok "built $out"
}

if [ "$RELEASE" -eq 1 ]; then
  mkdir -p "$OUTPUT_DIR"
  for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
    os="${target%/*}"; arch="${target#*/}"
    name="artemisia-${VERSION}-${os}-${arch}"
    build_one "$os" "$arch" "$OUTPUT_DIR/$name"
  done
  ok "release artifacts in $OUTPUT_DIR/"
  exit 0
fi

if [ -n "$TARGET" ]; then
  os="${TARGET%/*}"; arch="${TARGET#*/}"
  [ "$os" != "$TARGET" ] && [ -n "$arch" ] || die "target must be OS/ARCH, e.g. linux/amd64"
else
  os="$(go env GOOS)"; arch="$(go env GOARCH)"
fi

build_one "$os" "$arch" "$OUTPUT"
