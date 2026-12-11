# Artemisia — hardened container image (database-free CLI/TUI harness).
#
# Build:
#   docker build -t artemisia:local .
#   docker build -t artemisia:local \
#     --build-arg EXTRA_PACKAGES="nmap sqlmap gobuster ffuf"
#
# Build arguments:
#   VERSION                  version embedded in the binary (default: dev)
#   GO_IMAGE                 Go builder image (default: golang:1.26.11-bookworm)
#   RUNTIME_IMAGE            runtime base image (default: debian:13-slim)
#   EXTRA_PACKAGES           extra Debian packages installed into the image
#   APKTOOL_VERSION/APKTOOL_SHA256 pinned apktool jar + checksum
#   JADX_VERSION/JADX_SHA256 pinned jadx release + checksum
#   PLAYWRIGHT_CLI_VERSION   @playwright/cli version
#   FRIDA_VERSION            frida version installed in the venv
#   FRIDA_TOOLS_VERSION      frida-tools version installed in the venv
#   OBJECTION_VERSION        objection version installed in the venv
#   GRPCURL_VERSION          grpcurl version installed for the GRPC tool
#
# The image is unprivileged (UID/GID 10001), read-only-root friendly, and ships
# web/HTTP, source-review, mobile (apktool/jadx/adb/aapt/frida/objection),
# browser (Chromium/Playwright CLI) and pip tooling by default. Run it with the
# hardening flags shown in compose.yaml, scripts/container.sh or
# docs/container.md.

ARG GO_IMAGE=golang:1.26.11-bookworm
ARG RUNTIME_IMAGE=debian:13-slim

FROM ${GO_IMAGE} AS build

WORKDIR /src
ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local

COPY go.mod go.sum ./
RUN go mod download

# Only the harness packages are copied: no local config, transcripts or
# developer files can leak into the build layer.
COPY cmd ./cmd
COPY cli ./cli
COPY config ./config
COPY guardrails ./guardrails
COPY oast ./oast
COPY orchestrator ./orchestrator
COPY rsi ./rsi

ARG VERSION=dev
RUN go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/artemisia ./cmd/artemisia

# grpcurl backs the GRPC tool (P1.4). Pin the version; it is copied into the
# runtime image below.
ARG GRPCURL_VERSION=1.9.3
RUN GOBIN=/out go install github.com/fullstorydev/grpcurl/cmd/grpcurl@v${GRPCURL_VERSION}

FROM ${RUNTIME_IMAGE} AS runtime

# Default toolset: web/HTTP, source review, mobile (APK/JADX/Frida/objection),
# browser automation (Chromium + Playwright CLI) and Python packaging. Additional
# scanners are opt-in build arguments or a derived image.
ARG EXTRA_PACKAGES=""
ARG APKTOOL_VERSION=3.0.3
ARG APKTOOL_SHA256=dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423
ARG JADX_VERSION=1.5.7
ARG JADX_SHA256=1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3
ARG PLAYWRIGHT_CLI_VERSION=0.1.25
ARG FRIDA_VERSION=17.31.1
ARG FRIDA_TOOLS_VERSION=14.13.2
ARG OBJECTION_VERSION=1.12.5
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      aapt \
      adb \
      bash \
      ca-certificates \
      chromium \
      curl \
      default-jre-headless \
      dnsutils \
      file \
      fonts-liberation \
      git \
      jq \
      nodejs \
      npm \
      openssl \
      procps \
      python3 \
      python3-pip \
      python3-venv \
      ripgrep \
      tini \
      unzip \
      xz-utils \
      zipalign \
      ${EXTRA_PACKAGES} \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /tmp/*

# apktool 3.x and jadx are not packaged (up to date) in Debian: pinned upstream
# releases with checksum verification.
RUN mkdir -p /opt/apktool \
 && curl -fsSL -o /opt/apktool/apktool.jar \
      "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" \
 && echo "${APKTOOL_SHA256}  /opt/apktool/apktool.jar" | sha256sum -c - \
 && printf '#!/bin/sh\nexec java -jar /opt/apktool/apktool.jar "$@"\n' \
      > /usr/local/bin/apktool \
 && chmod 0755 /usr/local/bin/apktool

RUN curl -fsSL -o /tmp/jadx.zip \
      "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
 && echo "${JADX_SHA256}  /tmp/jadx.zip" | sha256sum -c - \
 && mkdir -p /opt/jadx \
 && unzip -q /tmp/jadx.zip -d /opt/jadx \
 && chmod +x /opt/jadx/bin/jadx \
 && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx \
 && rm -f /tmp/jadx.zip

# Playwright CLI, pinned; it drives the system Chromium through the environment
# configured below instead of downloading a second browser build.
RUN npm install -g --no-fund --no-audit "@playwright/cli@${PLAYWRIGHT_CLI_VERSION}" \
 && npm cache clean --force \
 && rm -rf /root/.npm

# Frida/objection are isolated in a dedicated venv so the harness and pip stay
# usable without fighting Debian's externally-managed Python. Only the CLIs are
# symlinked into /usr/local/bin (visible to `bash -lc` without shadowing pip).
RUN python3 -m venv /opt/artemisia/venv \
 && /opt/artemisia/venv/bin/pip install --no-cache-dir --disable-pip-version-check \
      "frida==${FRIDA_VERSION}" \
      "frida-tools==${FRIDA_TOOLS_VERSION}" \
      "objection==${OBJECTION_VERSION}" \
 && chmod -R a+rX /opt/artemisia/venv /opt/jadx /opt/apktool \
 && for f in /opt/artemisia/venv/bin/*; do \
      b="$(basename "$f")"; \
      case "$b" in python*|pip*|activate*) continue ;; esac; \
      ln -sf "$f" "/usr/local/bin/$b"; \
    done

# Strip setuid/setgid bits from every helper after all tools are installed.
# Inside a rootless, capability-less container they cannot be used anyway;
# removing them eliminates a classic local-escalation surface.
RUN find / -xdev -type f -perm /6000 -exec chmod a-s {} +

# Dedicated unprivileged account; /data holds runtime state and HOME so the
# root filesystem can stay read-only.
RUN groupadd --gid 10001 artemisia \
 && useradd --uid 10001 --gid 10001 --create-home \
      --home-dir /home/artemisia --shell /bin/bash artemisia \
 && mkdir -p /work /data/sessions /data/rsi /data/home \
      /opt/artemisia/skills /etc/artemisia \
 && chown -R artemisia:artemisia /work /data /home/artemisia \
 && chmod 0700 /data/sessions /data/rsi /data/home

COPY --from=build /out/artemisia /usr/local/bin/artemisia
COPY --from=build /out/grpcurl /usr/local/bin/grpcurl
COPY --chown=root:root skills/ /opt/artemisia/skills/
COPY --chown=root:root docker/container.json /etc/artemisia/artemisia.json

# Configuration and procedure packs are read-only for everyone but root.
RUN chmod -R go-w /opt/artemisia/skills /etc/artemisia/artemisia.json

# Runtime paths. HOME lives under /data so OAuth/model caches survive across
# runs on a read-only root filesystem. Secrets are never baked into the image.
# Playwright uses the system Chromium; sandboxing comes from the container
# (all capabilities dropped and no privilege gain), so Chromium runs with
# --no-sandbox as Playwright implies for the chromium channel.
ENV ARTEMISIA_HARNESS_CONFIG=/etc/artemisia/artemisia.json \
    ARTEMISIA_SKILL_DIR=/opt/artemisia/skills \
    ARTEMISIA_SESSIONS_DIR=/data/sessions \
    ARTEMISIA_RSI_STORE=/data/rsi/lessons.jsonl \
    PLAYWRIGHT_MCP_BROWSER=chromium \
    PLAYWRIGHT_MCP_EXECUTABLE_PATH=/usr/bin/chromium \
    HOME=/data/home

LABEL org.opencontainers.image.title="Artemisia" \
      org.opencontainers.image.description="Database-free terminal harness for authorized web and mobile AppSec" \
      org.opencontainers.image.source="https://github.com/afnscbrl/Artemisia" \
      org.opencontainers.image.licenses="see LICENSE"

WORKDIR /work
USER 10001:10001

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/artemisia"]
