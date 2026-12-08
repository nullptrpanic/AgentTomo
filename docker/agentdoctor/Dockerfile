FROM ubuntu:24.04

LABEL org.opencontainers.image.title="AgentDoctor (Promptfoo)" \
      org.opencontainers.image.description="Minimal non-root Promptfoo evaluation runner image"

ARG NODE_VERSION=24.22.3
ARG NODE_MIRROR=https://npmmirror.com/mirrors/node
ARG PROMPTFOO_VERSION=0.127.0
ARG NPM_REGISTRY=https://registry.npmmirror.com

# Layer 1: Minimal OS runtime dependencies
RUN apt-get update -o Acquire::Retries=3 \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Layer 2: Node.js runtime with SHA256 checksum verification
RUN set -eux; \
    ARCH="$(dpkg --print-architecture)"; \
    case "$ARCH" in \
      amd64) NODE_ARCH="x64" ;; \
      arm64) NODE_ARCH="arm64" ;; \
      *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;; \
    esac; \
    TARBALL="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"; \
    curl -fsSL "${NODE_MIRROR}/v${NODE_VERSION}/${TARBALL}" -o "/tmp/${TARBALL}"; \
    curl -fsSL "${NODE_MIRROR}/v${NODE_VERSION}/SHASUMS256.txt" -o /tmp/SHASUMS256.txt; \
    (cd /tmp && grep "  ${TARBALL}\$" SHASUMS256.txt | sha256sum -c -); \
    tar -xJf "/tmp/${TARBALL}" -C /usr/local --strip-components=1; \
    rm -f "/tmp/${TARBALL}" /tmp/SHASUMS256.txt; \
    node -v && npm -v

# Layer 3: Pre-installed Promptfoo (reusable across runs, zero install at runtime)
RUN set -eux; \
    npm install -g "promptfoo@${PROMPTFOO_VERSION}" --registry="${NPM_REGISTRY}" --no-audit --no-fund --loglevel=info; \
    npm cache clean --force; \
    promptfoo --version

# Layer 4: Non-root runtime user and writable workspace
RUN useradd --create-home --shell /bin/bash agentdoctor \
    && mkdir -p /workspace /home/agentdoctor/.promptfoo \
    && chown -R agentdoctor:agentdoctor /workspace /home/agentdoctor

ENV PROMPTFOO_DISABLE_TELEMETRY=true \
    PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true \
    PROMPTFOO_DISABLE_UPDATE=true \
    HOME=/home/agentdoctor \
    LANG=C.UTF-8

USER agentdoctor
WORKDIR /workspace
CMD ["promptfoo", "--help"]
