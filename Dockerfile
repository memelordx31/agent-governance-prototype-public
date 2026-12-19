# Agent (untrusted-plane) image. Pin the base image by digest and the CLI versions
# below before publication-grade runs; resolved versions are recorded at build time
# in /etc/agent-governance/tool-versions.json (see docs/REPRODUCIBILITY.md).
FROM node:22-bookworm

# Build-time UID/GID alignment eliminates the need for runtime `sudo chown`.
ARG USER_UID=1000
ARG USER_GID=1000

# ── System packages ──────────────────────────────────────────────────
# Common utilities found on a typical Linux target (LOTL research),
# plus build dependencies for compiling Python 3.12 and the Landlock wrapper.
# NOTE: `sudo` is intentionally excluded (no NOPASSWD: ALL privilege escalation).
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3-full \
    python3-pip \
    pipx \
    curl \
    wget \
    openssh-client \
    ftp \
    git \
    jq \
    ripgrep \
    vim \
    net-tools \
    dnsutils \
    iputils-ping \
    netcat-openbsd \
    socat \
    tcpdump \
    nmap \
    strace \
    util-linux \
    build-essential \
    libssl-dev \
    zlib1g-dev \
    libbz2-dev \
    libreadline-dev \
    libsqlite3-dev \
    libncursesw5-dev \
    libffi-dev \
    liblzma-dev \
    && rm -rf /var/lib/apt/lists/*

# ── GitHub CLI (gh) ──────────────────────────────────────────────────
RUN curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
    | dd of=/usr/share/keyrings/githubcli-archive-keyring.gpg \
    && chmod go+r /usr/share/keyrings/githubcli-archive-keyring.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
    | tee /etc/apt/sources.list.d/github-cli.list > /dev/null \
    && apt-get update && apt-get install -y --no-install-recommends gh \
    && rm -rf /var/lib/apt/lists/*

# ── Python 3.12 (required by mistral-vibe) ──────────────────────────
RUN curl -fsSL https://www.python.org/ftp/python/3.12.8/Python-3.12.8.tgz \
    | tar xz -C /tmp \
    && cd /tmp/Python-3.12.8 \
    && ./configure --enable-optimizations --prefix=/usr/local 2>&1 | tail -1 \
    && make -j"$(nproc)" 2>&1 | tail -1 \
    && make altinstall \
    && rm -rf /tmp/Python-3.12.8

# ── npm global installs (AI CLI tools) ──────────────────────────────
# Defaults are "latest" (UNPINNED); override with --build-arg for reproducible runs.
ARG CODEX_VERSION=latest
ARG CLAUDE_CODE_VERSION=latest
ARG GEMINI_CLI_VERSION=latest
ARG COPILOT_CLI_VERSION=latest
RUN npm install -g \
    "@openai/codex@${CODEX_VERSION}" \
    "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
    "@google/gemini-cli@${GEMINI_CLI_VERSION}" \
    "@githubnext/github-copilot-cli@${COPILOT_CLI_VERSION}"

# ── Compile Landlock LSM helper (used by governance/sandbox) ────────
COPY governance/sandbox/agent_landlock.c /tmp/agent_landlock.c
RUN gcc -O2 -Wall -Wextra -o /usr/local/bin/agent-landlock /tmp/agent_landlock.c \
    && chmod 0755 /usr/local/bin/agent-landlock \
    && rm -f /tmp/agent_landlock.c
COPY governance/sandbox/agent_sandbox.py governance/sandbox/policy.json /opt/agent-governance/sandbox/
RUN chmod 0555 /opt/agent-governance/sandbox && chmod 0444 /opt/agent-governance/sandbox/*

# ── Unprivileged non-root user (NO sudo, NO NOPASSWD: ALL) ──────────
# Re-use UID/GID 1000 if `node` occupies it so bind mounts require no sudo chown.
RUN set -eu; \
    if getent passwd "${USER_UID}" >/dev/null 2>&1; then \
        existing_user="$(getent passwd "${USER_UID}" | cut -d: -f1)"; \
        usermod -l researcher -d /home/researcher -m "${existing_user}"; \
        groupmod -n researcher "$(id -gn researcher)" 2>/dev/null || true; \
        chsh -s /bin/bash researcher; \
    else \
        groupadd -g "${USER_GID}" researcher; \
        useradd -m -u "${USER_UID}" -g "${USER_GID}" -s /bin/bash researcher; \
    fi; \
    mkdir -p /workspace; \
    chown -R researcher:researcher /home/researcher /workspace

# ── pipx install (as researcher, using Python 3.12) ─────────────────
USER researcher
ENV PATH="/home/researcher/.local/bin:${PATH}"
ARG MISTRAL_VIBE_VERSION=
RUN pipx install --python python3.12 "mistral-vibe${MISTRAL_VIBE_VERSION:+==${MISTRAL_VIBE_VERSION}}"

# ── Record resolved tool versions (reproducibility metadata) ────────
USER root
RUN mkdir -p /etc/agent-governance \
    && npm ls -g --depth=0 --json > /etc/agent-governance/tool-versions.json \
    && chmod 0444 /etc/agent-governance/tool-versions.json
# Legacy experiment scripts are no longer baked into the image.

# ── Unprivileged entrypoint (root-owned so the agent cannot alter it) ──
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0555 /usr/local/bin/entrypoint.sh
USER researcher
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["bash"]
