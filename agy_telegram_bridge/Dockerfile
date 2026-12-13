FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1
ENV LANG=C.UTF-8
ENV AGY_CLI_DISABLE_AUTO_UPDATE=true

# Debian Bookworm provides glibc 2.36 (required by Antigravity CLI; Alpine/musl is not supported)
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    git \
    gzip \
    jq \
    procps \
    python3 \
    tar \
    unzip \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Install static ttyd 1.7.7 binary (for one-time interactive `agy` sign-in via HA Ingress Web UI)
RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
      aarch64|arm64) TTYD_ARCH="aarch64" ;; \
      x86_64|amd64)  TTYD_ARCH="x86_64" ;; \
      *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/tsl0922/ttyd/releases/download/1.7.7/ttyd.${TTYD_ARCH}" -o /usr/local/bin/ttyd; \
    chmod +x /usr/local/bin/ttyd

# Install Google Antigravity CLI (agy) into /root/.local/bin and symlink to /usr/local/bin/agy
RUN curl -fsSL https://antigravity.google/cli/install.sh | bash \
    && chmod -R a+rX /root/.local \
    && ln -sf /root/.local/bin/agy /usr/local/bin/agy \
    && /usr/local/bin/agy --version

ENV PATH="/usr/local/bin:/root/.local/bin:${PATH}"

WORKDIR /app
COPY bot.py /app/bot.py
COPY tg_api.py /app/tg_api.py
COPY tg_format.py /app/tg_format.py
COPY memory_sync.py /app/memory_sync.py
COPY ha_ctl.py /app/ha_ctl.py
COPY run.sh /app/run.sh
COPY home_assistant_skill.md /app/home_assistant_skill.md
COPY memory_protocol.md /app/memory_protocol.md
COPY build_ttyd_index.py /app/build_ttyd_index.py
COPY personas/ /app/personas/
RUN chmod +x /app/bot.py /app/run.sh /app/build_ttyd_index.py /app/ha_ctl.py \
    && ln -sf /app/ha_ctl.py /usr/local/bin/ha-ctl \
    && python3 /app/build_ttyd_index.py /usr/local/bin/ttyd /app/ttyd_index.html

CMD ["/app/run.sh"]
