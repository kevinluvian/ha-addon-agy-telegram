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

# Create dedicated non-root user for `agy` subprocess isolation, place `agy` binary directly
# in /usr/local/bin (outside /root 0700), and install SHA-256-verified Bitwarden Secrets Manager CLI (`bws`)
# as root-only (0700) so non-root `agy` cannot invoke `bws` or read secrets directly.
RUN set -eux; \
    rm -f /usr/local/bin/agy; \
    cp -f /root/.local/bin/agy /usr/local/bin/agy; \
    chmod 0755 /usr/local/bin/agy; \
    /usr/local/bin/agy --version; \
    groupadd -g 1000 agy; \
    useradd -u 1000 -g agy -M -d /data/home -s /bin/bash agy; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
      aarch64|arm64) \
        BWS_ZIP="bws-aarch64-unknown-linux-gnu-2.1.0.zip"; \
        BWS_SHA="18253757286e119d450133a87eb463bf8c1ce418ce24c834f4f250d60cba6f9e"; \
        ;; \
      x86_64|amd64) \
        BWS_ZIP="bws-x86_64-unknown-linux-gnu-2.1.0.zip"; \
        BWS_SHA="ba8233c3a4aee5d43e3c73bbd4d99e9bc5aba13bbbfd06d89b073abe732b860"; \
        ;; \
      *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/bitwarden/sdk-sm/releases/download/bws-v2.1.0/${BWS_ZIP}" -o /tmp/bws.zip; \
    echo "${BWS_SHA}  /tmp/bws.zip" | sha256sum -c -; \
    unzip -o /tmp/bws.zip bws -d /usr/local/bin; \
    rm -f /tmp/bws.zip; \
    chown root:root /usr/local/bin/bws; \
    chmod 0700 /usr/local/bin/bws; \
    /usr/local/bin/bws --version

# Install ffmpeg + ffprobe after line 73 to preserve Pi 5 base/agy/bws layer cache
# (shared by inbound Telegram voice STT transcoding and outbound HTML -> MP4 rendering)
RUN apt-get update && apt-get install -y --no-install-recommends \
    ffmpeg \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY bot.py /app/bot.py
COPY tg_api.py /app/tg_api.py
COPY tg_format.py /app/tg_format.py
COPY memory_sync.py /app/memory_sync.py
COPY voice_stt.py /app/voice_stt.py
COPY html_render.py /app/html_render.py
COPY ha_ctl.py /app/ha_ctl.py
COPY vault_broker.py /app/vault_broker.py
COPY vault_ingress.py /app/vault_ingress.py
COPY vault_cli.py /app/vault_cli.py
COPY run.sh /app/run.sh
COPY home_assistant_skill.md /app/home_assistant_skill.md
COPY vault_skill.md /app/vault_skill.md
COPY media_skill.md /app/media_skill.md
COPY memory_protocol.md /app/memory_protocol.md
COPY build_ttyd_index.py /app/build_ttyd_index.py
COPY personas/ /app/personas/
RUN chmod +x /app/bot.py /app/run.sh /app/build_ttyd_index.py /app/ha_ctl.py /app/vault_cli.py /app/html_render.py \
    && chmod 0755 /app/html_render.py \
    && ln -sf /app/ha_ctl.py /usr/local/bin/ha-ctl \
    && ln -sf /app/vault_cli.py /usr/local/bin/vault-fill \
    && ln -sf /app/vault_cli.py /usr/local/bin/vault-list \
    && ln -sf /app/html_render.py /usr/local/bin/render-html-video \
    && python3 /app/build_ttyd_index.py /usr/local/bin/ttyd /app/ttyd_index.html

CMD ["/app/run.sh"]
