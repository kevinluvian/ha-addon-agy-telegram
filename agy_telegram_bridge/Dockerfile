ARG BUILD_FROM=debian:bookworm-slim
FROM ${BUILD_FROM}

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# Debian Bookworm provides glibc 2.36 (required by Antigravity CLI; Alpine/musl is not supported)
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    git \
    jq \
    procps \
    python3 \
    && rm -rf /var/lib/apt/lists/*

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

# Install Google Antigravity CLI (agy) into /root/.local/bin
RUN curl -fsSL https://antigravity.google/cli/install.sh | bash \
    && chmod -R a+rX /root/.local \
    && /root/.local/bin/agy --version

ENV PATH="/root/.local/bin:${PATH}"

WORKDIR /app
COPY bot.py /app/bot.py
COPY run.sh /app/run.sh
COPY home_assistant_skill.md /app/home_assistant_skill.md
RUN chmod +x /app/bot.py /app/run.sh

CMD ["/app/run.sh"]
