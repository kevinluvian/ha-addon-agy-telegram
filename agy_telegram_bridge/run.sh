#!/usr/bin/env bash
set -euo pipefail

OPTIONS_FILE="/data/options.json"

# Persist all Antigravity credentials, settings, skills, and workspace in /data (survives rebuilds/restarts)
export HOME="/data/home"
export PATH="/usr/local/bin:/root/.local/bin:${PATH}"
export AGY_BIN="/usr/local/bin/agy"
export AGY_WORKDIR="/data/home/workspace"
export AGY_CLI_DISABLE_AUTO_UPDATE=true

mkdir -p "${HOME}/.gemini/skills" "${AGY_WORKDIR}"

# Add a friendly hint for the Ingress Web UI terminal
if [ ! -f "${HOME}/.bashrc" ]; then
  cat > "${HOME}/.bashrc" <<'EOF'
export HOME="/data/home"
export PATH="/usr/local/bin:/root/.local/bin:${PATH}"
export AGY_CLI_DISABLE_AUTO_UPDATE=true
cd /data/home/workspace 2>/dev/null || true
echo ""
echo "=== Antigravity Telegram Bridge (HAOS Add-on) ==="
echo "  1. Run: agy          (sign in once, or run /permissions, /model, then /exit)"
echo "  2. Credentials & skills persist in /data/home/.gemini/"
echo ""
EOF
fi

# Read add-on options
read_opt() {
  local key="$1"
  local default="${2:-}"
  if [ -f "${OPTIONS_FILE}" ]; then
    jq -r --arg k "$key" --arg d "$default" 'if .[$k] == null then $d else .[$k] end' "${OPTIONS_FILE}"
  else
    printf '%s' "$default"
  fi
}

export TELEGRAM_BOT_TOKEN="$(read_opt telegram_bot_token "")"
export ALLOWED_USER_IDS="$(read_opt allowed_user_ids "")"
export AGY_MODE="$(read_opt agy_mode "auto")"
export AGY_MODEL="$(read_opt agy_model "")"
export AGY_EFFORT="$(read_opt agy_effort "")"
export LOG_LEVEL="$(read_opt log_level "INFO")"
ENABLE_HA_SKILL="$(read_opt enable_ha_skill "true")"

# Seed local Home Assistant skill (uses HA Supervisor API + auto-injected $SUPERVISOR_TOKEN)
if [ "${ENABLE_HA_SKILL}" = "true" ]; then
  SKILL_DIR="${HOME}/.gemini/skills/home-assistant"
  mkdir -p "${SKILL_DIR}"
  if [ ! -f "${SKILL_DIR}/SKILL.md" ]; then
    cp /app/home_assistant_skill.md "${SKILL_DIR}/SKILL.md"
    echo "[run.sh] Installed local Home Assistant skill to ${SKILL_DIR}/SKILL.md"
  fi
fi

# Start ttyd on port 8099 for Home Assistant Ingress ("Open Web UI")
# -W enables writable terminal (required for ttyd >= 1.7.4)
# -- stops ttyd option parsing so `bash -i` is not misparsed as `ttyd -i` (tsl0922/ttyd#1575 SIGSEGV)
echo "[run.sh] Starting Web UI terminal (ttyd) on Ingress port 8099..."
TTYD_ARGS=(-W -p 8099 -t titleFixed="Antigravity CLI")
if [ -f /app/ttyd_index.html ]; then
  TTYD_ARGS+=(-I /app/ttyd_index.html)
fi
ttyd "${TTYD_ARGS[@]}" -- bash -i &
TTYD_PID=$!

cleanup() {
  echo "[run.sh] Shutting down..."
  kill "${TTYD_PID}" 2>/dev/null || true
  exit 0
}
trap cleanup SIGTERM SIGINT

if [ -z "${TELEGRAM_BOT_TOKEN}" ] || [ -z "${ALLOWED_USER_IDS}" ]; then
  echo "[run.sh] TELEGRAM_BOT_TOKEN or ALLOWED_USER_IDS is empty."
  echo "[run.sh] Configure them in the Add-on Configuration tab, then restart."
  echo "[run.sh] Web UI terminal remains open so you can run 'agy' to sign in."
  wait "${TTYD_PID}"
  exit 0
fi

echo "[run.sh] Starting Antigravity Telegram Bridge (workdir=${AGY_WORKDIR}, mode=${AGY_MODE})..."
exec python3 /app/bot.py
