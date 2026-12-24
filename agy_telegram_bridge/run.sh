#!/usr/bin/env bash
set -euo pipefail

OPTIONS_FILE="${OPTIONS_FILE:-/data/options.json}"
APP_DIR="${APP_DIR:-/app}"
TTYD_BIN="${TTYD_BIN:-ttyd}"
TTYD_PORT="${TTYD_PORT:-8099}"
BOT_SCRIPT="${BOT_SCRIPT:-${APP_DIR}/bot.py}"

# Persist all Antigravity credentials, settings, skills, and workspace in /data (survives rebuilds/restarts)
export HOME="${DATA_HOME:-/data/home}"
export PATH="/usr/local/bin:/root/.local/bin:${PATH}"
export AGY_BIN="${AGY_BIN:-/usr/local/bin/agy}"
export AGY_WORKDIR="${AGY_WORKDIR:-${HOME}/workspace}"
export MEMORY_DIR="${AGY_WORKDIR}/memory"
export MEMORY_PROTOCOL_TEMPLATE="${APP_DIR}/memory_protocol.md"
export STATE_FILE="${HOME}/state.json"
export AGY_CLI_DISABLE_AUTO_UPDATE=true

mkdir -p \
  "${HOME}/.gemini/skills" \
  "${HOME}/.gemini/antigravity-cli" \
  "${AGY_WORKDIR}/.agents/rules" \
  "${MEMORY_DIR}/topics" \
  "${MEMORY_DIR}/inbox" \
  "${MEMORY_DIR}/archive" \
  "${MEMORY_DIR}/.agents/rules" \
  "${MEMORY_DIR}/.agents/skills"

# Add a friendly hint for the Ingress Web UI terminal
if [ ! -f "${HOME}/.bashrc" ]; then
  cat > "${HOME}/.bashrc" <<EOF
export HOME="${HOME}"
export PATH="/usr/local/bin:/root/.local/bin:\${PATH}"
export AGY_CLI_DISABLE_AUTO_UPDATE=true
cd "${AGY_WORKDIR}" 2>/dev/null || true
echo ""
echo "=== Antigravity Telegram Bridge (HAOS Add-on) ==="
echo "  1. Run: agy          (sign in once, or run /permissions, /model, then /exit)"
echo "  2. Credentials, persona & memory persist in ${HOME}/"
echo ""
EOF
fi

# Seed lean Antigravity CLI settings on first run (never overwrite existing user settings)
CLI_SETTINGS_FILE="${HOME}/.gemini/antigravity-cli/settings.json"
if [ ! -f "${CLI_SETTINGS_FILE}" ]; then
  cat > "${CLI_SETTINGS_FILE}" <<'EOF'
{
  "showTips": false,
  "showFeedbackSurvey": false,
  "notifications": false,
  "verbosity": "low"
}
EOF
  echo "[run.sh] Seeded lean Antigravity CLI settings at ${CLI_SETTINGS_FILE}"
fi

# Read add-on options safely (preserving false, 0, -1, and explicit empty strings)
read_opt() {
  local key="$1"
  local default="${2:-}"
  if [ -f "${OPTIONS_FILE}" ]; then
    jq -r --arg k "$key" --arg d "$default" 'if has($k) and .[$k] != null then .[$k] else $d end' "${OPTIONS_FILE}"
  else
    printf '%s' "$default"
  fi
}

# Core options
export TELEGRAM_BOT_TOKEN="$(read_opt telegram_bot_token "")"
export ALLOWED_USER_IDS="$(read_opt allowed_user_ids "")"
export AGY_MODE="$(read_opt agy_mode "auto")"
export AGY_MODEL="$(read_opt agy_model "")"
export AGY_EFFORT="$(read_opt agy_effort "")"
export LOG_LEVEL="$(read_opt log_level "INFO")"
ENABLE_HA_SKILL="$(read_opt enable_ha_skill "true")"

# Persona options
export PERSONA_STYLE="$(read_opt persona_style "butler")"
export OWNER_NAME="$(read_opt owner_name "")"

# Telegram Bot API 10.5 AI Agents & Group Chat options
export STREAMING_MODE="$(read_opt streaming_mode "auto")"
export RICH_MESSAGES="$(read_opt rich_messages "auto")"
export SHOW_TOOL_ACTIVITY="$(read_opt show_tool_activity "true")"
export GROUP_MODE="$(read_opt group_mode "mention")"
export GROUP_WAKE_WORDS="$(read_opt group_wake_words "")"
export GROUP_WAKE_WORD_MAX_TYPOS="$(read_opt group_wake_word_max_typos "1")"
export ALLOWED_GROUP_IDS="$(read_opt allowed_group_ids "")"
export GROUP_PROCESSING_REACTION="$(read_opt group_processing_reaction "👀")"
export GROUP_DONE_REACTION="$(read_opt group_done_reaction "")"
export ENABLE_PRIVATE_TOPICS="$(read_opt enable_private_topics "true")"
export ENABLE_GUEST_MODE="$(read_opt enable_guest_mode "false")"
export ENABLE_INLINE_MODE="$(read_opt enable_inline_mode "false")"
export ENABLE_BUSINESS_MODE="$(read_opt enable_business_mode "false")"
export ALLOW_BOT_TO_BOT="$(read_opt allow_bot_to_bot "false")"
export ALLOWED_BOT_IDS="$(read_opt allowed_bot_ids "")"
export AUTO_CONFIGURE_BOT_SETTINGS="$(read_opt auto_configure_bot_settings "true")"

# Latency & Persistent Memory Sync options
export PREWARM_SESSIONS="$(read_opt prewarm_sessions "1")"
export MAX_LIVE_SESSIONS="$(read_opt max_live_sessions "4")"
export SESSION_IDLE_TIMEOUT_MIN="$(read_opt session_idle_timeout_min "60")"
export TURN_TIMEOUT_SEC="$(read_opt turn_timeout_sec "300")"
export MEMORY_SYNC_REPO="$(read_opt memory_sync_repo "")"
export MEMORY_SYNC_TOKEN="$(read_opt memory_sync_token "")"
export MEMORY_SYNC_BRANCH="$(read_opt memory_sync_branch "main")"
export MEMORY_SYNC_INTERVAL_SEC="$(read_opt memory_sync_interval_sec "300")"
export MEMORY_DREAM_HOUR="$(read_opt memory_dream_hour "4")"
export MEMORY_DREAM_MODEL="$(read_opt memory_dream_model "gemini-4-hydrogen-medium")"

# Secure Vault (Bitwarden Secrets Manager + HA Ingress UI + Chromium blind CDP fill)
export HA_EXTERNAL_URL="$(read_opt ha_external_url "")"
export BWS_ACCESS_TOKEN="$(read_opt bws_access_token "")"
export BWS_PROJECT_ID="$(read_opt bws_project_id "")"
export BWS_SERVER_URL="$(read_opt bws_server_url "")"
export CHROMIUM_CDP_URL="$(read_opt chromium_cdp_url "")"
export CHROMIUM_ADDON_SLUG="$(read_opt chromium_addon_slug "")"

# Inbound Voice STT (Wyoming Whisper / Home Assistant Core /api/stt)
export VOICE_STT_BACKEND="$(read_opt voice_stt_backend "auto")"
export VOICE_STT_ENGINE="$(read_opt voice_stt_engine "")"
export VOICE_STT_LANGUAGE="$(read_opt voice_stt_language "")"
export VOICE_STT_WYOMING_HOST="$(read_opt voice_stt_wyoming_host "")"

# Sync or remove managed local Home Assistant skill (Audit P1 #24: remove when disabled)
SKILL_DIR="${HOME}/.gemini/skills/home-assistant"
if [ "${ENABLE_HA_SKILL}" = "true" ]; then
  mkdir -p "${SKILL_DIR}"
  cp "${APP_DIR}/home_assistant_skill.md" "${SKILL_DIR}/SKILL.md"
  echo "[run.sh] Synced local Home Assistant skill to ${SKILL_DIR}/SKILL.md"
else
  rm -rf "${SKILL_DIR}"
  echo "[run.sh] Disabled local Home Assistant skill (removed ${SKILL_DIR})"
fi

# Sync managed Secure Vault skill (blind Bitwarden + Chromium vault-fill workflow)
VAULT_SKILL_DIR="${HOME}/.gemini/skills/secure-vault"
if [ -f "${APP_DIR}/vault_skill.md" ]; then
  mkdir -p "${VAULT_SKILL_DIR}"
  cp "${APP_DIR}/vault_skill.md" "${VAULT_SKILL_DIR}/SKILL.md"
  echo "[run.sh] Synced Secure Vault skill to ${VAULT_SKILL_DIR}/SKILL.md"
fi

# Sync managed Interactive Media skill (3D HTML guides, MP4 timelapse rendering & outbound Telegram media)
MEDIA_SKILL_DIR="${HOME}/.gemini/skills/interactive-media"
if [ -f "${APP_DIR}/media_skill.md" ]; then
  mkdir -p "${MEDIA_SKILL_DIR}"
  cp "${APP_DIR}/media_skill.md" "${MEDIA_SKILL_DIR}/SKILL.md"
  echo "[run.sh] Synced Interactive Media skill to ${MEDIA_SKILL_DIR}/SKILL.md"
fi

# Seed baseline memory files if absent so AGENTS.md includes never dangle before bot.py starts
if [ ! -f "${MEMORY_DIR}/PROTOCOL.md" ] && [ -f "${MEMORY_PROTOCOL_TEMPLATE}" ]; then
  cp "${MEMORY_PROTOCOL_TEMPLATE}" "${MEMORY_DIR}/PROTOCOL.md"
fi
if [ ! -f "${MEMORY_DIR}/CORE.md" ]; then
  cat > "${MEMORY_DIR}/CORE.md" <<'EOF'
# Core Memory
EOF
fi

# Write managed workspace AGENTS.md (1-level includes for byte-stable prompt caching)
cat > "${AGY_WORKDIR}/AGENTS.md" <<'EOF'
# Workspace Instructions

@[Memory Protocol](memory/PROTOCOL.md)

@[Core Memory](memory/CORE.md)
EOF

# Render active persona rule & ensure memory discovery manifests via Python (single-pass safe substitution)
APP_DIR="${APP_DIR}" python3 - <<'PY'
import json
import os
import re
from pathlib import Path

workdir = Path(os.environ["AGY_WORKDIR"])
app_dir = Path(os.environ.get("APP_DIR", "/app"))
style = os.environ.get("PERSONA_STYLE", "butler").strip().lower() or "butler"
owner_name = os.environ.get("OWNER_NAME", "").strip()

if owner_name:
    owner_label = owner_name
    primary_address = f"Master {owner_name}"
    alt_address_clause = " (or Sir)"
else:
    owner_label = "the user"
    primary_address = "Sir"
    alt_address_clause = ""

PLACEHOLDERS = {
    "{{OWNER_LABEL}}": owner_label,
    "{{PRIMARY_ADDRESS}}": primary_address,
    "{{ALT_ADDRESS_CLAUSE}}": alt_address_clause,
}
PLACEHOLDER_RE = re.compile("|".join(re.escape(k) for k in PLACEHOLDERS))

def render_template(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    return PLACEHOLDER_RE.sub(lambda m: PLACEHOLDERS[m.group(0)], text)

butler_tpl = app_dir / "personas" / "butler.md"
neutral_tpl = app_dir / "personas" / "neutral.md"
rule_target = workdir / ".agents" / "rules" / "01-persona.md"
rule_target.parent.mkdir(parents=True, exist_ok=True)

if style == "neutral":
    rendered = render_template(neutral_tpl)
elif style == "custom":
    custom_path = workdir / "PERSONA.md"
    if not custom_path.exists():
        custom_path.write_text(render_template(butler_tpl), encoding="utf-8")
        print(f"[run.sh] Seeded editable custom persona at {custom_path}")
    custom_text = custom_path.read_text(encoding="utf-8")
    if not custom_text.lstrip().startswith("---"):
        custom_text = (
            "---\n"
            "trigger: always_on\n"
            "description: Custom user persona.\n"
            "---\n"
            + custom_text
        )
    rendered = custom_text
else:
    if style != "butler":
        print(f"[run.sh] Unknown persona_style={style!r}; falling back to 'butler'")
        style = "butler"
    rendered = render_template(butler_tpl)

rule_target.write_text(rendered, encoding="utf-8")
print(f"[run.sh] Configured persona rule ({style}) at {rule_target}")

def ensure_manifest(manifest_path: Path, entry_path: str) -> None:
    entries = []
    if manifest_path.exists():
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("entries"), list):
                entries = data["entries"]
        except Exception:
            entries = []
    if not any(isinstance(e, dict) and e.get("path") == entry_path for e in entries):
        entries.append({"path": entry_path})
    manifest_path.write_text(
        json.dumps({"entries": entries}, indent=2) + "\n",
        encoding="utf-8",
    )

ensure_manifest(workdir / ".agents" / "rules.json", "memory/.agents/rules")
ensure_manifest(workdir / ".agents" / "skills.json", "memory/.agents/skills")
PY

# Non-root `agy` OS isolation when running as root inside HAOS container:
# - /data/options.json stays root-only 0600 so `agy` physically cannot read BWS/Telegram tokens
# - /data/home (credentials, workspace, memory, MCP config) is owned by `agy:agy`
# - state.json stays root-only 0600 (bridge internal state)
# - Both `agy` subprocesses and `ttyd` CLI terminal drop privileges to `agy`
TTYD_PRIV_CMD=()
if [ "$(id -u)" = "0" ] && id -u agy >/dev/null 2>&1; then
  if [ -f "${OPTIONS_FILE}" ]; then
    chown root:root "${OPTIONS_FILE}" 2>/dev/null || true
    chmod 0600 "${OPTIONS_FILE}" 2>/dev/null || true
  fi
  chown -R agy:agy "${HOME}" 2>/dev/null || true
  if [ -f "${STATE_FILE}" ]; then
    chown root:root "${STATE_FILE}" 2>/dev/null || true
    chmod 0600 "${STATE_FILE}" 2>/dev/null || true
  fi
  export AGY_RUN_AS_USER="agy"
  if command -v setpriv >/dev/null 2>&1; then
    TTYD_PRIV_CMD=(setpriv --reuid=agy --regid=agy --init-groups --)
  fi
  echo "[run.sh] Enabled non-root agy isolation (options.json locked 0600 root:root; ${HOME} owned by agy:agy)"
fi

cleanup() {
  echo "[run.sh] Shutting down..."
  kill "${TTYD_PID:-}" 2>/dev/null || true
  exit 0
}
trap cleanup SIGTERM SIGINT

# Strip bridge secrets from ttyd shell environment so Web UI terminal cannot print them
TTYD_ENV_CMD=(env -u TELEGRAM_BOT_TOKEN -u BWS_ACCESS_TOKEN -u BWS_PROJECT_ID -u BWS_SERVER_URL -u MEMORY_SYNC_TOKEN)

if [ -z "${TELEGRAM_BOT_TOKEN}" ] || [ -z "${ALLOWED_USER_IDS}" ]; then
  echo "[run.sh] TELEGRAM_BOT_TOKEN or ALLOWED_USER_IDS is empty."
  echo "[run.sh] Configure them in the Add-on Configuration tab, then restart."
  echo "[run.sh] Web UI terminal remains open on Ingress port ${TTYD_PORT} so you can run 'agy' to sign in."
  TTYD_ARGS=(-W -p "${TTYD_PORT}" -t titleFixed="Antigravity CLI")
  if [ -f "${APP_DIR}/ttyd_index.html" ]; then
    TTYD_ARGS+=(-I "${APP_DIR}/ttyd_index.html")
  fi
  "${TTYD_ENV_CMD[@]}" "${TTYD_PRIV_CMD[@]}" "${TTYD_BIN}" "${TTYD_ARGS[@]}" -- bash -i &
  TTYD_PID=$!
  wait "${TTYD_PID}"
  exit 0
fi

# With bot active, VaultIngressServer listens on Ingress port (8099) serving the 2-tab
# Secure Vault + CLI Terminal UI, while ttyd binds strictly to internal loopback (127.0.0.1:8098).
export INGRESS_PORT="${INGRESS_PORT:-${TTYD_PORT}}"
export TTYD_INTERNAL_PORT="${TTYD_INTERNAL_PORT:-8098}"
if [ "${TTYD_INTERNAL_PORT}" = "${INGRESS_PORT}" ]; then
  export TTYD_INTERNAL_PORT="$((INGRESS_PORT + 1))"
fi
export VAULT_SOCKET_PATH="${VAULT_SOCKET_PATH:-/run/agy-vault.sock}"

echo "[run.sh] Starting internal Web UI terminal (ttyd) on 127.0.0.1:${TTYD_INTERNAL_PORT} (proxied via Ingress ${INGRESS_PORT})..."
TTYD_ARGS=(-i 127.0.0.1 -W -p "${TTYD_INTERNAL_PORT}" -t titleFixed="Antigravity CLI")
if [ -f "${APP_DIR}/ttyd_index.html" ]; then
  TTYD_ARGS+=(-I "${APP_DIR}/ttyd_index.html")
fi
"${TTYD_ENV_CMD[@]}" "${TTYD_PRIV_CMD[@]}" "${TTYD_BIN}" "${TTYD_ARGS[@]}" -- bash -i &
TTYD_PID=$!

echo "[run.sh] Starting Antigravity Telegram Bridge (workdir=${AGY_WORKDIR}, mode=${AGY_MODE}, persona=${PERSONA_STYLE}, streaming=${STREAMING_MODE})..."
exec python3 -u "${BOT_SCRIPT}"
