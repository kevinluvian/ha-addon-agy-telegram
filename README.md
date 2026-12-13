# Antigravity Telegram Bridge — Home Assistant OS Add-on (Raspberry Pi 64-bit)

Run **Google Antigravity CLI (`agy`)** directly on your **Raspberry Pi running Home Assistant OS (64-bit `aarch64`)** and chat with it from **Telegram**, with direct local access to control your Home Assistant instance via the Supervisor API.

## Requirements

- **64-bit Home Assistant OS** on Raspberry Pi 3 / 4 / 5 (`aarch64` — `agy` requires 64-bit Linux + glibc, so this add-on uses `debian:bookworm-slim` instead of Alpine)
- A Telegram bot token from `@BotFather`
- Your numeric Telegram user ID (message `@userinfobot` on Telegram)

> **Check your Pi architecture:** In HA, go to **Settings → System → Repairs → ⋮ → System information** and verify `arch` is `aarch64` (not 32-bit `armv7`).

## Install on Home Assistant OS

### Option A — Local Add-on (no GitHub required)
1. Copy the `agy_telegram_bridge` folder onto your Raspberry Pi into `/addons/agy_telegram_bridge` (using the **Samba share** or **SSH & Web Terminal** add-on).
   - *(Note: On newer 2026 HA releases, "Add-ons" may be labeled **Apps** in Settings, and local add-ons live in `/addons/`.)*
2. In Home Assistant, go to **Settings → Add-ons (or Apps) → Add-on Store**.
3. Click **⋮ (top right) → Check for updates**, then refresh the page.
4. Scroll to **Local add-ons**, click **Antigravity Telegram Bridge**, and click **Install**.
   - *(First build takes ~2–3 minutes on a Raspberry Pi while it installs Python, `ttyd`, and `agy`.)*

### Option B — Custom GitHub Repository
1. Push the entire `ha-addon-agy-telegram` folder to a GitHub repository.
2. In HA, go to **Settings → Add-ons → Add-on Store → ⋮ → Repositories** and paste your repo URL.
3. Click **Antigravity Telegram Bridge → Install**.

## Configure & First-Time Sign-In

1. Open the add-on's **Configuration** tab and fill in:
   - **`telegram_bot_token`**: Your `@BotFather` token
   - **`allowed_user_ids`**: Your numeric Telegram user ID (e.g. `123456789`)
   - **`enable_ha_skill`**: `true` (automatically gives Antigravity a local Home Assistant skill via `http://supervisor/core/api` + `$SUPERVISOR_TOKEN` — no hardcoded tokens!)
2. Click **Save**, go to the **Info** tab, enable **Start on boot** & **Watchdog**, and click **Start**.
3. Click **Open Web UI** (opens a built-in terminal inside Home Assistant via Ingress).
4. In that terminal, run:
   ```bash
   agy
   ```
   - Follow the sign-in prompt (open the Google login URL in your browser and paste back the code/redirect if prompted).
   - *(Optional)* While in `agy`, run `/permissions` and allow `command(curl)` if you want smooth unattended Home Assistant control in headless mode.
   - Exit with `/exit`.
5. **Open Telegram and message your bot!**
   - Send `/start` to verify connection
   - Try *"What lights are currently on?"*
   - Use `/new` to start a fresh conversation, `/status` to inspect the active session, or `/stop` to reset a stuck turn.

## Persistence & Security

- All Antigravity credentials, settings, skills, and workspace files live in `/data/home` (persisted by HA Supervisor across add-on restarts and backups).
- The Web UI terminal runs strictly behind **Home Assistant Ingress** (no LAN port is exposed).
- Telegram messages from any user ID not listed in `allowed_user_ids` are ignored.
