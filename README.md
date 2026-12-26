# Antigravity Telegram Bridge — Home Assistant OS Add-on (v2.3.1)

Run **Google Antigravity CLI (`agy`)** directly on **64-bit Home Assistant OS** (Raspberry Pi 3/4/5 `aarch64` or `amd64`) and chat with it from **Telegram** — with full **Telegram Bot API 10.5 AI Agents** support, **automatic Telegram voice/audio/video-note speech-to-text (Whisper / HA STT)**, **interactive 3D HTML & inline-playable MP4 timelapse delivery** with a **double-sandboxed HA Ingress live preview**, low-latency streaming & session pre-warming, a **zero-logging Home Assistant Ingress Vault → Bitwarden Secrets Manager + blind Chromium CDP auto-fill (logins with exact `host:port` pinning, Chrome Password Manager picker & selective Chrome CSV import, 2FA/TOTP, static PINs, split-box OTPs & human-in-the-loop browser handoffs)** pipeline, **non-root `agy` OS isolation**, a refined **steward/butler persona**, **persistent cross-conversation memory** (with bi-directional private GitHub sync), and single-call local **Home Assistant** control via the Supervisor API.

## Key Features (v2.3.1)

- **Inbound Telegram Voice, Audio & Video-Note Speech-to-Text (`voice_stt_*`):**
  - Automatically transcribes inbound Telegram **voice messages** (OGG Opus), **video notes** (MP4), and short **audio files** using a zero-config hybrid cascade (`voice_stt_backend: auto`) across local **Wyoming Whisper** (`core-whisper:10300`) and **Home Assistant Core `/api/stt`** (auto-discovered `stt.*` engines with language negotiation), backed by hardened non-root `ffmpeg` PCM transcoding with duration/memory caps.
  - Supports **group `wake_word` voice triggers** (transcribes once, checks fuzzy wake words, and reuses the cached transcript with zero double download), preserves untrusted framing on forwarded voice messages, and gracefully handles silent/muted clips or offline STT engines.
- **Interactive 3D HTML, Inline MP4 Timelapses & Sandboxed Live Preview:**
  - **Inline-Streamable MP4 Videos (`[[send_video:...]]`):** Baked-in `/usr/local/bin/render-html-video` renders self-contained interactive 3D HTML animations (`window.__renderAt`) inside an isolated, offline incognito Chromium CDP context straight through an `ffmpeg` pipe into Telegram-ready H.264 `yuv420p` `+faststart` MP4s — auto-probed with `width`, `height`, `duration`, JPEG thumbnail, `supports_streaming=True`, and chunked 64 KiB disk-streaming upload.
  - **Double-Sandboxed HA Ingress `✨ Preview` Tab:** Sending any `.html` file via `[[send_document:...]]` in a private owner DM automatically attaches a one-tap **🌐 Open Interactive 3D Preview** button opening the 3rd **✨ Preview** tab in the HA Ingress Web UI (`<iframe sandbox="allow-scripts">` + `CSP: sandbox allow-scripts; default-src 'none'; connect-src 'none'` with opaque `null` origin — works smoothly on iOS & Android where local `.html` files disable JS, while remaining completely isolated from Home Assistant tokens, `/api/vault/*`, and `/terminal/*`).
  - **Managed Interactive Media Skill:** Synced automatically to `~/.gemini/skills/interactive-media/SKILL.md` so `agy` knows how to craft zero-CDN 3D Canvas guides, render timelapses, and deliver video + interactive HTML together.
- **Zero-Logging Secure Vault (Bitwarden Secrets Manager + Blind Browser Login + Human-in-the-Loop Handoffs):**
  - **HA Ingress 3-Tab Web UI (Zero Extra Ports):** The add-on's **Open Web UI** (port `8099`, protected by Home Assistant HTTPS & login) hosts **🔐 Vault**, **✨ Preview**, and **💻 Terminal**. Enter usernames, passwords (with native Chrome / mobile Password Manager key-icon picker support), optional 2FA/TOTP secrets, and optional static account/wallet PINs straight into **Bitwarden Secrets Manager (`bws`)** in RAM — credentials never touch Telegram chat history, Telegram servers, logs, disk, or LLM context.
  - **Exact `host:port` Pinning & Open-Tab Quick-Pick Chips:** Pin self-hosted local-IP services strictly by port (e.g. `192.168.1.50:9696`) using 1-tap chips from open Chromium tabs, inline **Domains** editing (updates pinned domains without re-entering passwords), and bare-IP port reminders.
  - **Selective Chrome Password CSV Importer:** Parse an exported Chrome Password Manager CSV 100% locally in your browser (never uploaded as a file or stored in web storage), filter & check **only** the logins you want to share with your bot (preserving exact `host:port`), save straight to Bitwarden, and wipe passwords from browser memory automatically.
  - **Blind One-Time Code / PIN Inject & Split-Box Support:** Enter ephemeral SMS/email/app OTPs directly in the HA Vault UI (never saved to Bitwarden, Telegram, or logs) — or trigger via `/vault otp` or `[[request_otp: Label | domain.com]]`. Both `vault-fill` (`--totp`, `--pin`, `--pin-only`) and blind OTP injection automatically handle single `<input>` boxes and 4–8 split single-digit OTP/PIN boxes via CDP.
  - **Human-in-the-Loop Browser Handoff (`[[request_browser_action:...]]` & `/browser`):** When `agy` hits a CAPTCHA, slider puzzle, QR code, virtual keypad, or banking app approval, it pauses and sends a private DM with a one-tap **🌐 Open Chromium** Ingress button plus **✅ Done — Continue** and **❌ Cancel** buttons so you complete the step directly in Chromium and resume seamlessly.
  - **One-Tap DM Workflow:** Run `/vault [list | otp [domain] | <name> [domain]]` in a private DM — or let `agy` emit `[[request_credential: slug | Label | domain.com]]` — to receive a button opening the pre-filled Vault form in Home Assistant.
  - **Domain-Pinned Blind Chromium Fill (`vault-fill` / `vault-list`):** `agy` never sees passwords, PINs, or `bws_access_token`. When logging into a site in a Chromium add-on over Chrome DevTools Protocol (CDP), `agy` calls `vault-fill --secret login/<slug> --submit`. The privileged broker verifies the live tab's origin (hostname/subdomain and exact `:port` when specified) against the secret's pinned domains and checks that password targets are real `<input type="password">` elements before injecting credentials directly via CDP.
  - **Non-Root `agy` OS Isolation:** Inside the container, `agy` subprocesses and the Web UI terminal drop privileges to a dedicated non-root `agy` user (`uid 1000`), while `/data/options.json` (`0600`), `/usr/local/bin/bws` (`0700`), and the bridge/broker process stay `root`-only — so even in `turbo` mode, `agy` physically cannot read your Bitwarden or Telegram tokens.
- **Telegram Bot API 10.5 AI Agents:**
  - **Live Streaming Drafts & Native Stop:** Decoupled non-blocking flusher streams partial replies in real time via `sendRichMessageDraft` / `sendMessageDraft` with `<tg-thinking>` tool progress, 4s elapsed-time heartbeat + live `typing…` indicator (reappearing quickly if you exit & reopen Telegram; or switch `streaming_mode: edit` for a 100% server-persisted bubble), and a native **Stop** button (`stopped_message_generation`, preserving conversation context).
  - **Outbound Photos & Files:** Send generated images, HA camera snapshots, interactive 3D HTML files, PDFs, audio, voice notes, or inline-streamable MP4 videos directly into Telegram via `[[send_photo:path | caption]]`, `[[send_document:path | caption]]`, `[[send_audio:...]]`, `[[send_voice:...]]`, `[[send_video:...]]`, or local Markdown images — with strict workspace allowlisting, secret scanning, and automatic `sendDocument` fallback (never exposing `TELEGRAM_BOT_TOKEN` to `agy`).
  - **Rich Messages & Safe HTML:** Automatically uses `sendRichMessage` (tables, headings, task lists, math, up to 32,768 chars) when helpful, with UTF-16-aware splitting, safe Markdown-to-Telegram HTML conversion, `file://` URI sanitization, and automatic plain-text fallback.
  - **Private-Chat Topics & Forum Supergroups:** Per-`(chat_id, message_thread_id)` isolated sessions (only treating `message_thread_id` as a topic when `is_topic_message` is true or in private chats), optional topic sidebar, and `/topic` management.
  - **Group Chat Support, Fuzzy Wake Words & Processing Reactions:** Configurable `group_mode` (`mention` | `wake_word` | `all` | `off`), typo-tolerant `group_wake_words` + `group_wake_word_max_typos` (Damerau-Levenshtein matching so e.g. `"helper"` matches `"helpr"`/`"hlper"`/`"hepler"` without false-triggering on `"help"`, and automatically requesting `can_read_all_group_messages` via `setMySettings`), optional `allowed_group_ids`, configurable processing emoji reaction via `setMessageReaction` (e.g. `👀` or `🫡`, automatically cleared or updated on completion), and **ephemeral group commands** (`is_ephemeral: true`) so `/status`, `/model`, `/effort`, and `/memory` never leak private details into groups.
  - **Rich Media Inputs & Rapid-Fire Resilience:** Handles photos, documents, voice/audio, video, stickers, locations, contacts, polls, checklists, quotes, replies, inbound rich messages, and album batches (`media_group_id`) staged safely in `.telegram_inbox/`, with untrusted-content delimiters, per-session ordering, and one-tap **Retry** on transient errors.
  - **Interactive Controls & Hardened Opt-In Agent Modes:** Inline buttons for `/model`, `/effort`, and safe `/forget` confirmations, plus opt-in **Guest Mode**, **Inline Mode**, isolated **Telegram Business Secretary Mode** (separate `biz:` namespace, stripped `$SUPERVISOR_TOKEN`, no private memory exposure), and **Bot-to-Bot** communication (loop guards + privileged command restriction).
- **Low-Latency & Reliability Architecture:**
  - Persistent HTTP/1.1 keep-alive connection pooling (`TCP_NODELAY`) to `api.telegram.org` (zero third-party Python dependencies — stdlib only), startup `getMe` retry with backoff, configurable idle turn watchdog (`turn_timeout_sec`), and fast graceful `SIGTERM` shutdown (`timeout: 30`).
  - Asynchronous `agy` session pre-warming on startup and after `/new` or `/stop`, plus LRU session eviction with automatic `--conversation` resume across restarts (`/data/home/state.json`).
  - Fast model presets (`/model fast|balanced|smart|deep|max|orchestrator`), one-shot `/fast` and `/deep` commands, and `/compact` context compaction.
  - Baked-in `/usr/local/bin/ha-ctl` CLI helper that executes Home Assistant service calls (never retrying non-idempotent POST calls), settles & verifies post-action state (`--wait` / `--no-wait`), and redacts sensitive attributes such as camera `access_token`s.
- **Default Butler Persona (`butler` | `neutral` | `custom`):**
  - Default steward persona blending **Watari** (*Death Note*), **Sebas Tian** (*Overlord*), and **Sebastian Michaelis** (*Kuroshitsuji*) — calm, concise, relentlessly thorough on your behalf, and strictly discreet in group chats.
  - Switchable to `neutral` or `custom` (editable `/data/home/workspace/PERSONA.md`, no rebuild required).
- **Persistent Cross-Conversation Memory & Git Sync:**
  - Survives `/new`, restarts, and add-on upgrades in `/data/home/workspace/memory/` (`CORE.md` ≤ 3 KB always-on ledger, `topics/*.md`, append-only `inbox/`, `archive/`).
  - Zero-LLM instant `/remember`, safe `/forget` (literal matching + confirmation for broad deletes), and `/memory` commands, optional off-peak nightly consolidation ("dreaming"), automatic stale git-lock & rebase recovery, deduplicated pre-push secret-block alerts, and conflict-safe bi-directional sync with a private GitHub repository shared across Antigravity Cloud, Desktop App, CLI, and IDE.

## Requirements

- **64-bit Home Assistant OS** (`aarch64` on Raspberry Pi 3/4/5, or `amd64` — `agy` requires 64-bit Linux + glibc, so this add-on uses `debian:bookworm-slim` instead of Alpine)
- A Telegram bot token from `@BotFather`
- Your numeric Telegram user ID (message `@userinfobot` on Telegram)

> **Check your architecture:** In Home Assistant, go to **Settings → System → Repairs → ⋮ → System information** and verify `arch` is `aarch64` or `amd64` (not 32-bit `armv7`).

## Install on Home Assistant OS

### Option A — Custom GitHub Repository (Recommended)
1. In Home Assistant, go to **Settings → Add-ons (or Apps) → Add-on Store → ⋮ → Repositories**.
2. Add this repository URL and refresh.
3. Click **Antigravity Telegram Bridge → Install**.
   - *(First build takes ~2–3 minutes on a Raspberry Pi while it installs Python, `ttyd`, `bws`, and `agy`.)*

### Option B — Local Add-on
1. Copy the `agy_telegram_bridge` folder into `/addons/agy_telegram_bridge` on your Home Assistant host (via Samba or SSH).
2. Go to **Settings → Add-ons → Add-on Store → ⋮ → Check for updates**, refresh, and install from **Local add-ons**.

## Configure & First-Time Sign-In

1. Open the add-on's **Configuration** tab and set at minimum:
   - **`telegram_bot_token`**: Your `@BotFather` token
   - **`allowed_user_ids`**: Comma-separated numeric Telegram user IDs (the first ID is treated as the primary owner)
   - **`owner_name`** *(optional)*: Your first name (used by the butler persona in private DMs, e.g. `Master <Name>`; leave blank for `Sir`)
   - **`agy_model`** *(optional)*: Recommended fast flagship default is `gemini-4-neon-low` (or leave blank for CLI default; switch anytime in Telegram via `/model`)
   - **`enable_ha_skill`**: `true` (gives `agy` fast local Home Assistant control via `/usr/local/bin/ha-ctl` and `http://supervisor/core/api` + `$SUPERVISOR_TOKEN` — no hardcoded tokens; setting `false` cleanly removes the managed skill)
2. Click **Save**, open the **Info** tab, enable **Start on boot** & **Watchdog**, and click **Start**.
3. Click **Open Web UI** (Ingress Web UI inside Home Assistant), select the **💻 CLI Terminal** tab, and run:
   ```bash
   agy
   ```
   - Complete Google sign-in once.
   - *(Optional)* Run `/permissions` to allow tools as desired, or choose `agy_mode: turbo` for unattended execution, then exit with `/exit`.
4. **Open Telegram and message your bot** — send `/start` to verify!

## Configuration Reference

| Option | Default | Description |
|---|---|---|
| `telegram_bot_token` | `""` | Required `@BotFather` bot token |
| `allowed_user_ids` | `""` | Required comma-separated authorized Telegram user IDs (first = primary owner) |
| `agy_mode` | `"auto"` | Permission mode: `auto`, `turbo`, `accept-edits`, `plan`, `default` |
| `agy_model` | `""` | Optional default model slug (e.g. `gemini-4-neon-low`, `gemini-4-hydrogen-low`) |
| `agy_effort` | `""` | Optional reasoning effort (`low`, `medium`, `high`, `xhigh`; omitted for effort-suffixed or Orchestrator slugs) |
| `enable_ha_skill` | `true` | Sync the local Home Assistant Supervisor API skill (`ha-ctl` + REST) on startup (removes it when `false`) |
| `log_level` | `"INFO"` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `persona_style` | `"butler"` | `butler` (default Watari/Sebas/Sebastian steward), `neutral`, or `custom` |
| `owner_name` | `""` | Optional owner name for DM address (`Master <Name>`); defaults to `Sir` when empty |
| `streaming_mode` | `"auto"` | `auto` (rich draft → draft → edit), `draft`, `edit`, or `off` |
| `rich_messages` | `"auto"` | `auto` (tables/headings/math/long replies), `on`, or `off` |
| `show_tool_activity` | `true` | Show live tool progress inside `<tg-thinking>` / status drafts |
| `group_mode` | `"mention"` | Group chat trigger policy: `mention` (`@bot`/reply/command), `wake_word` (wake words + `@bot`/reply/command), `all`, or `off` |
| `group_wake_words` | `""` | Comma-separated wake words/phrases for `group_mode: wake_word` (e.g. `helper` or `helper, butler`). Automatically requests `can_read_all_group_messages=true` via `setMySettings` (if unsupported, disable Group Privacy in `@BotFather` `/setprivacy` or make the bot a group admin) |
| `group_wake_word_max_typos` | `1` | Max Damerau-Levenshtein typo tolerance (`0` = exact only, `1` = default single typo like `helpr`/`hlper`/`hepler` while ignoring `help`, `2` = up to 2 typos for 6+ char words; ≤3 char words always match exact) |
| `allowed_group_ids` | `""` | Optional comma-separated negative group chat IDs (empty = any group triggered by an allowed user) |
| `group_processing_reaction` | `"👀"` | Telegram reaction emoji set while processing a group message (e.g. `👀`, `🫡`, `🤔`, `⚡`, `""` to disable) |
| `group_done_reaction` | `""` | Optional reaction emoji on completion (`""` clears the processing reaction) |
| `enable_private_topics` | `true` | Enable private-chat topics & topic sidebar (via `setMySettings`) |
| `enable_guest_mode` | `false` | Opt-in Bot API 10.0 Guest Mode (summon `@bot` without adding; authorized callers only) |
| `enable_inline_mode` | `false` | Opt-in Inline Mode (`@bot <query>`) for authorized users |
| `enable_business_mode` | `false` | Opt-in isolated Telegram Business Secretary Mode (`biz:` namespace, no HA token or owner memory) |
| `allow_bot_to_bot` | `false` | Opt-in Bot-to-Bot communication (requires `allowed_bot_ids`; loop guard + no privileged commands) |
| `allowed_bot_ids` | `""` | Comma-separated numeric bot IDs permitted when `allow_bot_to_bot: true` |
| `auto_configure_bot_settings` | `true` | Sync bot capability flags automatically via Bot API 10.5 `setMySettings` on startup |
| `prewarm_sessions` | `1` | Pre-warm `0`–`4` idle `agy` processes to eliminate first-turn cold start |
| `max_live_sessions` | `4` | Max concurrent live `agy` processes (`1`–`8`; LRU eviction preserves `conversation_id`) |
| `session_idle_timeout_min` | `60` | Evict idle `agy` subprocesses after N minutes (`5`–`1440`; resumes transparently) |
| `turn_timeout_sec` | `300` | Idle stdout watchdog timeout in seconds (`30`–`3600`) to recover from wedged turns cleanly |
| `memory_sync_repo` | `""` | Private GitHub repo (`owner/repo`) for bi-directional memory sync (empty = local-only) |
| `memory_sync_token` | `""` | Fine-grained GitHub PAT scoped **only** to `memory_sync_repo` (`Contents: Read & write`) |
| `memory_sync_branch` | `"main"` | Git branch for memory sync |
| `memory_sync_interval_sec` | `300` | Background `git pull` interval in seconds (`30`–`3600`) |
| `memory_dream_hour` | `4` | Local hour (`0`–`23`) for nightly idle memory consolidation (`-1` to disable) |
| `memory_dream_model` | `"gemini-4-hydrogen-medium"` | Model used for off-peak nightly memory consolidation |
| `ha_external_url` | `""` | Optional external Home Assistant base URL (e.g. `https://example.com`) used to build the one-tap **🔐 Open HA Vault UI** button in Telegram DMs |
| `bws_access_token` | `""` | Optional Bitwarden Secrets Manager **Machine Account Access Token** (grant the Machine Account **Can read, write** access on its target project under **Machine Accounts → Projects**; never exposed to `agy`) |
| `bws_project_id` | `""` | Bitwarden Secrets Manager **Project UUID** (not Organization ID) where logins are stored |
| `bws_server_url` | `""` | Optional Bitwarden server override (leave blank for US `bitwarden.com`; set EU or self-hosted server URL if needed) |
| `chromium_cdp_url` | `""` | Optional Chromium Chrome DevTools Protocol endpoint (e.g. `http://localhost:9222` or your Chromium add-on's Docker hostname on port `9222`) for domain-pinned blind credential auto-fill (`vault-fill`) and isolated HTML-to-MP4 timelapse rendering (`render-html-video`) |
| `chromium_addon_slug` | `""` | Optional Chromium HA add-on slug or Ingress URL override for the one-tap **🌐 Open Chromium** handoff button (auto-derived from `chromium_cdp_url` when blank) |
| `voice_stt_backend` | `"auto"` | Inbound Telegram voice/audio/video-note STT backend: `auto` (Wyoming Whisper ↔ Home Assistant `/api/stt` cascade), `ha_stt`, `wyoming`, or `off` |
| `voice_stt_engine` | `""` | Optional Home Assistant STT entity ID override (e.g. `stt.faster_whisper`; auto-discovered from HA when blank) |
| `voice_stt_language` | `""` | Optional spoken language code for STT (e.g. `en`, `zh`; leave blank for auto-detect on Wyoming or HA instance language on `/api/stt`) |
| `voice_stt_wyoming_host` | `""` | Optional Wyoming STT `host[:port]` override (defaults to `core-whisper:10300` when using `wyoming` or `auto`) |

## Telegram Commands

- `/start`, `/help` — Welcome message and command guide
- `/new` — Start a fresh conversation (keeps persistent memory intact) and pre-warm the next session
- `/stop` — Cancel an active generation cleanly (preserving conversation context) or reset a stuck session
- `/status` — Show active session, model, effort, topic, vault/sandbox status, latency stats, and memory summary *(ephemeral in groups)*
- `/topic <name>` — Create a private-chat or forum topic (`/topic rename <name>`, `/topic delete`)
- `/model [preset|slug]` — View or switch models with interactive buttons (`fast`, `balanced`, `smart`, `deep`, `max`, `orchestrator`) *(ephemeral in groups)*
- `/effort [low|medium|high|xhigh|default]` — Adjust reasoning effort with interactive buttons *(ephemeral in groups)*
- `/vault [list | otp [domain] | <name> [domain]]` *(or `/savepass`)* — Open the Home Assistant Ingress Secure Vault UI to save logins/PINs straight into Bitwarden, blind-inject a one-time SMS/email code into Chromium, or list saved keys & pinned domains *(private DM only)*
- `/browser` — List open Chromium tab origins and get a one-tap **🌐 Open Chromium** HA Ingress link for manual CAPTCHAs/approvals *(private DM only)*
- `/fast <prompt>` / `/deep <prompt>` — Run a one-shot turn on a fast or high-reasoning tier without changing your session default
- `/compact [focus]` — Compact long conversation context to keep latency low
- `/memory [search <q> | topics | sync | dream]` — Inspect, search, sync, or consolidate persistent memory *(ephemeral in groups)*
- `/remember <fact>` — Instantly save a durable fact to persistent memory (active on the next turn)
- `/forget [--force] <keyword>` — Safely remove matching entries from persistent memory (previews & asks confirmation for broad deletes; note that prior git commits retain historical versions)

## Customizing Persona (`PERSONA.md`)

- **`persona_style: "butler"`** *(default)* uses the built-in Watari / Sebas Tian / Sebastian Michaelis template (automatically receives prompt updates on add-on upgrades).
- **`persona_style: "neutral"`** switches to a clean, concise assistant without butler phrasing.
- **`persona_style: "custom"`** seeds `/data/home/workspace/PERSONA.md` on first boot (if absent) and loads it into `.agents/rules/01-persona.md` on every startup without overwriting your edits. Edit `/data/home/workspace/PERSONA.md` anytime via the Ingress Web UI terminal and restart (or start a new turn after editing `.agents/rules/01-persona.md`).

## Bi-Directional Memory Sync (Antigravity Cloud / Desktop / IDE ↔ HA Bot)

Share one persistent memory ledger across your Home Assistant Telegram bot and all of your Antigravity sessions using a dedicated **private** GitHub repository:

1. **Create a private GitHub repository** (e.g., `<your-username>/agy-memory`).
   - Keep all residence-specific smart-home notes (room maps, decoupled switch quirks, always-on relays, offline devices) inside this **private** repository (e.g., `topics/home.md` or `.agents/rules/home.md`) — never in a public repo and never with access tokens.
2. **Create a Fine-Grained GitHub PAT** at **GitHub → Settings → Developer settings → Personal access tokens → Fine-grained tokens**:
   - **Repository access:** *Only select repositories* → select **only** `<your-username>/agy-memory`
   - **Permissions:** *Repository permissions → Contents → Read and write*
3. **Configure the HA Add-on:**
   - Set `memory_sync_repo` to `<your-username>/agy-memory` and paste the PAT into `memory_sync_token`.
   - Save and restart the add-on. The bot pulls periodically in the background and pushes debounced updates after `/remember`, `/forget`, agent memory writes, or nightly consolidation — adding **0 ms** to chat turn latency.
4. **Link Antigravity Cloud / Projects:**
   - In your Antigravity project settings, attach `<your-username>/agy-memory` as a GitHub resource. Antigravity automatically discovers `AGENTS.md`, `CORE.md`, `.agents/rules/`, and `.agents/skills/` from the repository.
5. **Link Antigravity Desktop App / Local CLI / IDE:**
   ```bash
   git clone https://github.com/<your-username>/agy-memory.git ~/.gemini/memory
   ```
   Then add `@[Shared Memory](~/.gemini/memory/CORE.md)` to `~/.gemini/AGENTS.md` (and optionally register `~/.gemini/memory/.agents/rules` in `~/.gemini/config/rules.json`).

## Persistence & Security

- All Antigravity credentials, state, persona overrides, skills, and memory files persist in `/data/home` across restarts, upgrades, and Home Assistant backups.
- The 3-tab Web UI (Secure Vault + double-sandboxed Interactive Preview + CLI Terminal) runs strictly behind **Home Assistant Ingress** (no extra LAN or internet port is exposed); HTML previews serve immutable validated snapshots under `<iframe sandbox="allow-scripts">` + `CSP: sandbox allow-scripts; connect-src 'none'` (opaque `null` origin), and `/api/*` + WebSocket upgrades enforce `Origin: null` and `Sec-Fetch-Site: cross-site` rejection.
- Non-root `agy` OS isolation locks `/data/options.json` (`0600`) and `/usr/local/bin/bws` (`0700`) to `root` while running `agy` and the Web UI terminal as unprivileged user `agy` (`uid 1000`).
- Only Telegram users listed in `allowed_user_ids` can invoke the bot (including in groups, callbacks, inline queries, and guest mode). `/vault` and `[[request_credential:...]]` are strictly restricted to private DMs. Bot-to-bot callers cannot run privileged or memory-mutating commands, and Business Mode sessions are isolated from owner memory and `$SUPERVISOR_TOKEN`.
- `TELEGRAM_BOT_TOKEN`, `BWS_ACCESS_TOKEN`, and `MEMORY_SYNC_TOKEN` are stripped from `agy` child processes and the Web UI terminal; `memory_sync_token` is passed via an ephemeral `0700` `GIT_ASKPASS` helper (never written to `.git/config`), and a built-in **pre-push secret scanner** blocks commits containing Telegram tokens, Bitwarden tokens, JWTs, GitHub PATs, API keys, or `$SUPERVISOR_TOKEN`.
