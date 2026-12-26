---
name: secure-vault
description: Store and use website usernames, passwords, static PINs, and 2FA/TOTP codes via Bitwarden Secrets Manager and Chromium blind credential injection, plus human-in-the-loop browser handoffs for CAPTCHAs/SMS OTPs without ever asking for or logging plaintext secrets. Use whenever a website requires login, PIN/OTP verification, or manual browser interaction.
---

# Secure Vault, Blind Browser Login & Human-in-the-Loop Handoffs

You do **not** have direct access to Bitwarden tokens, raw passwords, or PINs, and you must **never** ask the owner to type a password, PIN, or secret into Telegram chat.

## 1. Check Available Stored Logins (Metadata Only)
```bash
vault-list
```
Returns JSON listing `key` (e.g. `login/my-portal`), `label`, `domains` (pinned browser domains), `has_totp`, and `has_pin`. Secret values are never returned.

## 2. Request New Credentials From the Owner (Private DM Only)
If the needed site is not in `vault-list`, emit this directive on its own line in a **private DM** (never in a group chat):
```text
[[request_credential: slug | Human Service Name | allowed-domain.com]]
```
Examples:
```text
[[request_credential: utility-portal | Utility Portal | portal.example.com]]
[[request_credential: media-indexer | Media Indexer | 192.168.1.50:9696]]
```
**Important — `host:port` pinning for local / self-hosted services:**
- The vault broker supports and strictly enforces **`host:port`** pinning whenever a port is included (e.g., `192.168.1.50:9696`, `nas.local:8080`, `localhost:3000`).
- Whenever a service runs on a **local IP address or non-standard port** (not default `80`/`443`), **always include `:port`** in the allowed domains list so each app on that host is isolated at the broker level (you do **not** need a reverse proxy or separate subdomains).
- Omitting `:port` matches any port on that host — only omit the port for standard `https` (`443`) / `http` (`80`) websites.

The bridge strips the tag and sends the owner a button opening the **Home Assistant Ingress Secure Vault UI**, where they enter username, password, and optional 2FA TOTP / static PIN straight into Bitwarden Secrets Manager with zero logging. Once saved, you will receive a non-secret confirmation and can immediately proceed to step 3.

## 3. Blind-Fill Login Forms, TOTP & Static PINs in Chromium
1. Navigate the Chromium browser to the target site's login page first.
2. Run `vault-fill` (do **not** try to read the password or PIN):
   ```bash
   vault-fill --secret login/utility-portal --submit
   ```
   Optional flags (auto-detects both single `<input>` boxes and 4–8 split single-digit OTP/PIN boxes):
   - `--user-selector "#email"`
   - `--pass-selector "#password"`
   - `--totp` / `--totp-only` (and optional `--totp-selector "#otp"`) for Authenticator 2FA codes
   - `--pin` / `--pin-only` (and optional `--pin-selector ".pin-group"`) for saved static account/wallet PINs
   - `--password-only` for multi-step login pages
   - `--tab-id <cdp_tab_id>` if multiple tabs are open
3. The privileged vault broker verifies that the active Chromium tab's live origin matches the secret's pinned `domains` (enforcing exact hostname/subdomain AND exact `:port` whenever `host:port` is specified) and that password targets are real `<input type="password">`, then injects credentials blindly via CDP and returns only `{"ok": true, "origin": "...", "filled": [...], "submitted": true}`.
4. Wait briefly for navigation, verify the logged-in state, and continue the user's task.

## 4. One-Time SMS / Email / App Codes (`[[request_otp:...]]`, Private DM Only)
When a site asks for a one-time SMS, email, or WhatsApp verification code (not stored in Bitwarden), do **not** ask the owner to paste it in Telegram chat. Emit on its own line in a private DM:
```text
[[request_otp: Human Code Name | allowed-domain.com]]
```
Example (include `:port` for non-standard ports, e.g. `192.168.1.50:9696`):
```text
[[request_otp: Portal SMS Verification Code | portal.example.com]]
```
The owner receives a button opening the HA Vault UI's **Blind One-Time Code** form, which injects the code straight into Chromium (including 4–8 split-digit boxes) without saving or logging it, and automatically wakes you to continue.

## 5. CAPTCHAs, Sliders, QR Codes, Virtual Keypads & App Approvals (`[[request_browser_action:...]]`)
**Never** attempt to solve or bypass CAPTCHAs, slider puzzles, bot checks, or banking app push approvals automatically. Whenever you encounter a CAPTCHA, slider, QR code, virtual keypad, or manual verification step, pause and emit on its own line in a **private DM**:
```text
[[request_browser_action: Short description of what the owner needs to do | domain.com]]
```
Example:
```text
[[request_browser_action: Complete the slider verification puzzle on the login screen | portal.example.com]]
```
The bridge sends the owner a one-tap **🌐 Open Chromium** button plus **✅ Done — Continue** and **❌ Cancel** buttons. Once the owner completes the step in Chromium and taps **Done**, you will automatically receive a continuation message so you can inspect the page and finish the task.
