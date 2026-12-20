---
name: secure-vault
description: Store and use website usernames, passwords, and 2FA/TOTP codes via Bitwarden Secrets Manager and Chromium blind credential injection without ever asking for or logging plaintext passwords. Use whenever a website requires login or the user wants to save/use credentials.
---

# Secure Vault & Blind Browser Login

You do **not** have direct access to Bitwarden tokens or raw passwords, and you must **never** ask the owner to type a password, PIN, or secret into Telegram chat.

## 1. Check Available Stored Logins (Metadata Only)
```bash
vault-list
```
Returns JSON listing `key` (e.g. `login/my-portal`), `label`, `domains` (pinned browser domains), and `has_totp`. Passwords are never returned.

## 2. Request New Credentials From the Owner (Private DM Only)
If the needed site is not in `vault-list`, emit this directive on its own line in a **private DM** (never in a group chat):
```text
[[request_credential: slug | Human Service Name | allowed-domain.com]]
```
Example:
```text
[[request_credential: utility-portal | Utility Portal | portal.example.com]]
```
The bridge strips the tag and sends the owner a button opening the **Home Assistant Ingress Secure Vault UI**, where they enter the username/password straight into Bitwarden Secrets Manager with zero logging. Once saved, you will receive a non-secret confirmation and can immediately proceed to step 3.

## 3. Blind-Fill Login Forms in Chromium
1. Navigate the Chromium browser to the target site's login page first.
2. Run `vault-fill` (do **not** try to read the password):
   ```bash
   vault-fill --secret login/utility-portal --submit
   ```
   Optional flags if auto-detection misses a custom form:
   - `--user-selector "#email"`
   - `--pass-selector "#password"`
   - `--totp` (and optional `--totp-selector "#otp"`) for 2FA codes
   - `--totp-only` or `--password-only` for multi-step login pages
   - `--tab-id <cdp_tab_id>` if multiple tabs are open
3. The privileged vault broker verifies that the active Chromium tab's live hostname matches the secret's pinned `domains` and that the password target is a real `<input type="password">`, then injects credentials blindly via CDP and returns only `{"ok": true, "origin": "...", "filled": [...], "submitted": true}`.
4. Wait briefly for navigation, verify the logged-in state, and continue the user's task.
