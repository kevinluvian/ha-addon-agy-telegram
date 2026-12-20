#!/usr/bin/env python3
"""
Home Assistant Ingress Web UI & Transparent HTTP/WebSocket Router (port 8099).

Serves a clean 2-tab Web UI behind Home Assistant Ingress authentication:
  - Tab 1: Secure Vault UI (`/`, `/api/vault/*`) — enter credentials directly into
    Bitwarden Secrets Manager without touching Telegram chat, LLM context, or logs.
  - Tab 2: CLI Terminal (`/terminal/*`) — transparent raw HTTP + RFC 6455 WebSocket
    reverse proxy to internal `ttyd` on `127.0.0.1:8098`.

Security invariants:
- Zero third-party dependencies (Python 3.11+ stdlib only).
- NEVER logs POST request bodies, passwords, usernames, TOTP secrets, or headers.
- Enforces `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and strict CSP.
- Rejects cross-site POSTs (`Sec-Fetch-Site: cross-site`) and enforces body size limits.
"""

from __future__ import annotations

import asyncio
import json
import logging
import urllib.parse
from typing import Any

try:
    from .vault_broker import BwsError, CdpError, VaultBroker
except ImportError:
    from vault_broker import BwsError, CdpError, VaultBroker  # type: ignore[no-redef]

log = logging.getLogger("agy-telegram-bridge.ingress")

MAX_API_BODY_BYTES = 64 * 1024  # 64 KiB cap on vault API JSON bodies
_SECURITY_HEADERS = (
    "Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n"
    "Pragma: no-cache\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "X-Content-Type-Options: nosniff\r\n"
    "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; img-src 'self' data:; frame-src 'self'; connect-src 'self';\r\n"
)

VAULT_UI_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover" />
  <title>Antigravity Bridge — Vault &amp; CLI</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0f1419;
      --card: #171f27;
      --card-2: #1d2731;
      --border: #2a3744;
      --text: #e8eef5;
      --muted: #93a4b7;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --ok: #22c55e;
      --warn: #f59e0b;
      --err: #ef4444;
      --radius: 10px;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0; padding: 0; width: 100%; height: 100%;
      background: var(--bg); color: var(--text);
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      overflow: hidden;
    }
    .shell { display: flex; flex-direction: column; height: 100%; width: 100%; }
    .topbar {
      display: flex; align-items: center; gap: 8px;
      padding: 8px 12px; background: var(--card); border-bottom: 1px solid var(--border);
      flex: 0 0 auto;
    }
    .brand { font-weight: 600; font-size: 14px; margin-right: auto; white-space: nowrap; }
    .tab-btn {
      appearance: none; border: 1px solid var(--border); background: transparent;
      color: var(--muted); padding: 7px 12px; border-radius: 8px;
      font-size: 13px; font-weight: 600; cursor: pointer; display: inline-flex;
      align-items: center; gap: 6px; transition: background 0.15s, color 0.15s;
    }
    .tab-btn.active { background: var(--accent); color: #fff; border-color: var(--accent); }
    .badge {
      background: var(--warn); color: #111; border-radius: 999px;
      font-size: 11px; font-weight: 700; padding: 1px 6px; display: none;
    }
    .badge.show { display: inline-block; }
    .pane { flex: 1 1 auto; display: none; width: 100%; height: 100%; min-height: 0; }
    .pane.active { display: flex; flex-direction: column; }
    #terminal-frame { border: 0; width: 100%; height: 100%; flex: 1 1 auto; background: #000; }
    .vault-scroll {
      flex: 1 1 auto; overflow-y: auto; padding: 16px;
      display: flex; flex-direction: column; align-items: center; gap: 14px;
    }
    .wrap { width: 100%; max-width: 640px; display: flex; flex-direction: column; gap: 14px; }
    .card {
      background: var(--card); border: 1px solid var(--border); border-radius: var(--radius);
      padding: 16px;
    }
    .card h2 { margin: 0 0 10px 0; font-size: 15px; display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .status-row { display: flex; flex-wrap: wrap; gap: 8px; font-size: 12px; color: var(--muted); }
    .pill {
      display: inline-flex; align-items: center; gap: 5px;
      background: var(--card-2); border: 1px solid var(--border);
      padding: 4px 9px; border-radius: 999px;
    }
    .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--muted); }
    .dot.ok { background: var(--ok); }
    .dot.warn { background: var(--warn); }
    .pending-item {
      background: rgba(245, 158, 11, 0.1); border: 1px solid rgba(245, 158, 11, 0.45);
      border-radius: 8px; padding: 10px 12px; margin-bottom: 8px;
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
    }
    .pending-meta { font-size: 13px; }
    .pending-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
    label { display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin: 10px 0 4px; }
    input[type="text"], input[type="password"], select {
      width: 100%; padding: 10px 11px; border-radius: 8px;
      border: 1px solid var(--border); background: var(--bg); color: var(--text);
      font-size: 14px; outline: none;
    }
    input:focus, select:focus { border-color: var(--accent); }
    .check-row {
      display: flex; align-items: center; gap: 8px; margin-top: 10px;
      font-size: 13px; color: var(--muted); cursor: pointer;
    }
    .check-row input[type="checkbox"] { width: auto; accent-color: var(--accent); }
    .pw-row { display: flex; gap: 6px; }
    .pw-row input { flex: 1 1 auto; }
    .btn {
      appearance: none; border: 1px solid var(--border); background: var(--card-2);
      color: var(--text); padding: 9px 12px; border-radius: 8px;
      font-size: 13px; font-weight: 600; cursor: pointer; white-space: nowrap;
    }
    .btn:hover { background: #263340; }
    .btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
    .btn-primary:hover { background: var(--accent-hover); }
    .btn-danger { border-color: rgba(239, 68, 68, 0.45); color: #fca5a5; }
    .btn-sm { padding: 5px 9px; font-size: 12px; }
    .actions { display: flex; gap: 8px; margin-top: 14px; align-items: center; }
    .msg {
      margin-top: 10px; padding: 10px 12px; border-radius: 8px; font-size: 13px; display: none;
    }
    .msg.ok { display: block; background: rgba(34, 197, 94, 0.14); border: 1px solid rgba(34, 197, 94, 0.45); color: #bbf7d0; }
    .msg.warn { display: block; background: rgba(245, 158, 11, 0.14); border: 1px solid rgba(245, 158, 11, 0.45); color: #fde68a; }
    .msg.err { display: block; background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.45); color: #fecaca; }
    .hint { font-size: 12px; color: var(--muted); margin-top: 4px; line-height: 1.4; }
    .secret-row {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      padding: 9px 0; border-top: 1px solid var(--border);
    }
    .secret-row:first-of-type { border-top: 0; }
    .secret-key { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
    .secret-doms { font-size: 12px; color: var(--muted); margin-top: 2px; }
    details summary { cursor: pointer; font-size: 12px; color: var(--muted); margin-top: 10px; user-select: none; }
    .zero-note {
      font-size: 12px; color: var(--muted); line-height: 1.45;
      border-left: 3px solid var(--ok); padding-left: 10px; margin-top: 8px;
    }
  </style>
</head>
<body>
  <div class="shell">
    <header class="topbar">
      <div class="brand">Antigravity Bridge</div>
      <button id="tab-vault" class="tab-btn" type="button">
        <span>🔐 Vault</span><span id="pending-badge" class="badge">0</span>
      </button>
      <button id="tab-term" class="tab-btn" type="button">💻 CLI Terminal</button>
    </header>

    <section id="pane-vault" class="pane">
      <div class="vault-scroll">
        <div class="wrap">
          <div class="card">
            <h2>
              <span>Bitwarden Secrets Manager</span>
              <button id="btn-refresh" class="btn btn-sm" type="button">Refresh</button>
            </h2>
            <div class="status-row">
              <span class="pill"><span id="dot-bws" class="dot"></span><span id="txt-bws">Checking Bitwarden…</span></span>
              <span class="pill"><span id="dot-cdp" class="dot"></span><span id="txt-cdp">Checking Chromium CDP…</span></span>
            </div>
            <div id="bws-diag" class="msg"></div>
            <div class="zero-note">
              Zero-logging mode: credentials entered here travel over Home Assistant HTTPS straight to
              Bitwarden Secrets Manager in RAM — never stored in Telegram chat, logs, disk, or LLM context.
            </div>
          </div>

          <div id="pending-card" class="card" style="display:none;">
            <h2>Pending Telegram Requests</h2>
            <div id="pending-list"></div>
          </div>

          <div id="otp-card" class="card" style="display:none;">
            <h2 id="otp-title">⚡ One-Time Code / PIN (Blind Inject)</h2>
            <form id="otp-form" autocomplete="off">
              <input type="hidden" id="otp-req-id" value="" />
              <input type="hidden" id="otp-domains" value="" />
              <label for="otp-tab">Target Chromium Tab</label>
              <select id="otp-tab"></select>
              <div id="otp-pin-hint" class="hint">
                Injects straight into Chromium (supports single-box and 4–8 split-box OTP/PIN forms) — never saved to Bitwarden, Telegram, or logs.
              </div>

              <label for="otp-mode">Input Type</label>
              <select id="otp-mode">
                <option value="otp">SMS / Email / App One-Time Code (OTP)</option>
                <option value="pin">One-Time / Temporary PIN</option>
              </select>

              <label for="otp-code">Code / PIN</label>
              <div class="pw-row">
                <input id="otp-code" type="password" inputmode="numeric" placeholder="Enter 4–8 digit code" autocomplete="one-time-code" autocorrect="off" autocapitalize="off" spellcheck="false" required />
                <button id="btn-toggle-otp" class="btn" type="button">Show</button>
              </div>

              <label class="check-row">
                <input id="otp-submit" type="checkbox" checked />
                <span>Auto-submit / click Verify after filling</span>
              </label>

              <details>
                <summary>Optional: Custom CSS Selector</summary>
                <label for="otp-selector">Input or Split-Box Container Selector</label>
                <input id="otp-selector" type="text" placeholder="e.g. input[name='otp'] or .otp-group" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" />
              </details>

              <div class="actions">
                <button id="btn-otp-send" class="btn btn-primary" type="submit">⚡ Inject into Chromium</button>
                <button id="btn-otp-clear" class="btn" type="button">Clear</button>
              </div>
              <div id="otp-msg" class="msg"></div>
            </form>
          </div>

          <div class="card">
            <h2 id="form-title">Save Login to Bitwarden</h2>
            <form id="vault-form" autocomplete="off">
              <input type="hidden" id="f-req-id" value="" />
              <label for="f-label">Service Name / Label</label>
              <input id="f-label" type="text" placeholder="e.g. Utility Portal" autocomplete="off" autocorrect="off" spellcheck="false" required />

              <label for="f-key">Secret Key (auto-prefixed with login/)</label>
              <input id="f-key" type="text" placeholder="e.g. login/utility-portal" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" required />

              <label for="f-domains">Allowed Browser Domain(s) — Domain Pinning</label>
              <input id="f-domains" type="text" placeholder="e.g. portal.example.com" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" required />
              <div class="hint">
                Required: Chromium blind auto-fill (<code>vault-fill</code>) will ONLY inject this login on these domains or their subdomains.
              </div>

              <label for="f-user">Username / Email</label>
              <input id="f-user" type="text" placeholder="user@example.com" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" required />

              <label for="f-pass">Password</label>
              <div class="pw-row">
                <input id="f-pass" type="password" placeholder="Enter password" autocomplete="new-password" autocorrect="off" autocapitalize="off" spellcheck="false" required />
                <button id="btn-toggle-pw" class="btn" type="button" title="Show/Hide">Show</button>
                <button id="btn-gen-pw" class="btn" type="button" title="Generate strong password">Generate</button>
              </div>

              <details>
                <summary>Optional: 2FA / TOTP Secret &amp; Static PIN</summary>
                <label for="f-totp">TOTP Secret (Base32 or otpauth:// URI)</label>
                <input id="f-totp" type="password" placeholder="JBSWY3DPEHPK3PXP" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" />
                <label for="f-pin">Static Account / Wallet PIN (optional)</label>
                <input id="f-pin" type="password" inputmode="numeric" placeholder="e.g. 6-digit static PIN" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" />
              </details>

              <div class="actions">
                <button id="btn-save" class="btn btn-primary" type="submit">🔐 Save to Bitwarden</button>
                <button id="btn-clear" class="btn" type="button">Clear</button>
              </div>
              <div id="form-msg" class="msg"></div>
            </form>
          </div>

          <div class="card">
            <h2>Saved Logins (Metadata Only)</h2>
            <div id="secrets-list" class="hint">Loading…</div>
          </div>
        </div>
      </div>
    </section>

    <section id="pane-term" class="pane">
      <iframe id="terminal-frame" title="Antigravity CLI Terminal"></iframe>
    </section>
  </div>

  <script>
    (function () {
      const tabVault = document.getElementById("tab-vault");
      const tabTerm = document.getElementById("tab-term");
      const paneVault = document.getElementById("pane-vault");
      const paneTerm = document.getElementById("pane-term");
      const termFrame = document.getElementById("terminal-frame");
      const badge = document.getElementById("pending-badge");
      let termLoaded = false;

      function selectTab(which) {
        const isVault = which === "vault";
        tabVault.classList.toggle("active", isVault);
        tabTerm.classList.toggle("active", !isVault);
        paneVault.classList.toggle("active", isVault);
        paneTerm.classList.toggle("active", !isVault);
        if (!isVault && !termLoaded) {
          termFrame.src = "./terminal/";
          termLoaded = true;
        }
      }
      tabVault.addEventListener("click", () => selectTab("vault"));
      tabTerm.addEventListener("click", () => selectTab("term"));

      const fReqId = document.getElementById("f-req-id");
      const fLabel = document.getElementById("f-label");
      const fKey = document.getElementById("f-key");
      const fDomains = document.getElementById("f-domains");
      const fUser = document.getElementById("f-user");
      const fPass = document.getElementById("f-pass");
      const fTotp = document.getElementById("f-totp");
      const fPin = document.getElementById("f-pin");
      const formMsg = document.getElementById("form-msg");
      const formTitle = document.getElementById("form-title");
      const btnSave = document.getElementById("btn-save");
      let keyEditedManually = false;

      const otpCard = document.getElementById("otp-card");
      const otpTitle = document.getElementById("otp-title");
      const otpReqId = document.getElementById("otp-req-id");
      const otpDomains = document.getElementById("otp-domains");
      const otpTab = document.getElementById("otp-tab");
      const otpMode = document.getElementById("otp-mode");
      const otpCode = document.getElementById("otp-code");
      const otpSubmit = document.getElementById("otp-submit");
      const otpSelector = document.getElementById("otp-selector");
      const otpMsg = document.getElementById("otp-msg");
      const btnOtpSend = document.getElementById("btn-otp-send");
      let latestCdpTabs = [];

      function slugify(s) {
        return "login/" + (s || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
      }
      fLabel.addEventListener("input", () => {
        if (!keyEditedManually) {
          const sl = slugify(fLabel.value);
          fKey.value = sl === "login/" ? "" : sl;
        }
      });
      fKey.addEventListener("input", () => { keyEditedManually = fKey.value.trim().length > 0; });

      document.getElementById("btn-toggle-pw").addEventListener("click", (e) => {
        const hidden = fPass.type === "password";
        fPass.type = hidden ? "text" : "password";
        e.target.textContent = hidden ? "Hide" : "Show";
      });

      document.getElementById("btn-toggle-otp").addEventListener("click", (e) => {
        const hidden = otpCode.type === "password";
        otpCode.type = hidden ? "text" : "password";
        e.target.textContent = hidden ? "Hide" : "Show";
      });

      document.getElementById("btn-gen-pw").addEventListener("click", () => {
        const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+";
        const arr = new Uint32Array(24);
        window.crypto.getRandomValues(arr);
        let out = "";
        for (let i = 0; i < arr.length; i++) out += chars[arr[i] % chars.length];
        fPass.value = out;
      });

      function showMsg(kind, text) {
        formMsg.className = "msg " + kind;
        formMsg.textContent = text;
      }

      function showOtpMsg(kind, text) {
        otpMsg.className = "msg " + kind;
        otpMsg.textContent = text;
      }

      function clearForm() {
        fReqId.value = "";
        fLabel.value = "";
        fKey.value = "";
        fDomains.value = "";
        fUser.value = "";
        fPass.value = "";
        fTotp.value = "";
        fPin.value = "";
        fPass.type = "password";
        document.getElementById("btn-toggle-pw").textContent = "Show";
        keyEditedManually = false;
        formTitle.textContent = "Save Login to Bitwarden";
      }
      document.getElementById("btn-clear").addEventListener("click", () => {
        clearForm();
        formMsg.className = "msg";
      });

      function clearOtpForm() {
        otpReqId.value = "";
        otpDomains.value = "";
        otpCode.value = "";
        otpSelector.value = "";
        otpCode.type = "password";
        document.getElementById("btn-toggle-otp").textContent = "Show";
        otpTitle.textContent = "⚡ One-Time Code / PIN (Blind Inject)";
      }
      document.getElementById("btn-otp-clear").addEventListener("click", () => {
        clearOtpForm();
        otpMsg.className = "msg";
      });

      function selectMatchingTabForDomains(domains) {
        if (!Array.isArray(domains) || domains.length === 0) return;
        for (const t of latestCdpTabs) {
          const orig = String(t.origin || "").toLowerCase();
          for (const d of domains) {
            const dl = String(d || "").toLowerCase();
            if (dl && orig.includes(dl)) {
              otpTab.value = t.id;
              return;
            }
          }
        }
      }

      function loadPendingIntoForm(req) {
        if (req.kind === "otp") {
          otpCard.style.display = "block";
          otpReqId.value = req.request_id || "";
          otpDomains.value = (req.domains || []).join(", ");
          otpTitle.textContent = "⚡ Fulfill Code Request: " + (req.label || "One-Time Code");
          selectMatchingTabForDomains(req.domains || []);
          otpCard.scrollIntoView({ behavior: "smooth", block: "nearest" });
          otpCode.focus();
          return;
        }
        fReqId.value = req.request_id || "";
        fLabel.value = req.label || "";
        fKey.value = req.key || (req.label ? slugify(req.label) : "");
        keyEditedManually = Boolean(fKey.value);
        fDomains.value = (req.domains || []).join(", ");
        formTitle.textContent = "Fulfill Request: " + (req.label || req.key || "New Login");
        fUser.focus();
      }

      function esc(s) {
        return String(s || "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
      }

      async function refreshStatus(initial) {
        try {
          const r = await fetch("./api/vault/status", { cache: "no-store", credentials: "same-origin" });
          const data = await r.json();
          const bwsOk = Boolean(data.configured);
          const cdpOk = Boolean(data.cdp_configured);
          const bwsDiag = document.getElementById("bws-diag");
          if (data.projects_error) {
            document.getElementById("dot-bws").className = "dot warn";
            document.getElementById("txt-bws").textContent = "Bitwarden Auth Error";
            bwsDiag.className = "msg err";
            bwsDiag.textContent = data.projects_error;
          } else if (data.project_warning) {
            document.getElementById("dot-bws").className = "dot warn";
            document.getElementById("txt-bws").textContent = bwsOk ? "Bitwarden Project Issue" : "Set bws_project_id";
            bwsDiag.className = "msg warn";
            bwsDiag.textContent = data.project_warning;
          } else if (bwsOk) {
            document.getElementById("dot-bws").className = "dot ok";
            const pName = data.project_match && data.project_match.name ? ("Bitwarden: " + data.project_match.name) : "Bitwarden Connected";
            document.getElementById("txt-bws").textContent = pName;
            bwsDiag.className = "msg";
            bwsDiag.textContent = "";
          } else {
            document.getElementById("dot-bws").className = "dot warn";
            document.getElementById("txt-bws").textContent = "Set bws_access_token & bws_project_id";
            bwsDiag.className = "msg";
            bwsDiag.textContent = "";
          }
          document.getElementById("dot-cdp").className = "dot " + (cdpOk ? "ok" : "warn");
          document.getElementById("txt-cdp").textContent = cdpOk ? "Chromium CDP Ready" : "Chromium CDP Not Configured";
          btnSave.disabled = !bwsOk;

          // Populate Chromium CDP tabs for one-time blind OTP/PIN injection
          latestCdpTabs = Array.isArray(data.cdp_tabs) ? data.cdp_tabs : [];
          otpCard.style.display = cdpOk ? "block" : "none";
          const prevTab = otpTab.value;
          otpTab.innerHTML = "";
          if (latestCdpTabs.length === 0) {
            const opt = document.createElement("option");
            opt.value = "";
            opt.textContent = data.cdp_tabs_error ? ("Chromium unavailable: " + data.cdp_tabs_error) : "No open HTTP/HTTPS tabs in Chromium";
            otpTab.appendChild(opt);
          } else {
            latestCdpTabs.forEach((t) => {
              const opt = document.createElement("option");
              opt.value = t.id;
              opt.textContent = t.origin + (t.title && t.title !== t.origin ? " — " + t.title : "");
              otpTab.appendChild(opt);
            });
            if (prevTab && latestCdpTabs.some((t) => t.id === prevTab)) {
              otpTab.value = prevTab;
            }
          }
          btnOtpSend.disabled = !cdpOk || latestCdpTabs.length === 0;

          const pending = Array.isArray(data.pending) ? data.pending : [];
          badge.textContent = String(pending.length);
          badge.classList.toggle("show", pending.length > 0);
          const pCard = document.getElementById("pending-card");
          const pList = document.getElementById("pending-list");
          if (pending.length > 0) {
            pCard.style.display = "block";
            pList.innerHTML = "";
            pending.forEach((req) => {
              const row = document.createElement("div");
              row.className = "pending-item";
              const mins = Math.max(1, Math.ceil((req.expires_in_sec || 60) / 60));
              const kindTag = req.kind === "otp" ? '<span class="pill">OTP</span> ' : "";
              const subTxt = req.kind === "otp"
                ? ((req.domains && req.domains.length ? req.domains.join(", ") : "active Chromium tab") + " · one-time code")
                : ((req.key || "(choose key)") + (req.domains && req.domains.length ? " · " + req.domains.join(", ") : ""));
              row.innerHTML =
                '<div class="pending-meta">' + kindTag + '<strong>' + esc(req.label) + '</strong>' +
                '<div class="pending-sub">' + esc(subTxt) +
                " · expires in ~" + mins + "m</div></div>";
              const btns = document.createElement("div");
              btns.style.display = "flex";
              btns.style.gap = "6px";
              const fillBtn = document.createElement("button");
              fillBtn.type = "button";
              fillBtn.className = "btn btn-sm btn-primary";
              fillBtn.textContent = req.kind === "otp" ? "Enter Code" : "Fill";
              fillBtn.onclick = () => loadPendingIntoForm(req);
              const disBtn = document.createElement("button");
              disBtn.type = "button";
              disBtn.className = "btn btn-sm";
              disBtn.textContent = "Dismiss";
              disBtn.onclick = async () => {
                await fetch("./api/vault/dismiss", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ request_id: req.request_id }),
                  credentials: "same-origin",
                });
                refreshStatus(false);
              };
              btns.appendChild(fillBtn);
              btns.appendChild(disBtn);
              row.appendChild(btns);
              pList.appendChild(row);
            });
            if (initial && !fReqId.value && !otpReqId.value) {
              loadPendingIntoForm(pending[0]);
            }
          } else {
            pCard.style.display = "none";
          }

          const sList = document.getElementById("secrets-list");
          const secrets = Array.isArray(data.secrets) ? data.secrets : [];
          if (!bwsOk) {
            sList.textContent = "Configure bws_access_token and bws_project_id in the Add-on Configuration tab to enable Bitwarden sync.";
          } else if (data.list_error) {
            sList.textContent = "Could not list Bitwarden secrets: " + data.list_error;
          } else if (secrets.length === 0) {
            sList.textContent = "No login secrets stored in this project yet.";
          } else {
            sList.innerHTML = "";
            secrets.forEach((it) => {
              const row = document.createElement("div");
              row.className = "secret-row";
              const info = document.createElement("div");
              info.innerHTML =
                '<div class="secret-key">' + esc(it.key) +
                (it.has_totp ? ' <span class="pill">2FA</span>' : '') +
                (it.has_pin ? ' <span class="pill">PIN</span>' : '') + '</div>' +
                '<div class="secret-doms">' + esc(it.label) + (it.domains && it.domains.length ? " · " + esc(it.domains.join(", ")) : " · (no domains pinned)") + '</div>';
              const acts = document.createElement("div");
              acts.style.display = "flex";
              acts.style.gap = "6px";
              const updBtn = document.createElement("button");
              updBtn.type = "button";
              updBtn.className = "btn btn-sm";
              updBtn.textContent = "Update";
              updBtn.onclick = () => {
                fReqId.value = "";
                fLabel.value = it.label || "";
                fKey.value = it.key || "";
                keyEditedManually = true;
                fDomains.value = (it.domains || []).join(", ");
                formTitle.textContent = "Update: " + it.key;
                fUser.focus();
              };
              const delBtn = document.createElement("button");
              delBtn.type = "button";
              delBtn.className = "btn btn-sm btn-danger";
              delBtn.textContent = "Delete";
              delBtn.onclick = async () => {
                if (!confirm("Delete " + it.key + " from Bitwarden?")) return;
                const dr = await fetch("./api/vault/delete", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ id: it.id }),
                  credentials: "same-origin",
                });
                const dj = await dr.json();
                if (!dj.ok) showMsg("err", dj.error || "Delete failed");
                refreshStatus(false);
              };
              acts.appendChild(updBtn);
              acts.appendChild(delBtn);
              row.appendChild(info);
              row.appendChild(acts);
              sList.appendChild(row);
            });
          }

          if (initial) {
            // Auto-open Vault tab when a pending request exists or Bitwarden/CDP is configured;
            // keep CLI Terminal 1 tap away at all times.
            selectTab(pending.length > 0 || bwsOk || cdpOk ? "vault" : "term");
          }
        } catch (err) {
          if (initial) selectTab("vault");
          showMsg("err", "Unable to reach Vault API: " + err);
        }
      }

      document.getElementById("btn-refresh").addEventListener("click", () => refreshStatus(false));

      document.getElementById("otp-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        btnOtpSend.disabled = true;
        showOtpMsg("ok", "Injecting code straight into Chromium…");
        const payload = {
          request_id: otpReqId.value.trim(),
          tab_id: otpTab.value.trim(),
          domains: otpDomains.value.trim(),
          mode: otpMode.value,
          code: otpCode.value.trim(),
          selector: otpSelector.value.trim(),
          submit: Boolean(otpSubmit.checked),
        };
        try {
          const resp = await fetch("./api/vault/inject-otp", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
            credentials: "same-origin",
          });
          payload.code = "";
          const data = await resp.json();
          if (resp.ok && data.ok) {
            clearOtpForm();
            const boxes = data.split_boxes ? (" across " + data.split_boxes + " boxes") : "";
            showOtpMsg("ok", "Injected code into " + (data.origin || "Chromium") + boxes + (data.submitted ? " and submitted." : "."));
            await refreshStatus(false);
          } else {
            showOtpMsg("err", data.error || "Code injection failed.");
          }
        } catch (err) {
          showOtpMsg("err", "Network error while injecting code: " + err);
        } finally {
          payload.code = "";
          btnOtpSend.disabled = latestCdpTabs.length === 0;
        }
      });

      document.getElementById("vault-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        btnSave.disabled = true;
        showMsg("ok", "Encrypting and saving straight to Bitwarden…");
        const payload = {
          request_id: fReqId.value.trim(),
          label: fLabel.value.trim(),
          key: fKey.value.trim(),
          domains: fDomains.value.trim(),
          username: fUser.value.trim(),
          password: fPass.value,
          totp_secret: fTotp.value.trim(),
          pin: fPin.value.trim(),
        };
        try {
          const resp = await fetch("./api/vault/save", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
            credentials: "same-origin",
          });
          // Wipe sensitive fields from JS memory immediately
          payload.password = "";
          payload.totp_secret = "";
          payload.pin = "";
          const data = await resp.json();
          if (resp.ok && data.ok) {
            clearForm();
            showMsg("ok", "Saved " + data.key + " (" + (data.domains || []).join(", ") + ") straight to Bitwarden.");
            await refreshStatus(false);
          } else {
            showMsg("err", data.error || "Save failed.");
          }
        } catch (err) {
          showMsg("err", "Network error while saving: " + err);
        } finally {
          payload.password = "";
          payload.totp_secret = "";
          payload.pin = "";
          btnSave.disabled = false;
        }
      });

      refreshStatus(true);
    })();
  </script>
</body>
</html>
"""


class VaultIngressServer:
    """
    Zero-dependency asyncio HTTP + WebSocket Ingress server (port 8099).

    - `/` & `/vault` -> 2-tab Vault + Terminal shell HTML
    - `/api/vault/*` -> Zero-logging Bitwarden Secrets Manager API
    - `/terminal/*` (and legacy `/ws`, `/token`) -> raw TCP HTTP/WebSocket proxy to `ttyd`
    """

    def __init__(
        self,
        broker: VaultBroker,
        *,
        listen_host: str = "0.0.0.0",
        listen_port: int = 8099,
        ttyd_host: str = "127.0.0.1",
        ttyd_port: int = 8098,
    ) -> None:
        self.broker = broker
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self.ttyd_host = ttyd_host
        self.ttyd_port = int(ttyd_port)
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        if self._server is not None:
            return
        self._server = await asyncio.start_server(
            self._handle_conn, self.listen_host, self.listen_port
        )
        log.info(
            "[ingress] Vault + Terminal Ingress router listening on %s:%d (ttyd upstream %s:%d)",
            self.listen_host,
            self.listen_port,
            self.ttyd_host,
            self.ttyd_port,
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

    @staticmethod
    async def _send_response(
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes,
        content_type: str,
        extra_headers: str = "",
    ) -> None:
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n"
            f"{_SECURITY_HEADERS}"
            f"{extra_headers}"
            "\r\n"
        ).encode("utf-8")
        writer.write(head + body)
        await writer.drain()

    async def _send_json(
        self, writer: asyncio.StreamWriter, status: int, data: dict[str, Any]
    ) -> None:
        reason = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 413: "Payload Too Large", 500: "Internal Server Error"}.get(status, "OK")
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        await self._send_response(writer, status, reason, raw, "application/json; charset=utf-8")

    async def _read_http_request(
        self, reader: asyncio.StreamReader
    ) -> tuple[str, str, str, list[tuple[str, str]], dict[str, str], bytes] | None:
        req_line_b = await asyncio.wait_for(reader.readline(), timeout=15.0)
        if not req_line_b:
            return None
        req_line = req_line_b.decode("latin-1", errors="replace").strip()
        parts = req_line.split(" ", 2)
        if len(parts) < 3:
            return None
        method, target, version = parts[0].upper(), parts[1], parts[2]

        raw_headers: list[tuple[str, str]] = []
        headers_map: dict[str, str] = {}
        while True:
            line_b = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if line_b in (b"\r\n", b"\n", b""):
                break
            line = line_b.decode("latin-1", errors="replace").rstrip("\r\n")
            if ":" in line:
                k, v = line.split(":", 1)
                raw_headers.append((k, v.strip()))
                headers_map[k.strip().lower()] = v.strip()
            if len(raw_headers) > 100:
                return None

        cl_str = headers_map.get("content-length", "0").strip()
        body = b""
        if cl_str.isdigit() and int(cl_str) > 0:
            cl = int(cl_str)
            if cl > MAX_API_BODY_BYTES:
                return (method, target, version, raw_headers, headers_map, b"__TOO_LARGE__")
            body = await asyncio.wait_for(reader.readexactly(cl), timeout=15.0)
        return (method, target, version, raw_headers, headers_map, body)

    async def _proxy_to_ttyd(
        self,
        method: str,
        upstream_target: str,
        version: str,
        raw_headers: list[tuple[str, str]],
        initial_body: bytes,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        """Transparent raw TCP proxy supporting both HTTP requests and RFC 6455 WebSockets."""
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(self.ttyd_host, self.ttyd_port),
                timeout=5.0,
            )
        except Exception:
            await self._send_response(
                client_writer,
                502,
                "Bad Gateway",
                b"CLI Terminal (ttyd) is starting up. Please refresh in a moment.",
                "text/plain; charset=utf-8",
            )
            return

        try:
            is_upgrade = any(
                k.lower() == "upgrade" and "websocket" in v.lower()
                for k, v in raw_headers
            )
            lines = [f"{method} {upstream_target} {version}\r\n"]
            for k, v in raw_headers:
                kl = k.lower()
                if kl == "host":
                    lines.append(f"Host: {self.ttyd_host}:{self.ttyd_port}\r\n")
                elif kl == "connection" and not is_upgrade:
                    lines.append("Connection: close\r\n")
                else:
                    lines.append(f"{k}: {v}\r\n")
            if not any(k.lower() == "connection" for k, _ in raw_headers):
                lines.append("Connection: close\r\n")
            lines.append("\r\n")

            up_writer.write("".join(lines).encode("latin-1", errors="replace") + initial_body)
            await up_writer.drain()

            async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                try:
                    while True:
                        chunk = await src.read(65536)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()
                except Exception:
                    pass
                finally:
                    try:
                        if dst.can_write_eof():
                            dst.write_eof()
                    except Exception:
                        pass

            t1 = asyncio.create_task(_pipe(up_reader, client_writer))
            t2 = asyncio.create_task(_pipe(client_reader, up_writer))
            done, pending = await asyncio.wait(
                {t1, t2},
                return_when=asyncio.FIRST_COMPLETED if not is_upgrade else asyncio.ALL_COMPLETED,
            )
            for p in pending:
                p.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        finally:
            try:
                up_writer.close()
                await up_writer.wait_closed()
            except Exception:
                pass

    async def _handle_api(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> None:
        # Reject cross-site CSRF requests
        if method == "POST":
            fetch_site = headers.get("sec-fetch-site", "").lower()
            if fetch_site == "cross-site":
                await self._send_json(writer, 403, {"ok": False, "error": "Cross-site POST forbidden."})
                return
            if body == b"__TOO_LARGE__":
                await self._send_json(writer, 413, {"ok": False, "error": "Request body too large."})
                return

        if path == "/api/vault/status" and method == "GET":
            secrets_meta: list[dict[str, Any]] = []
            list_err = ""
            diag: dict[str, Any] = {
                "projects": [],
                "project_match": None,
                "project_warning": "",
                "projects_error": "",
            }
            if self.broker.bws.has_token:
                try:
                    diag = await self.broker.bws.diagnose_project_access()
                except Exception as exc:
                    diag["projects_error"] = str(exc)
            if self.broker.bws.configured and not diag.get("projects_error"):
                try:
                    secrets_meta = await self.broker.bws.list_metadata()
                except Exception as exc:
                    list_err = str(exc)
            cdp_tabs: list[dict[str, str]] = []
            cdp_tabs_err = ""
            if self.broker.cdp.configured:
                try:
                    cdp_tabs = await self.broker.cdp.list_open_tabs()
                except Exception as exc:
                    cdp_tabs_err = str(exc)
            await self._send_json(
                writer,
                200,
                {
                    "ok": True,
                    "configured": self.broker.bws.configured,
                    "cdp_configured": self.broker.cdp.configured,
                    "cdp_tabs": cdp_tabs,
                    "cdp_tabs_error": cdp_tabs_err,
                    "project_id": self.broker.bws.project_id,
                    "project_match": diag.get("project_match"),
                    "projects": diag.get("projects", []),
                    "project_warning": diag.get("project_warning", ""),
                    "projects_error": diag.get("projects_error", ""),
                    "pending": self.broker.pending.list_active(),
                    "secrets": secrets_meta,
                    "list_error": list_err,
                },
            )
            return

        if path == "/api/vault/save" and method == "POST":
            payload: dict[str, Any] = {}
            try:
                parsed = json.loads(body.decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise ValueError("JSON object required.")
                payload = parsed
                meta = await self.broker.save_from_ui(
                    key=str(payload.get("key") or ""),
                    label=str(payload.get("label") or ""),
                    domains=payload.get("domains") or "",
                    username=str(payload.get("username") or ""),
                    password=str(payload.get("password") or ""),
                    totp_secret=str(payload.get("totp_secret") or ""),
                    pin=str(payload.get("pin") or ""),
                    request_id=str(payload.get("request_id") or ""),
                )
                await self._send_json(writer, 200, {"ok": True, **meta})
            except (ValueError, BwsError) as exc:
                await self._send_json(writer, 400, {"ok": False, "error": str(exc)})
            except Exception:
                await self._send_json(writer, 500, {"ok": False, "error": "Failed saving credential to Bitwarden."})
            finally:
                # Immediately scrub sensitive keys from parsed dict in RAM
                payload.clear()
            return

        if path == "/api/vault/inject-otp" and method == "POST":
            payload_otp: dict[str, Any] = {}
            try:
                parsed = json.loads(body.decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise ValueError("JSON object required.")
                payload_otp = parsed
                res = await self.broker.inject_otp_from_ui(
                    code=str(payload_otp.get("code") or ""),
                    tab_id=str(payload_otp.get("tab_id") or ""),
                    domains=payload_otp.get("domains") or "",
                    selector=str(payload_otp.get("selector") or ""),
                    mode=str(payload_otp.get("mode") or "otp"),
                    submit=bool(payload_otp.get("submit", True)),
                    request_id=str(payload_otp.get("request_id") or ""),
                )
                await self._send_json(writer, 200, res)
            except (ValueError, CdpError) as exc:
                await self._send_json(writer, 400, {"ok": False, "error": str(exc)})
            except Exception:
                await self._send_json(writer, 500, {"ok": False, "error": "Failed injecting code into Chromium."})
            finally:
                payload_otp.clear()
            return

        if path == "/api/vault/delete" and method == "POST":
            try:
                parsed = json.loads(body.decode("utf-8"))
                sid = str((parsed or {}).get("id") or "")
                await self.broker.bws.delete_secret(sid)
                await self._send_json(writer, 200, {"ok": True})
            except (ValueError, BwsError) as exc:
                await self._send_json(writer, 400, {"ok": False, "error": str(exc)})
            except Exception:
                await self._send_json(writer, 500, {"ok": False, "error": "Failed deleting secret."})
            return

        if path == "/api/vault/dismiss" and method == "POST":
            try:
                parsed = json.loads(body.decode("utf-8"))
                rid = str((parsed or {}).get("request_id") or "")
                dismissed = self.broker.pending.dismiss(rid)
                await self._send_json(writer, 200, {"ok": True, "dismissed": dismissed})
            except Exception:
                await self._send_json(writer, 400, {"ok": False, "error": "Invalid dismiss request."})
            return

        await self._send_json(writer, 404, {"ok": False, "error": "Not found."})

    async def _handle_conn(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            req = await self._read_http_request(reader)
            if req is None:
                return
            method, target, version, raw_headers, headers_map, body = req
            parsed = urllib.parse.urlsplit(target)
            path = parsed.path or "/"

            if path in ("/", "/vault", "/vault/"):
                if method not in ("GET", "HEAD"):
                    await self._send_json(writer, 405, {"ok": False, "error": "Method not allowed."})
                    return
                html_b = VAULT_UI_HTML.encode("utf-8")
                await self._send_response(
                    writer,
                    200,
                    "OK",
                    b"" if method == "HEAD" else html_b,
                    "text/html; charset=utf-8",
                )
                return

            if path == "/terminal":
                await self._send_response(
                    writer,
                    302,
                    "Found",
                    b"",
                    "text/plain; charset=utf-8",
                    extra_headers="Location: ./terminal/\r\n",
                )
                return

            if path.startswith("/terminal/"):
                stripped = path[len("/terminal") :] or "/"
                if parsed.query:
                    stripped = f"{stripped}?{parsed.query}"
                await self._proxy_to_ttyd(
                    method, stripped, version, raw_headers, b"" if body == b"__TOO_LARGE__" else body, reader, writer
                )
                return

            if path.startswith("/api/vault/"):
                await self._handle_api(method, path, headers_map, body, writer)
                return

            # Fallback: proxy any legacy ttyd paths (/ws, /token, assets) directly
            await self._proxy_to_ttyd(
                method, target, version, raw_headers, b"" if body == b"__TOO_LARGE__" else body, reader, writer
            )
        except asyncio.TimeoutError:
            pass
        except Exception as exc:
            log.debug("[ingress] connection error: %s", exc)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
