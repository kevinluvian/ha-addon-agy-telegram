#!/usr/bin/env python3
"""
Home Assistant Ingress Web UI & Transparent HTTP/WebSocket Router (port 8099).

Serves a clean 3-tab Web UI behind Home Assistant Ingress authentication:
  - Tab 1: Secure Vault UI (`/`, `/api/vault/*`) — enter credentials directly into
    Bitwarden Secrets Manager without touching Telegram chat, LLM context, or logs.
  - Tab 2: Interactive Preview (`/preview/<id>`, `/api/preview/list`) — strictly
    double-sandboxed viewer (`<iframe sandbox="allow-scripts">` + `CSP: sandbox allow-scripts`
    + `connect-src 'none'`) for agent-generated 3D HTML guides & visualizations.
  - Tab 3: CLI Terminal (`/terminal/*`) — transparent raw HTTP + RFC 6455 WebSocket
    reverse proxy to internal `ttyd` on `127.0.0.1:8098`.

Security invariants:
- Zero third-party dependencies (Python 3.11+ stdlib only).
- NEVER logs POST request bodies, passwords, usernames, TOTP secrets, or headers.
- Enforces `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and strict CSP.
- Rejects opaque `Origin: null` and `Sec-Fetch-Site: cross-site` requests on `/api/*`
  and WebSocket upgrades (`/terminal/*`, `/ws`), and requires `application/json` on POSTs.
- Preview HTML is snapshotted in memory after validation and served with an opaque `null`
  origin so it can NEVER access Home Assistant tokens, `/api/vault/*`, or `/terminal/*`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import threading
import time
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from .vault_broker import BwsError, CdpError, VaultBroker
except ImportError:
    from vault_broker import BwsError, CdpError, VaultBroker  # type: ignore[no-redef]

log = logging.getLogger("agy-telegram-bridge.ingress")

MAX_API_BODY_BYTES = 64 * 1024  # 64 KiB cap on vault API JSON bodies
MAX_PREVIEWS = 20
MAX_PREVIEW_ITEM_BYTES = 5 * 1024 * 1024  # 5 MiB per HTML preview
MAX_PREVIEW_TOTAL_BYTES = 20 * 1024 * 1024  # 20 MiB total RAM budget across all previews
DEFAULT_PREVIEW_TTL_SEC = 24 * 3600  # 24 hours
DEFAULT_PREVIEW_RECENT_SEC = 15 * 60  # 15 minutes for auto-selecting Preview tab
PREVIEW_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")

_BASE_SECURITY_HEADERS = (
    "Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n"
    "Pragma: no-cache\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "X-Content-Type-Options: nosniff\r\n"
)
_DEFAULT_CSP = (
    "default-src 'self'; script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; img-src 'self' data:; frame-src 'self'; connect-src 'self';"
)
PREVIEW_CSP = (
    "sandbox allow-scripts; default-src 'none'; "
    "script-src 'unsafe-inline' 'wasm-unsafe-eval' blob:; "
    "style-src 'unsafe-inline'; img-src data: blob:; font-src data:; "
    "media-src data: blob:; worker-src blob:; connect-src 'none'; "
    "form-action 'none'; frame-ancestors 'self'; base-uri 'none'; "
    "frame-src 'none'; object-src 'none';"
)
_SECURITY_HEADERS = f"{_BASE_SECURITY_HEADERS}Content-Security-Policy: {_DEFAULT_CSP}\r\n"


def _sanitize_preview_filename(raw: str) -> str:
    base = Path(raw or "preview.html").name
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    if not cleaned:
        cleaned = "preview.html"
    if not cleaned.lower().endswith((".html", ".htm")):
        cleaned = f"{cleaned}.html"
    return cleaned[:80]


@dataclass(frozen=True)
class PreviewEntry:
    """In-memory snapshot of a validated, secret-scanned interactive HTML preview."""

    preview_id: str
    title: str
    filename: str
    html_bytes: bytes
    created_at: float
    expires_at: float

    @property
    def size_bytes(self) -> int:
        return len(self.html_bytes)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.preview_id,
            "title": self.title,
            "filename": self.filename,
            "size_bytes": self.size_bytes,
            "created_at": self.created_at,
        }


class PreviewStore:
    """
    Bounded, TTL-expiring in-memory registry of validated interactive HTML snapshots.

    Storing immutable byte snapshots (instead of re-reading workspace files from disk)
    prevents TOCTOU symlink swaps and keeps the root Ingress process decoupled from
    non-root `agy` workspace mutations.
    """

    def __init__(
        self,
        *,
        max_items: int = MAX_PREVIEWS,
        max_item_bytes: int = MAX_PREVIEW_ITEM_BYTES,
        max_total_bytes: int = MAX_PREVIEW_TOTAL_BYTES,
        ttl_sec: float = DEFAULT_PREVIEW_TTL_SEC,
        recent_window_sec: float = DEFAULT_PREVIEW_RECENT_SEC,
    ) -> None:
        self.max_items = max(1, int(max_items))
        self.max_item_bytes = max(1024, int(max_item_bytes))
        self.max_total_bytes = max(self.max_item_bytes, int(max_total_bytes))
        self.ttl_sec = max(1.0, float(ttl_sec))
        self.recent_window_sec = max(1.0, float(recent_window_sec))
        self._lock = threading.RLock()
        self._items: OrderedDict[str, PreviewEntry] = OrderedDict()
        self._total_bytes: int = 0

    def _sweep_locked(self, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        expired = [pid for pid, ent in self._items.items() if ent.expires_at <= ts]
        for pid in expired:
            removed = self._items.pop(pid, None)
            if removed is not None:
                self._total_bytes = max(0, self._total_bytes - removed.size_bytes)

    def register(
        self,
        html_bytes: bytes,
        *,
        filename: str = "preview.html",
        title: str = "",
    ) -> PreviewEntry:
        if not isinstance(html_bytes, (bytes, bytearray)) or len(html_bytes) == 0:
            raise ValueError("Preview HTML content must be non-empty bytes.")
        raw = bytes(html_bytes)
        if len(raw) > self.max_item_bytes:
            raise ValueError(
                f"Preview HTML size ({len(raw)} bytes) exceeds {self.max_item_bytes} byte limit."
            )
        safe_filename = _sanitize_preview_filename(filename)
        clean_title = " ".join((title or "").strip().splitlines()).strip()[:120] or safe_filename
        now = time.time()

        with self._lock:
            self._sweep_locked(now)
            # Evict oldest entries until item count and total RAM budgets are satisfied
            while self._items and (
                len(self._items) >= self.max_items
                or (self._total_bytes + len(raw)) > self.max_total_bytes
            ):
                _old_id, old_ent = self._items.popitem(last=False)
                self._total_bytes = max(0, self._total_bytes - old_ent.size_bytes)

            preview_id = secrets.token_urlsafe(16)
            while preview_id in self._items or not PREVIEW_ID_RE.fullmatch(preview_id):
                preview_id = secrets.token_urlsafe(16)

            entry = PreviewEntry(
                preview_id=preview_id,
                title=clean_title,
                filename=safe_filename,
                html_bytes=raw,
                created_at=now,
                expires_at=now + self.ttl_sec,
            )
            self._items[preview_id] = entry
            self._total_bytes += entry.size_bytes
            return entry

    def get(self, preview_id: str) -> PreviewEntry | None:
        if not preview_id or not PREVIEW_ID_RE.fullmatch(preview_id):
            return None
        with self._lock:
            self._sweep_locked()
            return self._items.get(preview_id)

    def delete(self, preview_id: str) -> bool:
        if not preview_id or not PREVIEW_ID_RE.fullmatch(preview_id):
            return False
        with self._lock:
            self._sweep_locked()
            removed = self._items.pop(preview_id, None)
            if removed is None:
                return False
            self._total_bytes = max(0, self._total_bytes - removed.size_bytes)
            return True

    def list_active(self) -> list[dict[str, Any]]:
        with self._lock:
            self._sweep_locked()
            return [ent.to_public_dict() for ent in reversed(self._items.values())]

    def latest_recent(self, *, window_sec: float | None = None) -> dict[str, Any] | None:
        win = self.recent_window_sec if window_sec is None else max(0.0, float(window_sec))
        now = time.time()
        with self._lock:
            self._sweep_locked(now)
            if not self._items:
                return None
            newest = next(reversed(self._items.values()))
            if (now - newest.created_at) <= win:
                return newest.to_public_dict()
            return None

    @property
    def total_bytes(self) -> int:
        with self._lock:
            self._sweep_locked()
            return self._total_bytes


VAULT_UI_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover" />
  <title>Antigravity Bridge — Vault, Preview &amp; CLI</title>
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
    .shell { display: flex; flex-direction: column; height: 100%; width: 100%; position: relative; }
    .topbar {
      display: flex; align-items: center; gap: 6px;
      padding: 8px 10px; background: var(--card); border-bottom: 1px solid var(--border);
      flex: 0 0 auto; flex-wrap: nowrap; overflow-x: auto;
    }
    .brand { font-weight: 600; font-size: 14px; margin-right: auto; white-space: nowrap; }
    .tab-btn {
      appearance: none; border: 1px solid var(--border); background: transparent;
      color: var(--muted); padding: 7px 10px; border-radius: 8px;
      font-size: 13px; font-weight: 600; cursor: pointer; display: inline-flex;
      align-items: center; gap: 5px; white-space: nowrap; transition: background 0.15s, color 0.15s;
    }
    .tab-btn.active { background: var(--accent); color: #fff; border-color: var(--accent); }
    .badge {
      background: var(--warn); color: #111; border-radius: 999px;
      font-size: 11px; font-weight: 700; padding: 1px 6px; display: none;
    }
    .badge.show { display: inline-block; }
    .badge-info { background: var(--accent); color: #fff; }
    .pane { flex: 1 1 auto; display: none; width: 100%; height: 100%; min-height: 0; }
    .pane.active { display: flex; flex-direction: column; }
    #terminal-frame { border: 0; width: 100%; height: 100%; flex: 1 1 auto; background: #000; }
    .preview-bar {
      display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
      padding: 8px 10px; background: var(--card-2); border-bottom: 1px solid var(--border);
      flex: 0 0 auto;
    }
    .preview-bar select { flex: 1 1 180px; min-width: 140px; padding: 7px 10px; font-size: 13px; }
    .preview-bar a.btn { text-decoration: none; display: inline-flex; align-items: center; }
    #preview-frame { border: 0; width: 100%; height: 100%; flex: 1 1 auto; background: #0b1016; display: none; }
    .preview-empty {
      flex: 1 1 auto; display: flex; align-items: center; justify-content: center;
      padding: 24px; text-align: center; color: var(--muted); font-size: 14px; line-height: 1.5;
    }
    .shell.preview-full .topbar,
    .shell.preview-full .preview-bar { display: none; }
    #btn-exit-full {
      display: none; position: fixed; top: 10px; right: 10px; z-index: 9999;
      background: rgba(15, 20, 25, 0.85); color: #fff; border: 1px solid var(--border);
      border-radius: 999px; padding: 6px 12px; font-size: 12px; font-weight: 600; cursor: pointer;
    }
    .shell.preview-full #btn-exit-full { display: inline-flex; align-items: center; gap: 4px; }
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
    .chip-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; align-items: center; }
    .chip-label { font-size: 11px; color: var(--muted); }
    .chip {
      appearance: none; border: 1px solid var(--border); background: var(--card-2);
      color: var(--text); padding: 3px 8px; border-radius: 999px;
      font-size: 11px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      cursor: pointer; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    }
    .chip:hover { border-color: var(--accent); color: #fff; }
    .pill-warn {
      border-color: rgba(245, 158, 11, 0.55); color: #fde68a;
      background: rgba(245, 158, 11, 0.14); font-size: 11px; padding: 2px 7px;
    }
    .dom-edit-box {
      margin-top: 8px; padding: 8px 10px; border-radius: 8px;
      background: var(--card-2); border: 1px solid var(--border);
    }
    .dom-edit-row { display: flex; gap: 6px; align-items: center; }
    .dom-edit-row input { flex: 1 1 auto; padding: 7px 9px; font-size: 13px; }
    .csv-controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 10px; }
    .csv-controls input[type="text"] { flex: 1 1 180px; padding: 7px 10px; font-size: 13px; }
    .csv-file-input {
      width: 100%; padding: 8px; border-radius: 8px; border: 1px dashed var(--border);
      background: var(--bg); color: var(--muted); font-size: 13px; margin-top: 8px;
    }
    .csv-list {
      margin-top: 10px; max-height: 320px; overflow-y: auto;
      border: 1px solid var(--border); border-radius: 8px; background: var(--bg);
    }
    .csv-row {
      display: grid; grid-template-columns: auto 1fr; gap: 8px; align-items: start;
      padding: 8px 10px; border-top: 1px solid var(--border); font-size: 12px;
    }
    .csv-row:first-child { border-top: 0; }
    .csv-row input[type="checkbox"] { margin-top: 3px; width: auto; accent-color: var(--accent); }
    .csv-fields { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-top: 5px; }
    .csv-fields input { padding: 5px 7px; font-size: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    @media (max-width: 560px) { .csv-fields { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <div id="app-shell" class="shell">
    <button id="btn-exit-full" type="button">✕ Exit Full View</button>
    <header class="topbar">
      <div class="brand">Antigravity Bridge</div>
      <button id="tab-vault" class="tab-btn" type="button">
        <span>🔐 Vault</span><span id="pending-badge" class="badge">0</span>
      </button>
      <button id="tab-preview" class="tab-btn" type="button">
        <span>✨ Preview</span><span id="preview-badge" class="badge badge-info">0</span>
      </button>
      <button id="tab-term" class="tab-btn" type="button">💻 Terminal</button>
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
            <form id="vault-form">
              <input type="hidden" id="f-req-id" value="" />
              <label for="f-label">Service Name / Label</label>
              <input id="f-label" type="text" placeholder="e.g. Utility Portal or Media Indexer" autocomplete="off" autocorrect="off" spellcheck="false" required />

              <label for="f-key">Secret Key (auto-prefixed with login/)</label>
              <input id="f-key" type="text" placeholder="e.g. login/utility-portal" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" required />

              <label for="f-domains">Allowed Browser Domain(s) — Domain &amp; Port Pinning</label>
              <input id="f-domains" type="text" placeholder="e.g. portal.example.com or 192.168.1.50:9696" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" required />
              <div id="open-tab-chips" class="chip-row" style="display:none;"></div>
              <div id="domains-port-hint" class="msg warn" style="margin-top:6px;"></div>
              <div class="hint">
                Required: Chromium blind auto-fill (<code>vault-fill</code>) ONLY injects this login on these domains/subdomains, and enforces exact <code>:port</code> whenever <code>host:port</code> is set (recommended for local IP / self-hosted services).
              </div>

              <label for="f-user">Username / Email</label>
              <input id="f-user" name="username" type="text" placeholder="user@example.com" autocomplete="username" autocorrect="off" autocapitalize="off" spellcheck="false" required />

              <label for="f-pass">Password</label>
              <div class="pw-row">
                <input id="f-pass" name="password" type="password" placeholder="Enter or pick from Chrome Password Manager" autocomplete="current-password" autocorrect="off" autocapitalize="off" spellcheck="false" required />
                <button id="btn-toggle-pw" class="btn" type="button" title="Show/Hide">Show</button>
                <button id="btn-gen-pw" class="btn" type="button" title="Generate strong password">Generate</button>
              </div>
              <div class="hint">
                Tip: On Chrome / mobile keyboards, tap the key icon to autofill a saved Chrome Secure Password directly, or click <strong>Generate</strong> for a new one.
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

          <div class="card">
            <details id="csv-import-card">
              <summary style="margin-top:0; font-size:14px; font-weight:600; color:var(--text);">📥 Import Selected Logins from Chrome Password CSV</summary>
              <div class="hint" style="margin-top:8px;">
                Export from Chrome (<code>chrome://password-manager/settings</code> → Export passwords), select the CSV here, and check <strong>only</strong> the sites you want your bot to access.
                Parsed 100% locally in your browser (never uploaded as a file or logged), preserves exact <code>host:port</code> pinning, and wipes passwords from browser memory immediately after import. Delete the exported CSV from your device once done.
              </div>
              <input id="csv-file" class="csv-file-input" type="file" accept=".csv,text/csv" />
              <div id="csv-panel" style="display:none;">
                <div class="csv-controls">
                  <input id="csv-search" type="text" placeholder="Filter by site, domain, or username…" autocomplete="off" />
                  <button id="btn-csv-sel-vis" class="btn btn-sm" type="button">Select Visible</button>
                  <button id="btn-csv-sel-none" class="btn btn-sm" type="button">Clear Selection</button>
                  <button id="btn-csv-wipe" class="btn btn-sm btn-danger" type="button">Wipe CSV</button>
                </div>
                <div id="csv-summary" class="hint" style="margin-top:6px;"></div>
                <div id="csv-list" class="csv-list"></div>
                <div class="actions">
                  <button id="btn-csv-import" class="btn btn-primary" type="button" disabled>🔐 Import Selected (0) to Bitwarden</button>
                </div>
              </div>
              <div id="csv-msg" class="msg"></div>
            </details>
          </div>
        </div>
      </div>
    </section>

    <section id="pane-preview" class="pane">
      <div class="preview-bar">
        <select id="preview-select" aria-label="Select interactive preview"></select>
        <button id="btn-preview-refresh" class="btn btn-sm" type="button">Refresh</button>
        <button id="btn-preview-full" class="btn btn-sm" type="button">⤢ Full View</button>
        <a id="btn-preview-dl" class="btn btn-sm" href="#" style="display:none;">⬇ .html</a>
      </div>
      <div id="preview-empty" class="preview-empty">
        No interactive previews yet.<br />Ask your Telegram bot to create a 3D guide or HTML visualization — it will appear here automatically.
      </div>
      <iframe id="preview-frame" sandbox="allow-scripts" referrerpolicy="no-referrer" title="Sandboxed Interactive Preview"></iframe>
    </section>

    <section id="pane-term" class="pane">
      <iframe id="terminal-frame" title="Antigravity CLI Terminal"></iframe>
    </section>
  </div>

  <script>
    (function () {
      const appShell = document.getElementById("app-shell");
      const tabVault = document.getElementById("tab-vault");
      const tabPreview = document.getElementById("tab-preview");
      const tabTerm = document.getElementById("tab-term");
      const paneVault = document.getElementById("pane-vault");
      const panePreview = document.getElementById("pane-preview");
      const paneTerm = document.getElementById("pane-term");
      const termFrame = document.getElementById("terminal-frame");
      const badge = document.getElementById("pending-badge");
      const previewBadge = document.getElementById("preview-badge");
      const previewSelect = document.getElementById("preview-select");
      const previewFrame = document.getElementById("preview-frame");
      const previewEmpty = document.getElementById("preview-empty");
      const btnPreviewDl = document.getElementById("btn-preview-dl");
      const btnPreviewFull = document.getElementById("btn-preview-full");
      const btnExitFull = document.getElementById("btn-exit-full");
      let termLoaded = false;
      let latestPreviews = [];
      let loadedPreviewId = "";

      function setPreviewFull(on) {
        appShell.classList.toggle("preview-full", Boolean(on));
      }

      function renderPreviewList(items) {
        latestPreviews = Array.isArray(items) ? items : [];
        previewBadge.textContent = String(latestPreviews.length);
        previewBadge.classList.toggle("show", latestPreviews.length > 0);
        const prevSelected = previewSelect.value;
        previewSelect.innerHTML = "";
        if (latestPreviews.length === 0) {
          const opt = document.createElement("option");
          opt.value = "";
          opt.textContent = "No previews available";
          previewSelect.appendChild(opt);
          previewFrame.style.display = "none";
          previewFrame.removeAttribute("src");
          previewEmpty.style.display = "flex";
          btnPreviewDl.style.display = "none";
          btnPreviewFull.disabled = true;
          loadedPreviewId = "";
          setPreviewFull(false);
          return;
        }
        latestPreviews.forEach((p) => {
          const opt = document.createElement("option");
          opt.value = String(p.id || "");
          const sizeKb = Math.max(1, Math.round((Number(p.size_bytes) || 0) / 1024));
          opt.textContent = String(p.title || p.filename || "Preview") + " (" + sizeKb + " KB)";
          previewSelect.appendChild(opt);
        });
        btnPreviewFull.disabled = false;
        const nextId = (prevSelected && latestPreviews.some((p) => p.id === prevSelected))
          ? prevSelected
          : String(latestPreviews[0].id || "");
        previewSelect.value = nextId;
        if (panePreview.classList.contains("active")) {
          loadSelectedPreview(false);
        }
      }

      function loadSelectedPreview(forceReload) {
        const pid = String(previewSelect.value || "");
        const match = latestPreviews.find((p) => p.id === pid);
        if (!match) {
          previewFrame.style.display = "none";
          previewEmpty.style.display = "flex";
          btnPreviewDl.style.display = "none";
          return;
        }
        const safeUrl = "./preview/" + encodeURIComponent(match.id);
        previewEmpty.style.display = "none";
        previewFrame.style.display = "block";
        btnPreviewDl.href = safeUrl + "?download=1";
        btnPreviewDl.setAttribute("download", String(match.filename || "preview.html"));
        btnPreviewDl.style.display = "inline-flex";
        if (forceReload || loadedPreviewId !== match.id) {
          previewFrame.src = safeUrl;
          loadedPreviewId = match.id;
        }
      }

      async function refreshPreviewsOnly() {
        try {
          const r = await fetch("./api/preview/list", { cache: "no-store", credentials: "same-origin" });
          const d = await r.json();
          if (d && d.ok) {
            renderPreviewList(d.previews);
            loadSelectedPreview(true);
          }
        } catch (_err) {}
      }

      function selectTab(which) {
        const isVault = which === "vault";
        const isPreview = which === "preview";
        const isTerm = which === "term";
        tabVault.classList.toggle("active", isVault);
        tabPreview.classList.toggle("active", isPreview);
        tabTerm.classList.toggle("active", isTerm);
        paneVault.classList.toggle("active", isVault);
        panePreview.classList.toggle("active", isPreview);
        paneTerm.classList.toggle("active", isTerm);
        if (!isPreview) setPreviewFull(false);
        if (isPreview) loadSelectedPreview(false);
        if (isTerm && !termLoaded) {
          termFrame.src = "./terminal/";
          termLoaded = true;
        }
      }
      tabVault.addEventListener("click", () => selectTab("vault"));
      tabPreview.addEventListener("click", () => selectTab("preview"));
      tabTerm.addEventListener("click", () => selectTab("term"));
      previewSelect.addEventListener("change", () => loadSelectedPreview(true));
      document.getElementById("btn-preview-refresh").addEventListener("click", () => refreshPreviewsOnly());
      btnPreviewFull.addEventListener("click", () => setPreviewFull(true));
      btnExitFull.addEventListener("click", () => setPreviewFull(false));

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

      const openTabChips = document.getElementById("open-tab-chips");
      const domainsPortHint = document.getElementById("domains-port-hint");
      const csvFile = document.getElementById("csv-file");
      const csvPanel = document.getElementById("csv-panel");
      const csvSearch = document.getElementById("csv-search");
      const csvSummary = document.getElementById("csv-summary");
      const csvList = document.getElementById("csv-list");
      const csvMsg = document.getElementById("csv-msg");
      const btnCsvImport = document.getElementById("btn-csv-import");
      let bwsConfigured = false;
      let csvRows = [];

      const IPV4_RE = /^(?:\\d{1,3}\\.){3}\\d{1,3}$/;

      function isBareIpv4(tok) {
        if (!IPV4_RE.test(tok)) return false;
        return tok.split(".").every((o) => Number(o) >= 0 && Number(o) <= 255);
      }

      function originToDomainEntry(rawUrl) {
        try {
          const u = new URL(String(rawUrl || "").trim());
          if (u.protocol !== "http:" && u.protocol !== "https:") return "";
          const host = (u.hostname || "").toLowerCase().replace(/\\.+$/, "");
          if (!host) return "";
          const port = u.port || "";
          const isDefault = !port || (u.protocol === "https:" && port === "443") || (u.protocol === "http:" && port === "80");
          return isDefault ? host : (host + ":" + port);
        } catch (_e) {
          return "";
        }
      }

      function applyDomainChip(inputEl, entry) {
        if (!entry) return;
        const cur = inputEl.value.split(/[,\\s;]+/).map((s) => s.trim()).filter(Boolean);
        const entryLow = entry.toLowerCase();
        if (cur.some((c) => c.toLowerCase() === entryLow)) return;
        const hostOnly = entryLow.includes(":") ? entryLow.split(":")[0] : "";
        let replaced = false;
        const next = cur.map((c) => {
          if (hostOnly && c.toLowerCase() === hostOnly) {
            replaced = true;
            return entry;
          }
          return c;
        });
        if (!replaced) next.push(entry);
        inputEl.value = next.join(", ");
        inputEl.dispatchEvent(new Event("input"));
      }

      function updateBareIpHint() {
        const toks = fDomains.value.split(/[,\\s;]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
        const bareIps = toks.filter((t) => isBareIpv4(t));
        if (bareIps.length === 0) {
          domainsPortHint.className = "msg warn";
          domainsPortHint.style.display = "none";
          domainsPortHint.textContent = "";
          return;
        }
        const matchingTab = latestCdpTabs
          .map((t) => originToDomainEntry(t.origin))
          .find((e) => e.includes(":") && bareIps.includes(e.split(":")[0]));
        domainsPortHint.className = "msg warn";
        domainsPortHint.style.display = "block";
        domainsPortHint.textContent = matchingTab
          ? ("Local IP without :port detected — click '" + matchingTab + "' above to isolate this login to that exact port.")
          : ("Local IP without :port detected (" + bareIps[0] + ") — add :port (e.g. " + bareIps[0] + ":9696) to isolate it from other services on the same host.");
      }
      fDomains.addEventListener("input", updateBareIpHint);

      function renderOpenTabChips() {
        const seen = new Set();
        const entries = [];
        latestCdpTabs.forEach((t) => {
          const dom = originToDomainEntry(t.origin);
          if (dom && !seen.has(dom)) {
            seen.add(dom);
            entries.push({ dom, title: String(t.title || "") });
          }
        });
        openTabChips.innerHTML = "";
        if (entries.length === 0) {
          openTabChips.style.display = "none";
          return;
        }
        openTabChips.style.display = "flex";
        const lbl = document.createElement("span");
        lbl.className = "chip-label";
        lbl.textContent = "Open Chromium tabs:";
        openTabChips.appendChild(lbl);
        entries.forEach((e) => {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "chip";
          const shortTitle = e.title && !e.title.includes(e.dom) ? (" · " + e.title.slice(0, 22)) : "";
          btn.textContent = "+ " + e.dom + shortTitle;
          btn.title = "Pin " + e.dom;
          btn.onclick = () => applyDomainChip(fDomains, e.dom);
          openTabChips.appendChild(btn);
        });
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
        updateBareIpHint();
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

      function tabMatchesDomainEntry(originUrl, domEntry) {
        try {
          const u = new URL(String(originUrl || ""));
          if (u.protocol !== "http:" && u.protocol !== "https:") return 0;
          const host = (u.hostname || "").toLowerCase().replace(/\\.+$/, "");
          const port = u.port || (u.protocol === "https:" ? "443" : "80");
          const raw = String(domEntry || "").trim().toLowerCase().replace(/\\.+$/, "");
          if (!raw || raw.includes("*")) return 0;
          let dHost = raw;
          let dPort = "";
          if (raw.includes(":")) {
            const idx = raw.lastIndexOf(":");
            dHost = raw.slice(0, idx).replace(/\\.+$/, "");
            dPort = raw.slice(idx + 1);
          }
          if (dPort && port !== dPort) return 0;
          const exactHost = host === dHost;
          const isIpOrLocal = isBareIpv4(dHost) || dHost === "localhost";
          const subMatch = !isIpOrLocal && host.endsWith("." + dHost);
          if (!exactHost && !subMatch) return 0;
          // Rank exact host:port matches highest
          if (exactHost && dPort) return 3;
          if (exactHost) return 2;
          return 1;
        } catch (_e) {
          return 0;
        }
      }

      function selectMatchingTabForDomains(domains) {
        if (!Array.isArray(domains) || domains.length === 0) return;
        let bestId = "";
        let bestScore = 0;
        for (const t of latestCdpTabs) {
          for (const d of domains) {
            const score = tabMatchesDomainEntry(t.origin, d);
            if (score > bestScore) {
              bestScore = score;
              bestId = t.id;
            }
          }
        }
        if (bestId) otpTab.value = bestId;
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
        // Clear credential inputs so browser never carries over an unrelated autofill
        fUser.value = "";
        fPass.value = "";
        fTotp.value = "";
        fPin.value = "";
        formTitle.textContent = "Fulfill Request: " + (req.label || req.key || "New Login");
        updateBareIpHint();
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
          bwsConfigured = bwsOk;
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
          updateCsvImportButton();

          // Populate Chromium CDP tabs for one-time blind OTP/PIN injection + host:port chips
          latestCdpTabs = Array.isArray(data.cdp_tabs) ? data.cdp_tabs : [];
          renderOpenTabChips();
          updateBareIpHint();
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
              const wrapper = document.createElement("div");
              wrapper.style.borderTop = sList.children.length ? "1px solid var(--border)" : "0";
              wrapper.style.padding = "9px 0";

              const row = document.createElement("div");
              row.className = "secret-row";
              row.style.borderTop = "0";
              row.style.padding = "0";
              const hasBareIp = Array.isArray(it.domains) && it.domains.some((d) => isBareIpv4(String(d || "").trim()));
              const info = document.createElement("div");
              info.innerHTML =
                '<div class="secret-key">' + esc(it.key) +
                (it.has_totp ? ' <span class="pill">2FA</span>' : '') +
                (it.has_pin ? ' <span class="pill">PIN</span>' : '') +
                (hasBareIp ? ' <span class="pill pill-warn" title="Local IP pinned without :port — click Domains to restrict to a specific port">no :port</span>' : '') +
                '</div>' +
                '<div class="secret-doms">' + esc(it.label) + (it.domains && it.domains.length ? " · " + esc(it.domains.join(", ")) : " · (no domains pinned)") + '</div>';
              const acts = document.createElement("div");
              acts.style.display = "flex";
              acts.style.gap = "6px";
              acts.style.flexWrap = "wrap";

              const domEditBox = document.createElement("div");
              domEditBox.className = "dom-edit-box";
              domEditBox.style.display = "none";

              const domBtn = document.createElement("button");
              domBtn.type = "button";
              domBtn.className = "btn btn-sm";
              domBtn.textContent = "Domains";
              domBtn.title = "Update pinned domains / :port without re-entering password";
              domBtn.onclick = () => {
                const open = domEditBox.style.display === "block";
                domEditBox.style.display = open ? "none" : "block";
                if (!open) {
                  domEditBox.innerHTML = "";
                  const editRow = document.createElement("div");
                  editRow.className = "dom-edit-row";
                  const inp = document.createElement("input");
                  inp.type = "text";
                  inp.value = (it.domains || []).join(", ");
                  inp.placeholder = "e.g. 192.168.1.50:9696";
                  inp.autocomplete = "off";
                  const saveDomBtn = document.createElement("button");
                  saveDomBtn.type = "button";
                  saveDomBtn.className = "btn btn-sm btn-primary";
                  saveDomBtn.textContent = "Save Domains";
                  const cancelDomBtn = document.createElement("button");
                  cancelDomBtn.type = "button";
                  cancelDomBtn.className = "btn btn-sm";
                  cancelDomBtn.textContent = "Cancel";
                  cancelDomBtn.onclick = () => { domEditBox.style.display = "none"; };
                  saveDomBtn.onclick = async () => {
                    saveDomBtn.disabled = true;
                    try {
                      const ur = await fetch("./api/vault/update-domains", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ id: it.id, domains: inp.value.trim() }),
                        credentials: "same-origin",
                      });
                      const uj = await ur.json();
                      if (ur.ok && uj.ok) {
                        domEditBox.style.display = "none";
                        showMsg("ok", "Updated pinned domains for " + uj.key + " → " + (uj.domains || []).join(", ") + " (password untouched).");
                        await refreshStatus(false);
                      } else {
                        showMsg("err", uj.error || "Failed updating domains.");
                      }
                    } catch (err) {
                      showMsg("err", "Network error updating domains: " + err);
                    } finally {
                      saveDomBtn.disabled = false;
                    }
                  };
                  editRow.appendChild(inp);
                  editRow.appendChild(saveDomBtn);
                  editRow.appendChild(cancelDomBtn);
                  domEditBox.appendChild(editRow);

                  // Offer quick-pick chips from open Chromium tabs
                  const seenTabDoms = new Set();
                  const chipWrap = document.createElement("div");
                  chipWrap.className = "chip-row";
                  latestCdpTabs.forEach((t) => {
                    const dom = originToDomainEntry(t.origin);
                    if (!dom || seenTabDoms.has(dom)) return;
                    seenTabDoms.add(dom);
                    const c = document.createElement("button");
                    c.type = "button";
                    c.className = "chip";
                    c.textContent = "+ " + dom;
                    c.onclick = () => applyDomainChip(inp, dom);
                    chipWrap.appendChild(c);
                  });
                  if (chipWrap.children.length > 0) {
                    domEditBox.appendChild(chipWrap);
                  }
                  inp.focus();
                }
              };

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
                fUser.value = "";
                fPass.value = "";
                fTotp.value = "";
                fPin.value = "";
                formTitle.textContent = "Update: " + it.key;
                updateBareIpHint();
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
              acts.appendChild(domBtn);
              acts.appendChild(updBtn);
              acts.appendChild(delBtn);
              row.appendChild(info);
              row.appendChild(acts);
              wrapper.appendChild(row);
              wrapper.appendChild(domEditBox);
              sList.appendChild(wrapper);
            });
          }

          const previews = Array.isArray(data.previews) ? data.previews : [];
          renderPreviewList(previews);

          if (initial) {
            // Auto-open priority: pending Vault/OTP request > recent interactive Preview > Vault/Terminal
            if (pending.length > 0) {
              selectTab("vault");
            } else if (data.latest_preview_recent && previews.length > 0) {
              selectTab("preview");
            } else {
              selectTab(bwsOk || cdpOk ? "vault" : "term");
            }
          }
        } catch (err) {
          if (initial) selectTab("vault");
          showMsg("err", "Unable to reach Vault API: " + err);
        }
      }

      // ---- Selective Chrome Password CSV Import (100% client-side, zero persistence) ----
      function showCsvMsg(kind, text) {
        csvMsg.className = "msg " + kind;
        csvMsg.textContent = text;
      }

      function wipeCsvMemory() {
        csvRows.forEach((r) => { r.password = ""; r.username = ""; });
        csvRows = [];
        csvFile.value = "";
        csvSearch.value = "";
        csvList.innerHTML = "";
        csvSummary.textContent = "";
        csvPanel.style.display = "none";
        updateCsvImportButton();
      }
      window.addEventListener("pagehide", wipeCsvMemory);

      function parseCsvRfc4180(text) {
        const clean = String(text || "").replace(/^\\uFEFF/, "");
        const rows = [];
        let row = [];
        let field = "";
        let inQuotes = false;
        for (let i = 0; i < clean.length; i++) {
          const ch = clean[i];
          if (inQuotes) {
            if (ch === '"') {
              if (clean[i + 1] === '"') {
                field += '"';
                i++;
              } else {
                inQuotes = false;
              }
            } else {
              field += ch;
            }
          } else {
            if (ch === '"') {
              inQuotes = true;
            } else if (ch === ",") {
              row.push(field);
              field = "";
            } else if (ch === "\\r") {
              if (clean[i + 1] === "\\n") i++;
              row.push(field);
              rows.push(row);
              row = [];
              field = "";
            } else if (ch === "\\n") {
              row.push(field);
              rows.push(row);
              row = [];
              field = "";
            } else {
              field += ch;
            }
          }
        }
        if (field.length > 0 || row.length > 0) {
          row.push(field);
          rows.push(row);
        }
        return rows;
      }

      function parseChromeCsvText(text) {
        const table = parseCsvRfc4180(text);
        if (table.length < 2) return { rows: [], skipped: 0, error: "CSV file has no credential rows." };
        const hdr = table[0].map((h) => h.trim().toLowerCase());
        const findCol = (names) => {
          for (const n of names) {
            const idx = hdr.indexOf(n);
            if (idx !== -1) return idx;
          }
          return -1;
        };
        const iName = findCol(["name", "title", "service"]);
        const iUrl = findCol(["url", "origin", "login_uri", "website"]);
        const iUser = findCol(["username", "login_username", "email", "user"]);
        const iPass = findCol(["password", "login_password"]);
        if (iUrl === -1 || iUser === -1 || iPass === -1) {
          return { rows: [], skipped: 0, error: "Unrecognized CSV header — expected Chrome columns: name, url, username, password." };
        }
        const usedKeys = new Set();
        const out = [];
        let skipped = 0;
        const limit = Math.min(table.length, 2001);
        for (let r = 1; r < limit; r++) {
          const cols = table[r];
          if (!cols || cols.length < 2) continue;
          const urlRaw = String(cols[iUrl] || "").trim();
          const username = String(cols[iUser] || "").trim();
          const password = String(cols[iPass] || "");
          const dom = originToDomainEntry(urlRaw);
          if (!dom || !username || !password) {
            skipped++;
            continue;
          }
          const rawLabel = (iName !== -1 ? String(cols[iName] || "").trim() : "") || dom;
          let baseKey = slugify(rawLabel !== dom ? rawLabel : dom.replace(/:/g, "-"));
          if (baseKey === "login/") baseKey = slugify(dom.replace(/:/g, "-"));
          let finalKey = baseKey;
          if (usedKeys.has(finalKey)) {
            const userSlug = username.split("@")[0].toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 16);
            if (userSlug && !usedKeys.has(baseKey + "-" + userSlug)) {
              finalKey = baseKey + "-" + userSlug;
            } else {
              let n = 2;
              while (usedKeys.has(baseKey + "-" + n)) n++;
              finalKey = baseKey + "-" + n;
            }
          }
          usedKeys.add(finalKey);
          out.push({
            id: out.length,
            selected: false,
            label: rawLabel.slice(0, 120),
            key: finalKey,
            domains: dom,
            username,
            password,
          });
        }
        return { rows: out, skipped, error: "" };
      }

      function updateCsvImportButton() {
        const count = csvRows.filter((r) => r.selected).length;
        btnCsvImport.textContent = "🔐 Import Selected (" + count + ") to Bitwarden";
        btnCsvImport.disabled = !bwsConfigured || count === 0;
      }

      function getFilteredCsvRows() {
        const q = (csvSearch.value || "").trim().toLowerCase();
        if (!q) return csvRows;
        return csvRows.filter((r) =>
          r.label.toLowerCase().includes(q) ||
          r.domains.toLowerCase().includes(q) ||
          r.key.toLowerCase().includes(q) ||
          r.username.toLowerCase().includes(q)
        );
      }

      function renderCsvRows() {
        const visible = getFilteredCsvRows();
        csvList.innerHTML = "";
        if (visible.length === 0) {
          const empty = document.createElement("div");
          empty.className = "hint";
          empty.style.padding = "12px";
          empty.textContent = "No matching entries.";
          csvList.appendChild(empty);
          updateCsvImportButton();
          return;
        }
        visible.forEach((r) => {
          const row = document.createElement("div");
          row.className = "csv-row";
          const cb = document.createElement("input");
          cb.type = "checkbox";
          cb.checked = r.selected;
          cb.onchange = () => {
            r.selected = cb.checked;
            updateCsvImportButton();
          };
          const body = document.createElement("div");
          const top = document.createElement("div");
          top.innerHTML = "<strong>" + esc(r.label) + "</strong> · " + esc(r.username) + " · <code>••••••••</code>";
          const fields = document.createElement("div");
          fields.className = "csv-fields";
          const keyInp = document.createElement("input");
          keyInp.type = "text";
          keyInp.value = r.key;
          keyInp.placeholder = "login/slug";
          keyInp.title = "Bitwarden Secret Key";
          keyInp.oninput = () => { r.key = keyInp.value.trim(); };
          const domInp = document.createElement("input");
          domInp.type = "text";
          domInp.value = r.domains;
          domInp.placeholder = "domain or host:port";
          domInp.title = "Pinned Allowed Domain(s)";
          domInp.oninput = () => { r.domains = domInp.value.trim(); };
          fields.appendChild(keyInp);
          fields.appendChild(domInp);
          body.appendChild(top);
          body.appendChild(fields);
          row.appendChild(cb);
          row.appendChild(body);
          csvList.appendChild(row);
        });
        updateCsvImportButton();
      }

      csvFile.addEventListener("change", async () => {
        csvMsg.className = "msg";
        const file = csvFile.files && csvFile.files[0];
        if (!file) {
          wipeCsvMemory();
          return;
        }
        if (file.size > 2 * 1024 * 1024) {
          wipeCsvMemory();
          showCsvMsg("err", "CSV file exceeds 2 MiB safety limit.");
          return;
        }
        try {
          const text = await file.text();
          const parsed = parseChromeCsvText(text);
          if (parsed.error) {
            wipeCsvMemory();
            showCsvMsg("err", parsed.error);
            return;
          }
          csvRows = parsed.rows;
          if (csvRows.length === 0) {
            wipeCsvMemory();
            showCsvMsg("warn", "No HTTP/HTTPS website logins found in CSV.");
            return;
          }
          csvPanel.style.display = "block";
          csvSummary.textContent =
            "Loaded " + csvRows.length + " website login(s) in browser memory" +
            (parsed.skipped ? (" (" + parsed.skipped + " non-HTTP/incomplete row(s) skipped)") : "") +
            ". Check only the ones you want to import.";
          renderCsvRows();
        } catch (err) {
          wipeCsvMemory();
          showCsvMsg("err", "Failed reading CSV file: " + err);
        }
      });

      csvSearch.addEventListener("input", renderCsvRows);
      document.getElementById("btn-csv-sel-vis").addEventListener("click", () => {
        getFilteredCsvRows().forEach((r) => { r.selected = true; });
        renderCsvRows();
      });
      document.getElementById("btn-csv-sel-none").addEventListener("click", () => {
        csvRows.forEach((r) => { r.selected = false; });
        renderCsvRows();
      });
      document.getElementById("btn-csv-wipe").addEventListener("click", () => {
        wipeCsvMemory();
        showCsvMsg("ok", "Cleared CSV entries from browser memory.");
      });

      btnCsvImport.addEventListener("click", async () => {
        const chosen = csvRows.filter((r) => r.selected);
        if (chosen.length === 0) return;
        btnCsvImport.disabled = true;
        let okCount = 0;
        const failed = [];
        try {
          for (let i = 0; i < chosen.length; i++) {
            const item = chosen[i];
            showCsvMsg("ok", "Importing " + (i + 1) + "/" + chosen.length + " (" + item.key + ") straight to Bitwarden…");
            const payload = {
              request_id: "",
              label: item.label,
              key: item.key,
              domains: item.domains,
              username: item.username,
              password: item.password,
              totp_secret: "",
              pin: "",
              silent: true,
            };
            try {
              const resp = await fetch("./api/vault/save", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload),
                credentials: "same-origin",
              });
              payload.password = "";
              const dj = await resp.json();
              if (resp.ok && dj.ok) {
                okCount++;
              } else {
                failed.push(item.key + ": " + (dj.error || "failed"));
              }
            } catch (err) {
              payload.password = "";
              failed.push(item.key + ": " + err);
            }
          }
        } finally {
          wipeCsvMemory();
        }
        await refreshStatus(false);
        if (failed.length === 0) {
          showCsvMsg("ok", "Imported " + okCount + " login(s) straight to Bitwarden and wiped CSV from memory. Remember to delete the exported .csv file from your device.");
        } else {
          showCsvMsg("warn", "Imported " + okCount + " login(s); " + failed.length + " failed (" + failed.slice(0, 3).join("; ") + "). CSV wiped from memory.");
        }
      });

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

    - `/` & `/vault` -> 3-tab Vault + Preview + Terminal shell HTML
    - `/preview/<id>` -> strictly sandboxed HTML preview snapshot (`?download=1` attachment)
    - `/api/preview/list` -> non-sensitive preview metadata + recency flag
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
        previews: PreviewStore | None = None,
    ) -> None:
        self.broker = broker
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self.ttyd_host = ttyd_host
        self.ttyd_port = int(ttyd_port)
        self.previews: PreviewStore = previews if previews is not None else PreviewStore()
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        if self._server is not None:
            return
        self._server = await asyncio.start_server(
            self._handle_conn, self.listen_host, self.listen_port
        )
        log.info(
            "[ingress] Vault + Preview + Terminal Ingress router listening on %s:%d (ttyd upstream %s:%d)",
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
    def _forbidden_origin_reason(headers: dict[str, str]) -> str | None:
        """Reject opaque sandboxed `Origin: null` and `Sec-Fetch-Site: cross-site` requests."""
        origin = headers.get("origin", "").strip().lower()
        if origin == "null":
            return "Opaque null origin forbidden."
        fetch_site = headers.get("sec-fetch-site", "").strip().lower()
        if fetch_site == "cross-site":
            return "Cross-site request forbidden."
        return None

    @staticmethod
    async def _send_response(
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes,
        content_type: str,
        extra_headers: str = "",
        *,
        csp_override: str | None = None,
    ) -> None:
        csp_val = _DEFAULT_CSP if csp_override is None else csp_override
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n"
            f"{_BASE_SECURITY_HEADERS}"
            f"Content-Security-Policy: {csp_val}\r\n"
            f"{extra_headers}"
            "\r\n"
        ).encode("utf-8")
        writer.write(head + body)
        await writer.drain()

    async def _send_json(
        self, writer: asyncio.StreamWriter, status: int, data: dict[str, Any]
    ) -> None:
        reason = {
            200: "OK",
            400: "Bad Request",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
            413: "Payload Too Large",
            415: "Unsupported Media Type",
            500: "Internal Server Error",
        }.get(status, "OK")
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
        is_upgrade = any(
            k.lower() == "upgrade" and "websocket" in v.lower()
            for k, v in raw_headers
        )
        if is_upgrade:
            headers_map = {k.strip().lower(): v.strip() for k, v in raw_headers}
            forbid_err = self._forbidden_origin_reason(headers_map)
            if forbid_err:
                await self._send_response(
                    client_writer,
                    403,
                    "Forbidden",
                    forbid_err.encode("utf-8"),
                    "text/plain; charset=utf-8",
                )
                return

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

    async def _handle_preview(
        self,
        method: str,
        path: str,
        query: str,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Serve a validated HTML preview snapshot with strict sandboxed opaque-origin CSP."""
        if method not in ("GET", "HEAD"):
            await self._send_response(
                writer,
                405,
                "Method Not Allowed",
                b"Method not allowed.",
                "text/plain; charset=utf-8",
                csp_override=PREVIEW_CSP,
            )
            return

        pid = path[len("/preview/") :] if path.startswith("/preview/") else ""
        if not pid or "/" in pid or not PREVIEW_ID_RE.fullmatch(pid):
            await self._send_response(
                writer,
                404,
                "Not Found",
                b"Preview not found.",
                "text/plain; charset=utf-8",
                csp_override=PREVIEW_CSP,
            )
            return

        entry = self.previews.get(pid)
        if entry is None:
            await self._send_response(
                writer,
                404,
                "Not Found",
                b"Preview not found or expired.",
                "text/plain; charset=utf-8",
                csp_override=PREVIEW_CSP,
            )
            return

        qs = urllib.parse.parse_qs(query, keep_blank_values=False)
        dl_vals = [v.strip().lower() for v in qs.get("download", [])]
        is_download = any(v in ("1", "true", "yes") for v in dl_vals)
        body = b"" if method == "HEAD" else entry.html_bytes

        if is_download:
            safe_fn = entry.filename.replace('"', "_").replace("\r", "").replace("\n", "")
            await self._send_response(
                writer,
                200,
                "OK",
                body,
                "application/octet-stream",
                extra_headers=f'Content-Disposition: attachment; filename="{safe_fn}"\r\n',
                csp_override=PREVIEW_CSP,
            )
            return

        await self._send_response(
            writer,
            200,
            "OK",
            body,
            "text/html; charset=utf-8",
            csp_override=PREVIEW_CSP,
        )

    async def _handle_api(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> None:
        # Reject opaque null-origin (sandboxed iframe) and cross-site requests on all APIs
        forbid_err = self._forbidden_origin_reason(headers)
        if forbid_err:
            await self._send_json(writer, 403, {"ok": False, "error": forbid_err})
            return

        if method == "POST":
            if body == b"__TOO_LARGE__":
                await self._send_json(writer, 413, {"ok": False, "error": "Request body too large."})
                return
            ctype = headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                await self._send_json(
                    writer,
                    415,
                    {"ok": False, "error": "Content-Type: application/json required."},
                )
                return

        if path == "/api/preview/list" and method == "GET":
            recent = self.previews.latest_recent()
            await self._send_json(
                writer,
                200,
                {
                    "ok": True,
                    "previews": self.previews.list_active(),
                    "latest_preview": recent,
                    "latest_recent": bool(recent),
                },
            )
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
            recent_preview = self.previews.latest_recent()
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
                    "previews": self.previews.list_active(),
                    "latest_preview": recent_preview,
                    "latest_preview_recent": bool(recent_preview),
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
                    notify=not bool(payload.get("silent", False)),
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

        if path == "/api/vault/update-domains" and method == "POST":
            try:
                parsed = json.loads(body.decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise ValueError("JSON object required.")
                sid = str(parsed.get("id") or "")
                doms = parsed.get("domains") or ""
                lbl = parsed.get("label")
                meta = await self.broker.update_domains_from_ui(
                    secret_id=sid,
                    domains=doms,
                    label=str(lbl) if lbl is not None else None,
                )
                await self._send_json(writer, 200, {"ok": True, **meta})
            except (ValueError, BwsError) as exc:
                await self._send_json(writer, 400, {"ok": False, "error": str(exc)})
            except Exception:
                await self._send_json(writer, 500, {"ok": False, "error": "Failed updating pinned domains."})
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

            if path == "/preview" or path.startswith("/preview/"):
                await self._handle_preview(method, path, parsed.query, writer)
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

            if path.startswith("/api/vault/") or path.startswith("/api/preview/"):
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
