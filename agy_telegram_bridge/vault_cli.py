#!/usr/bin/env python3
"""
Unprivileged CLI client (`vault-list` / `vault-fill`) for non-root `agy` subprocesses.

Connects to the privileged VaultBroker over a local Unix socket (`/run/agy-vault.sock`).
NEVER receives or prints raw passwords, TOTP secrets, or Bitwarden access tokens.

Zero third-party dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from pathlib import Path
from typing import Any

DEFAULT_VAULT_SOCKET = "/run/agy-vault.sock"


def _send_broker_request(payload: dict[str, Any], socket_path: str, timeout: float = 35.0) -> dict[str, Any]:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(socket_path)
        sock.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            buf = sock.recv(65536)
            if not buf:
                break
            chunks.append(buf)
            if b"\n" in buf:
                break
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            return {"ok": False, "error": "Empty response from vault broker."}
        return json.loads(raw)
    except FileNotFoundError:
        return {"ok": False, "error": f"Vault broker socket not running ({socket_path})."}
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"Vault broker communication failed: {exc}"}
    finally:
        sock.close()


def main(argv: list[str] | None = None) -> int:
    prog = Path(sys.argv[0]).name if sys.argv else "vault-cli"
    default_socket = os.environ.get("VAULT_SOCKET_PATH", DEFAULT_VAULT_SOCKET)

    args_in = list(sys.argv[1:] if argv is None else argv)
    # Support symlink invocations: `vault-list ...` or `vault-fill ...`
    if prog == "vault-list":
        args_in = ["list", *args_in]
    elif prog == "vault-fill":
        args_in = ["fill", *args_in]

    parser = argparse.ArgumentParser(
        prog=prog,
        description="Blind Bitwarden credential broker client for Antigravity (never prints secrets).",
    )
    parser.add_argument("--socket", default=default_socket, help="Vault broker Unix socket path")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="List available Bitwarden secret keys and allowed domains (no values)")

    p_fill = sub.add_parser("fill", help="Blind-fill a Bitwarden login into the matching Chromium tab")
    p_fill.add_argument("--secret", required=True, help="Bitwarden secret key (e.g. login/utility-portal) or UUID")
    p_fill.add_argument("--user-selector", default="", help="Optional CSS selector for username/email input")
    p_fill.add_argument("--pass-selector", default="", help="Optional CSS selector for password input")
    p_fill.add_argument("--totp-selector", default="", help="Optional CSS selector for TOTP/2FA input (or split-box container)")
    p_fill.add_argument("--pin-selector", default="", help="Optional CSS selector for static PIN input (or split-box container)")
    p_fill.add_argument("--totp", action="store_true", help="Also fill live 6-digit TOTP code")
    p_fill.add_argument("--totp-only", action="store_true", help="Fill only the TOTP code (skip username/password)")
    p_fill.add_argument("--pin", action="store_true", help="Also fill saved static PIN")
    p_fill.add_argument("--pin-only", action="store_true", help="Fill only the saved static PIN (skip username/password)")
    p_fill.add_argument("--password-only", action="store_true", help="Fill only the password (skip username)")
    p_fill.add_argument("--submit", action="store_true", help="Click submit button or press Enter after filling")
    p_fill.add_argument("--tab-id", default="", help="Optional specific Chromium CDP tab ID")

    ns = parser.parse_args(args_in)
    if ns.cmd == "list":
        req: dict[str, Any] = {"action": "list"}
    else:
        fill_user = not (ns.totp_only or ns.pin_only or ns.password_only)
        fill_pass = not (ns.totp_only or ns.pin_only)
        fill_totp = bool(ns.totp or ns.totp_only)
        fill_pin = bool(ns.pin or ns.pin_only)
        req = {
            "action": "fill",
            "secret": ns.secret,
            "user_selector": ns.user_selector or None,
            "pass_selector": ns.pass_selector or None,
            "totp_selector": ns.totp_selector or None,
            "pin_selector": ns.pin_selector or None,
            "fill_username": fill_user,
            "fill_password": fill_pass,
            "fill_totp": fill_totp,
            "fill_pin": fill_pin,
            "submit": bool(ns.submit),
            "tab_id": ns.tab_id or None,
        }

    resp = _send_broker_request(req, ns.socket)
    print(json.dumps(resp, ensure_ascii=False, indent=2))
    return 0 if resp.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
