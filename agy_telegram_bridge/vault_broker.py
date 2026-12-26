#!/usr/bin/env python3
"""
Privileged Bitwarden Secrets Manager (`bws`) broker, domain-pinned Chrome DevTools
Protocol (CDP) blind credential injector, TOTP generator, and pending-request store.

Security invariants:
- Zero third-party dependencies (Python 3.11+ stdlib only).
- NEVER logs passwords, usernames, TOTP secrets, BWS_ACCESS_TOKEN, or raw `bws` values.
- `BWS_ACCESS_TOKEN` stays exclusively inside this privileged root process; non-root `agy`
  subprocesses cannot read it and can only call `vault-list` / `vault-fill` over the Unix
  socket, which NEVER returns secret values.
- `vault-fill` enforces strict domain pinning (against Bitwarden note metadata) and
  password-input type verification (`<input type="password">`) before filling via CDP.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

log = logging.getLogger("agy-telegram-bridge.vault")

DEFAULT_VAULT_SOCKET = "/run/agy-vault.sock"
DEFAULT_REQUEST_TTL_SEC = 600  # 10 minutes
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,63}$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


# ---------------------------------------------------------------------------
# Normalization, validation & domain pinning
# ---------------------------------------------------------------------------


def normalize_secret_key(raw: str) -> str:
    """Normalize a credential slug into a safe Bitwarden key (`login/<slug>`)."""
    cleaned = (raw or "").strip().lower()
    cleaned = re.sub(r"[^a-z0-9._/-]+", "-", cleaned).strip("-/.")
    if not cleaned:
        raise ValueError("Secret key is required (letters, digits, hyphens).")
    if not cleaned.startswith("login/"):
        cleaned = f"login/{cleaned}"
    # Prevent path traversal or empty segments
    parts = [p for p in cleaned.split("/") if p and p not in (".", "..")]
    cleaned = "/".join(parts)
    if not _SLUG_RE.fullmatch(cleaned) or cleaned == "login":
        raise ValueError("Secret key contains invalid characters.")
    return cleaned


def normalize_domains(raw: str | list[str] | tuple[str, ...] | None) -> list[str]:
    """Parse and validate allowed domain entries (hostnames or host:port, never wildcards)."""
    if raw is None:
        return []
    if isinstance(raw, str):
        items = re.split(r"[,\s;]+", raw.strip())
    else:
        items = [str(x) for x in raw]

    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        tok = item.strip().lower()
        if not tok:
            continue
        # Strip scheme/path if user pasted a full URL like https://example.com/login
        if "://" in tok:
            parsed = urllib.parse.urlparse(tok)
            host = (parsed.hostname or "").lower().rstrip(".")
            port = parsed.port
            tok = f"{host}:{port}" if (host and port) else host
        else:
            tok = tok.split("/", 1)[0].rstrip(".")
        if not tok or "*" in tok:
            continue
        # Validate optional :port
        host_part = tok
        port_part: str | None = None
        if ":" in tok:
            h, p = tok.rsplit(":", 1)
            if not p.isdigit() or not (1 <= int(p) <= 65535):
                continue
            host_part, port_part = h.rstrip("."), p
        if not host_part:
            continue
        is_ip = bool(_IPV4_RE.fullmatch(host_part)) and all(
            0 <= int(o) <= 255 for o in host_part.split(".")
        )
        is_host = (
            host_part == "localhost"
            or (
                len(host_part) <= 253
                and all(_DOMAIN_LABEL_RE.fullmatch(lbl) for lbl in host_part.split("."))
            )
        )
        if not (is_ip or is_host):
            continue
        canonical = f"{host_part}:{port_part}" if port_part else host_part
        if canonical not in seen:
            seen.add(canonical)
            result.append(canonical)
    return result


def is_url_allowed_for_domains(url: str, allowed_domains: list[str]) -> bool:
    """
    Fail-closed origin check for blind credential injection.

    - Only permits `http` and `https` schemes.
    - Rejects empty allowlists and wildcards.
    - Matches exact hostname or subdomain (`sub.example.com` matches `example.com`),
      and enforces exact port if an entry specifies `host:port`.
    - IPv4 entries require exact IP match (never suffix match).
    """
    if not url or not allowed_domains:
        return False
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False
    url_port = parsed.port or (443 if scheme == "https" else 80)

    for raw_dom in allowed_domains:
        dom = (raw_dom or "").strip().lower().rstrip(".")
        if not dom or "*" in dom:
            continue
        req_port: int | None = None
        if ":" in dom:
            dom_host, p_str = dom.rsplit(":", 1)
            if not p_str.isdigit():
                continue
            dom = dom_host.rstrip(".")
            req_port = int(p_str)
        if req_port is not None and url_port != req_port:
            continue
        if _IPV4_RE.fullmatch(dom) or dom == "localhost":
            if host == dom:
                return True
        else:
            if host == dom or host.endswith("." + dom):
                return True
    return False


def safe_origin(url: str) -> str:
    """Return scheme://host[:port] without path, query, or fragment (safe to log/return)."""
    try:
        p = urllib.parse.urlparse(url)
        if not p.scheme or not p.hostname:
            return "(unknown)"
        port = f":{p.port}" if p.port else ""
        return f"{p.scheme.lower()}://{p.hostname.lower()}{port}"
    except Exception:
        return "(unknown)"


# ---------------------------------------------------------------------------
# RFC 6238 TOTP generator (stdlib only)
# ---------------------------------------------------------------------------


def generate_totp(
    secret_input: str,
    *,
    now: float | None = None,
    period: int = 30,
    digits: int = 6,
) -> str:
    """Generate a live RFC 6238 SHA-1 TOTP code from a Base32 secret or otpauth:// URI."""
    raw = (secret_input or "").strip()
    if not raw:
        raise ValueError("Empty TOTP secret")
    if raw.lower().startswith("otpauth://"):
        parsed = urllib.parse.urlparse(raw)
        qs = urllib.parse.parse_qs(parsed.query)
        raw = (qs.get("secret") or [""])[0]
        if qs.get("digits") and qs["digits"][0].isdigit():
            digits = max(6, min(8, int(qs["digits"][0])))
        if qs.get("period") and qs["period"][0].isdigit():
            period = max(15, min(120, int(qs["period"][0])))
    cleaned = re.sub(r"[\s-]+", "", raw).upper()
    if not cleaned:
        raise ValueError("Invalid TOTP secret")
    pad = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ("=" * pad), casefold=True)
    ts = int(time.time() if now is None else now)
    counter = ts // period
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


# ---------------------------------------------------------------------------
# Metadata parsing helpers (never expose secret values)
# ---------------------------------------------------------------------------


def _parse_secret_note(note: str | None, fallback_key: str) -> dict[str, Any]:
    """Parse non-sensitive JSON metadata stored in Bitwarden secret `note`."""
    label = fallback_key.removeprefix("login/")
    domains: list[str] = []
    has_totp = False
    has_pin = False
    if note:
        try:
            obj = json.loads(note)
            if isinstance(obj, dict):
                if isinstance(obj.get("label"), str) and obj["label"].strip():
                    label = obj["label"].strip()
                domains = normalize_domains(obj.get("domains"))
                has_totp = bool(obj.get("has_totp", False))
                has_pin = bool(obj.get("has_pin", False))
        except Exception:
            pass
    return {"label": label, "domains": domains, "has_totp": has_totp, "has_pin": has_pin}


def _metadata_only_record(raw_item: dict[str, Any]) -> dict[str, Any]:
    """Extract strictly non-sensitive metadata from a `bws` secret JSON object."""
    key = str(raw_item.get("key") or "")
    meta = _parse_secret_note(raw_item.get("note"), key)
    has_totp = meta["has_totp"]
    has_pin = meta["has_pin"]
    # Also detect totp_secret / pin presence without ever copying their values
    raw_val = raw_item.get("value")
    if isinstance(raw_val, str) and raw_val.startswith("{"):
        try:
            parsed_val = json.loads(raw_val)
            if isinstance(parsed_val, dict):
                if str(parsed_val.get("totp_secret") or "").strip():
                    has_totp = True
                if str(parsed_val.get("pin") or "").strip():
                    has_pin = True
        except Exception:
            pass
    return {
        "id": str(raw_item.get("id") or ""),
        "key": key,
        "label": meta["label"],
        "domains": meta["domains"],
        "has_totp": has_totp,
        "has_pin": has_pin,
        "updated_at": str(raw_item.get("revisionDate") or raw_item.get("creationDate") or ""),
    }


def _redact_bws_error(text: str, extra_secrets: list[str] | None = None) -> str:
    """Strip any potential token or credential material from CLI error text."""
    out = (text or "").strip()
    if extra_secrets:
        for sec in extra_secrets:
            if sec and len(sec) >= 4:
                out = out.replace(sec, "[REDACTED]")
    # Redact Bitwarden access tokens (0.<uuid>.<part>:<part>)
    out = re.sub(
        r"\b0\.[0-9a-fA-F-]{36}\.[A-Za-z0-9+/=_-]{10,}:[A-Za-z0-9+/=_-]{10,}\b",
        "[REDACTED_BWS_TOKEN]",
        out,
    )
    return out[:300]


# ---------------------------------------------------------------------------
# Bitwarden Secrets Manager CLI client (`bws`)
# ---------------------------------------------------------------------------


class BwsError(RuntimeError):
    """Sanitized Bitwarden Secrets Manager error (never contains secret values)."""


class BwsClient:
    """
    Async wrapper around official Bitwarden Secrets Manager CLI (`bws`).
    Keeps `BWS_ACCESS_TOKEN` exclusively in memory and never logs secret values.
    """

    def __init__(
        self,
        *,
        access_token: str = "",
        project_id: str = "",
        server_url: str = "",
        bws_bin: str = "/usr/local/bin/bws",
        timeout_sec: float = 30.0,
    ) -> None:
        self._access_token = (access_token or "").strip()
        self.project_id = (project_id or "").strip()
        self.server_url = (server_url or "").strip().rstrip("/")
        self.bws_bin = (bws_bin or "bws").strip()
        self.timeout_sec = max(5.0, float(timeout_sec))
        self._lock = asyncio.Lock()

    @property
    def has_token(self) -> bool:
        return bool(self._access_token)

    @property
    def configured(self) -> bool:
        return bool(self._access_token and self.project_id)

    def _build_env(self) -> dict[str, str]:
        env: dict[str, str] = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/root"),
            "LANG": "C.UTF-8",
            "BWS_ACCESS_TOKEN": self._access_token,
        }
        if self.server_url:
            env["BWS_SERVER_URL"] = self.server_url
        return env

    async def _run_bws(
        self,
        args: list[str],
        *,
        redact_values: list[str] | None = None,
        expect_json: bool = True,
    ) -> Any:
        if not self._access_token:
            raise BwsError("Bitwarden Secrets Manager is not configured (missing bws_access_token).")
        cmd = [self.bws_bin, "--output", "json", "--color", "no", *args]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                env=self._build_env(),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise BwsError(f"bws binary not found at {self.bws_bin}") from exc

        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(), timeout=self.timeout_sec
            )
        except asyncio.TimeoutError as exc:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass
            raise BwsError("Bitwarden Secrets Manager request timed out.") from exc

        secrets_to_scrub = [self._access_token, *(redact_values or [])]
        if proc.returncode != 0:
            err_txt = _redact_bws_error(
                stderr_b.decode("utf-8", errors="replace")
                or stdout_b.decode("utf-8", errors="replace"),
                secrets_to_scrub,
            )
            raise BwsError(f"Bitwarden Secrets Manager error (exit {proc.returncode}): {err_txt or 'failed'}")

        raw_out = stdout_b.decode("utf-8", errors="replace").strip()
        if not raw_out:
            return None
        if not expect_json:
            return raw_out
        try:
            return json.loads(raw_out)
        except json.JSONDecodeError as exc:
            raise BwsError("Bitwarden Secrets Manager returned unexpected non-JSON output.") from exc

    async def _list_projects_unlocked(self) -> list[dict[str, str]]:
        """List non-sensitive Bitwarden project metadata accessible to this Machine Account."""
        if not self._access_token:
            return []
        items = await self._run_bws(["project", "list"])
        if not isinstance(items, list):
            return []
        out: list[dict[str, str]] = []
        for it in items:
            if not isinstance(it, dict):
                continue
            pid = str(it.get("id") or "").strip()
            if not pid:
                continue
            out.append(
                {
                    "id": pid,
                    "name": str(it.get("name") or "").strip() or "(unnamed project)",
                    "organization_id": str(it.get("organizationId") or "").strip(),
                }
            )
        out.sort(key=lambda r: (r["name"].lower(), r["id"]))
        return out

    async def list_projects(self) -> list[dict[str, str]]:
        """List accessible Bitwarden projects (strictly non-sensitive id/name/org_id)."""
        if not self._access_token:
            return []
        async with self._lock:
            return await self._list_projects_unlocked()

    async def _diagnose_project_unlocked(self) -> dict[str, Any]:
        """Verify whether `self.project_id` matches an accessible Bitwarden project."""
        if not self._access_token:
            return {
                "projects": [],
                "project_match": None,
                "project_warning": "",
                "projects_error": "",
            }
        try:
            projects = await self._list_projects_unlocked()
        except BwsError as exc:
            return {
                "projects": [],
                "project_match": None,
                "project_warning": "",
                "projects_error": str(exc),
            }

        cfg_pid = self.project_id.lower()
        match: dict[str, str] | None = None
        is_org_id = False
        for p in projects:
            if cfg_pid and p["id"].lower() == cfg_pid:
                match = {"id": p["id"], "name": p["name"]}
                break
            if cfg_pid and p.get("organization_id", "").lower() == cfg_pid:
                is_org_id = True

        warning = ""
        if not cfg_pid:
            if projects:
                avail = ", ".join(f"{p['name']} ({p['id']})" for p in projects[:5])
                warning = (
                    "bws_project_id is not set in Add-on Configuration. "
                    f"Accessible project(s): {avail}."
                )
            else:
                warning = (
                    "bws_project_id is not set and this Machine Account has access to 0 projects. "
                    "In Bitwarden Secrets Manager, open Machine Accounts -> your account -> Projects tab, "
                    "add your project, and set permission to 'Can read, write'."
                )
        elif match is None:
            if is_org_id:
                avail = ", ".join(f"{p['name']} ({p['id']})" for p in projects[:5])
                warning = (
                    "Configured bws_project_id matches your Bitwarden Organization ID, not a Project ID. "
                    f"Update bws_project_id in Add-on Configuration to your Project ID: {avail}."
                )
            elif projects:
                avail = ", ".join(f"{p['name']} ({p['id']})" for p in projects[:5])
                warning = (
                    f"Configured bws_project_id ({self.project_id}) was not found among projects "
                    f"accessible to this Machine Account ({avail}). Update bws_project_id or grant "
                    "this Machine Account 'Can read, write' access to the project."
                )
            else:
                warning = (
                    "This Bitwarden Machine Account has access to 0 projects. "
                    "In Bitwarden Secrets Manager, open Machine Accounts -> your account -> Projects tab, "
                    "add your project, and set permission to 'Can read, write'."
                )

        public_projects = [{"id": p["id"], "name": p["name"]} for p in projects]
        return {
            "projects": public_projects,
            "project_match": match,
            "project_warning": warning,
            "projects_error": "",
        }

    async def diagnose_project_access(self) -> dict[str, Any]:
        """Inspect accessible Bitwarden projects and detect Project ID / access mismatches."""
        if not self._access_token:
            return {
                "projects": [],
                "project_match": None,
                "project_warning": "",
                "projects_error": "",
            }
        async with self._lock:
            return await self._diagnose_project_unlocked()

    async def _explain_404_unlocked(self, orig_error: str, *, action: str = "write to") -> str:
        """Turn Bitwarden's opaque 404 Resource not found into an actionable fix message."""
        diag = await self._diagnose_project_unlocked()
        if diag.get("project_warning"):
            return f"{diag['project_warning']} (Bitwarden error: {orig_error})"
        match = diag.get("project_match")
        if isinstance(match, dict) and match.get("name"):
            pname = match["name"]
            return (
                f"Bitwarden returned 404 Resource not found while trying to {action} project '{pname}'. "
                "Bitwarden returns 404 when a Machine Account only has read-only ('Can read') access. "
                f"In Bitwarden Secrets Manager, open Machine Accounts -> your account -> Projects tab "
                f"and change '{pname}' from 'Can read' to 'Can read, write'."
            )
        return orig_error

    async def list_metadata(self) -> list[dict[str, Any]]:
        """List non-sensitive metadata for all secrets in the configured project."""
        if not self.configured:
            return []
        async with self._lock:
            items = await self._run_bws(["secret", "list", self.project_id])
        if not isinstance(items, list):
            return []
        out = [_metadata_only_record(it) for it in items if isinstance(it, dict)]
        out.sort(key=lambda r: r["key"])
        return out

    async def upsert_login(
        self,
        *,
        key: str,
        label: str,
        domains: list[str],
        username: str,
        password: str,
        totp_secret: str = "",
        pin: str = "",
    ) -> dict[str, Any]:
        """Create or update a login secret in Bitwarden Secrets Manager. Never logs secrets."""
        if not self.configured:
            raise BwsError("Bitwarden Secrets Manager is not configured (set bws_access_token and bws_project_id).")
        norm_key = normalize_secret_key(key)
        norm_domains = normalize_domains(domains)
        if not norm_domains:
            raise ValueError("At least one valid allowed domain is required (e.g. example.com).")
        clean_label = (label or norm_key.removeprefix("login/")).strip()[:120]
        clean_user = (username or "").strip()
        if not clean_user:
            raise ValueError("Username is required.")
        if not password:
            raise ValueError("Password is required.")
        clean_totp = (totp_secret or "").strip()
        if clean_totp:
            # Validate TOTP secret upfront before writing
            generate_totp(clean_totp)
        clean_pin = (pin or "").strip()
        if clean_pin and len(clean_pin) > 32:
            raise ValueError("PIN must be at most 32 characters.")

        secret_payload: dict[str, str] = {
            "username": clean_user,
            "password": password,
        }
        if clean_totp:
            secret_payload["totp_secret"] = clean_totp
        if clean_pin:
            secret_payload["pin"] = clean_pin

        note_json = json.dumps(
            {
                "label": clean_label,
                "domains": norm_domains,
                "has_totp": bool(clean_totp),
                "has_pin": bool(clean_pin),
                "source": "ha-vault-ui",
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        value_json = json.dumps(secret_payload, ensure_ascii=False, separators=(",", ":"))
        scrub = [password, clean_totp, clean_pin, value_json]

        try:
            async with self._lock:
                existing = await self._run_bws(["secret", "list", self.project_id])
                match_id: str | None = None
                if isinstance(existing, list):
                    for item in existing:
                        if isinstance(item, dict) and str(item.get("key") or "") == norm_key:
                            match_id = str(item.get("id") or "")
                            break

                try:
                    if match_id:
                        saved = await self._run_bws(
                            [
                                "secret",
                                "edit",
                                "--key",
                                norm_key,
                                "--value",
                                value_json,
                                "--note",
                                note_json,
                                match_id,
                            ],
                            redact_values=scrub,
                        )
                        updated = True
                    else:
                        saved = await self._run_bws(
                            [
                                "secret",
                                "create",
                                "--note",
                                note_json,
                                norm_key,
                                value_json,
                                self.project_id,
                            ],
                            redact_values=scrub,
                        )
                        updated = False
                except BwsError as exc:
                    err_low = str(exc).lower()
                    if "404" in err_low or "resource not found" in err_low:
                        friendly = await self._explain_404_unlocked(
                            str(exc), action="save a secret to"
                        )
                        raise BwsError(friendly) from exc
                    raise

            meta = _metadata_only_record(saved if isinstance(saved, dict) else {"id": match_id or "", "key": norm_key, "note": note_json})
            meta["updated"] = updated
            log.info(
                "[vault] %s Bitwarden secret key=%s domains=%s has_totp=%s has_pin=%s",
                "updated" if updated else "created",
                meta["key"],
                meta["domains"],
                meta["has_totp"],
                meta["has_pin"],
            )
            return meta
        finally:
            # Drop references to sensitive locals promptly
            secret_payload.clear()
            del value_json
            del scrub

    async def get_login_for_injection(self, key_or_id: str) -> tuple[dict[str, Any], dict[str, str]]:
        """
        Internal broker-only secret fetch.
        Resolves `key_or_id` -> UUID, then calls `bws secret get <uuid>` (only UUID in argv).
        Returns `(metadata_dict, secret_payload_dict)`.
        """
        if not self.configured:
            raise BwsError("Bitwarden Secrets Manager is not configured.")
        query = (key_or_id or "").strip()
        if not query:
            raise ValueError("Secret key or ID is required.")
        norm_key = query.lower()
        if not norm_key.startswith("login/") and not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", norm_key
        ):
            norm_key = f"login/{norm_key}"

        async with self._lock:
            items = await self._run_bws(["secret", "list", self.project_id])
            target_id: str | None = None
            if isinstance(items, list):
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    it_id = str(item.get("id") or "")
                    it_key = str(item.get("key") or "").lower()
                    if it_id == query or it_key == query.lower() or it_key == norm_key:
                        target_id = it_id
                        break
            if not target_id:
                raise BwsError(f"Secret {query!r} not found in configured Bitwarden project.")
            raw = await self._run_bws(["secret", "get", target_id])

        if not isinstance(raw, dict):
            raise BwsError("Unexpected response from Bitwarden Secrets Manager.")

        meta = _metadata_only_record(raw)
        val_str = str(raw.get("value") or "")
        try:
            parsed = json.loads(val_str)
            if not isinstance(parsed, dict):
                raise ValueError("not a JSON object")
        except Exception as exc:
            raise BwsError(
                f"Secret {meta['key']!r} is not stored in login JSON format."
            ) from exc

        payload = {
            "username": str(parsed.get("username") or ""),
            "password": str(parsed.get("password") or ""),
            "totp_secret": str(parsed.get("totp_secret") or ""),
            "pin": str(parsed.get("pin") or ""),
        }
        return (meta, payload)

    async def delete_secret(self, secret_id: str) -> bool:
        """Delete a secret by UUID (only callable from the authenticated HA Ingress Vault UI)."""
        if not self.configured:
            raise BwsError("Bitwarden Secrets Manager is not configured.")
        sid = (secret_id or "").strip()
        if not re.fullmatch(r"[0-9a-fA-F-]{8,64}", sid):
            raise ValueError("Invalid secret ID.")
        async with self._lock:
            try:
                await self._run_bws(["secret", "delete", sid], expect_json=False)
            except BwsError as exc:
                err_low = str(exc).lower()
                if "404" in err_low or "resource not found" in err_low:
                    friendly = await self._explain_404_unlocked(
                        str(exc), action="delete a secret from"
                    )
                    raise BwsError(friendly) from exc
                raise
        log.info("[vault] deleted Bitwarden secret id=%s", sid)
        return True

    async def update_domains(
        self,
        secret_id: str,
        domains: list[str] | str,
        *,
        label: str | None = None,
    ) -> dict[str, Any]:
        """
        Update pinned `domains` (and optional `label`) on an existing Bitwarden secret
        without modifying or re-entering its username, password, TOTP, or PIN.
        """
        if not self.configured:
            raise BwsError("Bitwarden Secrets Manager is not configured.")
        sid = (secret_id or "").strip()
        if not re.fullmatch(r"[0-9a-fA-F-]{8,64}", sid):
            raise ValueError("Invalid secret ID.")
        norm_domains = normalize_domains(domains)
        if not norm_domains:
            raise ValueError(
                "At least one valid allowed domain is required (e.g. example.com or 192.168.1.50:9696)."
            )

        async with self._lock:
            existing = await self._run_bws(["secret", "list", self.project_id])
            current_raw: dict[str, Any] | None = None
            if isinstance(existing, list):
                for item in existing:
                    if isinstance(item, dict) and str(item.get("id") or "") == sid:
                        current_raw = item
                        break
            if current_raw is None:
                raise BwsError(f"Secret {sid!r} not found in configured Bitwarden project.")

            cur_meta = _metadata_only_record(current_raw)
            new_label = (
                label.strip()[:120]
                if (label is not None and label.strip())
                else str(cur_meta.get("label") or cur_meta["key"].removeprefix("login/"))
            )
            note_json = json.dumps(
                {
                    "label": new_label,
                    "domains": norm_domains,
                    "has_totp": bool(cur_meta.get("has_totp")),
                    "has_pin": bool(cur_meta.get("has_pin")),
                    "source": "ha-vault-ui",
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )
            try:
                saved = await self._run_bws(
                    ["secret", "edit", "--note", note_json, sid]
                )
            except BwsError as exc:
                err_low = str(exc).lower()
                if "404" in err_low or "resource not found" in err_low:
                    friendly = await self._explain_404_unlocked(
                        str(exc), action="update metadata on a secret in"
                    )
                    raise BwsError(friendly) from exc
                raise

        meta = _metadata_only_record(
            saved
            if isinstance(saved, dict)
            else {"id": sid, "key": cur_meta["key"], "note": note_json}
        )
        meta["updated"] = True
        log.info(
            "[vault] updated pinned domains on Bitwarden secret key=%s domains=%s",
            meta["key"],
            meta["domains"],
        )
        return meta


# ---------------------------------------------------------------------------
# Pending Credential & One-Time Code Requests (in-memory only, auto-expiring)
# ---------------------------------------------------------------------------


@dataclass
class PendingCredentialRequest:
    request_id: str
    key: str
    label: str
    domains: list[str]
    chat_id: int
    kind: str = "login"  # "login" | "otp"
    thread_id: int | None = None
    prompt_msg_id: int | None = None
    notify_agent: bool = False
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + DEFAULT_REQUEST_TTL_SEC)

    def to_public_dict(self) -> dict[str, Any]:
        remaining = max(0, int(self.expires_at - time.time()))
        return {
            "request_id": self.request_id,
            "kind": self.kind,
            "key": self.key,
            "label": self.label,
            "domains": list(self.domains),
            "notify_agent": self.notify_agent,
            "expires_in_sec": remaining,
        }


class PendingRequestStore:
    """In-memory queue of active credential/OTP requests created by /vault or agy directives."""

    def __init__(self, ttl_sec: int = DEFAULT_REQUEST_TTL_SEC) -> None:
        self.ttl_sec = max(60, int(ttl_sec))
        self._items: dict[str, PendingCredentialRequest] = {}

    def _sweep(self) -> None:
        now = time.time()
        expired = [rid for rid, req in self._items.items() if req.expires_at <= now]
        for rid in expired:
            self._items.pop(rid, None)

    def create(
        self,
        *,
        key: str = "",
        label: str = "",
        domains: list[str] | None = None,
        chat_id: int,
        kind: str = "login",
        thread_id: int | None = None,
        prompt_msg_id: int | None = None,
        notify_agent: bool = False,
    ) -> PendingCredentialRequest:
        self._sweep()
        norm_kind = "otp" if str(kind).strip().lower() == "otp" else "login"
        norm_key = ""
        if norm_kind == "login" and key.strip():
            try:
                norm_key = normalize_secret_key(key)
            except ValueError:
                norm_key = ""
        norm_doms = normalize_domains(domains)
        req_id = secrets.token_urlsafe(16)
        now = time.time()
        default_lbl = "One-Time Code" if norm_kind == "otp" else (norm_key.removeprefix("login/") or "New Login")
        req = PendingCredentialRequest(
            request_id=req_id,
            key=norm_key,
            label=(label or default_lbl).strip()[:120],
            domains=norm_doms,
            chat_id=chat_id,
            kind=norm_kind,
            thread_id=thread_id,
            prompt_msg_id=prompt_msg_id,
            notify_agent=notify_agent,
            created_at=now,
            expires_at=now + self.ttl_sec,
        )
        self._items[req_id] = req
        return req

    def set_prompt_msg_id(self, request_id: str, msg_id: int) -> None:
        req = self._items.get(request_id)
        if req is not None:
            req.prompt_msg_id = msg_id

    def get(self, request_id: str) -> PendingCredentialRequest | None:
        self._sweep()
        return self._items.get(request_id)

    def list_active(self) -> list[dict[str, Any]]:
        self._sweep()
        ordered = sorted(self._items.values(), key=lambda r: r.created_at, reverse=True)
        return [r.to_public_dict() for r in ordered]

    def consume(self, request_id: str) -> PendingCredentialRequest | None:
        self._sweep()
        return self._items.pop(request_id, None)

    def dismiss(self, request_id: str) -> bool:
        self._sweep()
        return self._items.pop(request_id, None) is not None


# ---------------------------------------------------------------------------
# Pure-stdlib Chrome DevTools Protocol (CDP) WebSocket client & blind injector
# ---------------------------------------------------------------------------


class CdpError(RuntimeError):
    """Sanitized CDP error (never contains credential values)."""


class _MinimalWebSocket:
    """Minimal RFC 6455 text WebSocket client using Python stdlib asyncio only."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer

    @classmethod
    async def connect(cls, ws_url: str, *, timeout: float = 10.0) -> "_MinimalWebSocket":
        parsed = urllib.parse.urlparse(ws_url)
        if parsed.scheme not in ("ws", "wss"):
            raise CdpError("Unsupported CDP WebSocket scheme.")
        host = parsed.hostname or "127.0.0.1"
        use_ssl = parsed.scheme == "wss"
        port = parsed.port or (443 if use_ssl else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=use_ssl if use_ssl else None),
            timeout=timeout,
        )
        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        # Chromium CDP rejects non-IP/non-localhost DNS Host headers (e.g. Docker container hostnames)
        host_hdr = f"localhost:{port}"
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        ).encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        status_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if b"101" not in status_line:
            writer.close()
            raise CdpError(f"CDP WebSocket handshake rejected: {status_line.decode('latin-1', 'replace').strip()[:120]}")
        headers: dict[str, str] = {}
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if line in (b"\r\n", b"\n", b""):
                break
            if b":" in line:
                k, v = line.decode("latin-1", "replace").split(":", 1)
                headers[k.strip().lower()] = v.strip()
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if headers.get("sec-websocket-accept") != expected_accept:
            writer.close()
            raise CdpError("Invalid Sec-WebSocket-Accept from CDP endpoint.")
        return cls(reader, writer)

    async def send_frame(self, opcode: int, payload: bytes) -> None:
        mask = secrets.token_bytes(4)
        length = len(payload)
        header = bytearray()
        header.append(0x80 | (opcode & 0x0F))
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._writer.write(bytes(header) + masked)
        await self._writer.drain()

    async def send_text(self, text: str) -> None:
        await self.send_frame(0x1, text.encode("utf-8"))

    async def recv_text(self, *, timeout: float = 15.0) -> str:
        chunks: list[bytes] = []
        while True:
            head = await asyncio.wait_for(self._reader.readexactly(2), timeout=timeout)
            fin = bool(head[0] & 0x80)
            opcode = head[0] & 0x0F
            masked = bool(head[1] & 0x80)
            length = head[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", await asyncio.wait_for(self._reader.readexactly(2), timeout=timeout))[0]
            elif length == 127:
                length = struct.unpack("!Q", await asyncio.wait_for(self._reader.readexactly(8), timeout=timeout))[0]
            mask_key = (
                await asyncio.wait_for(self._reader.readexactly(4), timeout=timeout)
                if masked
                else b""
            )
            data = (
                await asyncio.wait_for(self._reader.readexactly(length), timeout=timeout)
                if length > 0
                else b""
            )
            if masked:
                data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
            if opcode == 0x9:  # Ping -> Pong
                await self.send_frame(0xA, data)
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode == 0x8:  # Close
                raise CdpError("CDP WebSocket closed by browser.")
            if opcode in (0x0, 0x1):
                chunks.append(data)
                if fin:
                    return b"".join(chunks).decode("utf-8", errors="replace")

    async def close(self) -> None:
        try:
            await self.send_frame(0x8, b"")
        except Exception:
            pass
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass


# Safe page-side JS helpers (NEVER receive plaintext secrets in source strings!)
_JS_FOCUS_FIELD = """
(function(sel, mode) {
  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden') return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  }
  const CODE_TYPES = ['text', 'tel', 'number', 'password', ''];
  function isCodeInput(el) {
    if (!el || (el.tagName || '').toLowerCase() !== 'input') return false;
    return CODE_TYPES.includes((el.type || 'text').toLowerCase());
  }
  function findSplitBoxes(inputs) {
    const eligible = inputs.filter(i => {
      if (!isCodeInput(i)) return false;
      const ac = (i.getAttribute('autocomplete') || '').toLowerCase();
      if (ac.includes('username') || ac.includes('email') || ac.includes('current-password')) return false;
      return true;
    });
    // Pass 1: explicit single-char inputs (maxlength=1 or size=1) grouped by close ancestor
    const oneChar = eligible.filter(i => i.maxLength === 1 || Number(i.getAttribute('size') || 0) === 1);
    function groupByAncestor(list) {
      for (let depth = 1; depth <= 3; depth++) {
        const groups = new Map();
        for (const el of list) {
          let anc = el;
          for (let d = 0; d < depth && anc && anc.parentElement; d++) anc = anc.parentElement;
          if (!anc) continue;
          if (!groups.has(anc)) groups.set(anc, []);
          groups.get(anc).push(el);
        }
        for (const grp of groups.values()) {
          if (grp.length >= 4 && grp.length <= 8) return grp;
        }
      }
      return null;
    }
    const g1 = groupByAncestor(oneChar);
    if (g1) return g1;
    // Pass 2: narrow side-by-side boxes (e.g. React OTP grids without maxlength=1)
    const small = eligible.filter(i => {
      const r = i.getBoundingClientRect();
      return r.width >= 16 && r.width <= 88 && r.height >= 18 && r.height <= 88;
    });
    const g2 = groupByAncestor(small);
    if (g2) return g2;
    return null;
  }
  function pickTargets() {
    if (sel) {
      const matched = Array.from(document.querySelectorAll(sel));
      if (matched.length === 0) return { ok: false, error: 'Selector not found: ' + sel };
      if (matched.length === 1) {
        const el = matched[0];
        if ((el.tagName || '').toLowerCase() !== 'input') {
          const inner = Array.from(el.querySelectorAll('input')).filter(isVisible);
          if ((mode === 'totp' || mode === 'otp' || mode === 'pin') && inner.length >= 4 && inner.length <= 8) {
            return { ok: true, els: inner };
          }
          if (inner.length === 1) return { ok: true, els: [inner[0]] };
          return { ok: false, error: 'Selector did not match a visible <input>: ' + sel };
        }
        return { ok: true, els: [el] };
      }
      if ((mode === 'totp' || mode === 'otp' || mode === 'pin') && matched.length >= 4 && matched.length <= 8) {
        const vis = matched.filter(isVisible);
        if (vis.length >= 4) return { ok: true, els: vis };
      }
      return { ok: true, els: [matched[0]] };
    }
    const inputs = Array.from(document.querySelectorAll('input')).filter(isVisible);
    if (mode === 'password') {
      const pw = inputs.find(i => (i.type || '').toLowerCase() === 'password');
      if (!pw) return { ok: false, error: 'No visible password input found on page.' };
      return { ok: true, els: [pw] };
    }
    if (mode === 'username') {
      const pw = inputs.find(i => (i.type || '').toLowerCase() === 'password');
      const formInputs = pw && pw.form
        ? Array.from(pw.form.querySelectorAll('input')).filter(isVisible)
        : inputs;
      const nonPw = formInputs.filter(i => {
        const t = (i.type || 'text').toLowerCase();
        return ['text', 'email', 'tel', ''].includes(t);
      });
      const score = (i) => {
        const ac = (i.getAttribute('autocomplete') || '').toLowerCase();
        const meta = ((i.name || '') + ' ' + (i.id || '') + ' ' + (i.placeholder || '') + ' ' + (i.getAttribute('aria-label') || '')).toLowerCase();
        if (ac.includes('username') || ac.includes('email')) return 100;
        if ((i.type || '').toLowerCase() === 'email') return 90;
        if (/email|user|login|account|phone|member|id/.test(meta)) return 80;
        return 10;
      };
      if (nonPw.length === 0) return { ok: false, error: 'No visible username/email input found.' };
      nonPw.sort((a, b) => score(b) - score(a));
      return { ok: true, els: [nonPw[0]] };
    }
    if (mode === 'totp' || mode === 'otp') {
      const oneBox = inputs.find(i => {
        if (!isCodeInput(i) || i.maxLength === 1) return false;
        const ac = (i.getAttribute('autocomplete') || '').toLowerCase();
        return ac === 'one-time-code';
      });
      if (oneBox) return { ok: true, els: [oneBox] };
      const split = findSplitBoxes(inputs);
      if (split) return { ok: true, els: split };
      const cand = inputs.find(i => {
        if (!isCodeInput(i) || i.maxLength === 1) return false;
        const meta = ((i.name || '') + ' ' + (i.id || '') + ' ' + (i.placeholder || '') + ' ' + (i.getAttribute('aria-label') || '')).toLowerCase();
        return /totp|otp|2fa|mfa|verify|verification|code|token|sms|passcode/.test(meta);
      });
      if (cand) return { ok: true, els: [cand] };
      const singleCode = inputs.filter(isCodeInput);
      if (singleCode.length === 1) return { ok: true, els: [singleCode[0]] };
      return { ok: false, error: 'No visible OTP/2FA input found on page.' };
    }
    if (mode === 'pin') {
      const split = findSplitBoxes(inputs);
      if (split) return { ok: true, els: split };
      const cand = inputs.find(i => {
        if (!isCodeInput(i)) return false;
        const meta = ((i.name || '') + ' ' + (i.id || '') + ' ' + (i.placeholder || '') + ' ' + (i.getAttribute('aria-label') || '') + ' ' + (i.getAttribute('autocomplete') || '')).toLowerCase();
        return /pin|passcode|mpin|security.?code/.test(meta);
      });
      if (cand) return { ok: true, els: [cand] };
      const pwInputs = inputs.filter(i => (i.type || '').toLowerCase() === 'password');
      if (pwInputs.length === 1) return { ok: true, els: [pwInputs[0]] };
      return { ok: false, error: 'No visible PIN input found on page.' };
    }
    return { ok: false, error: 'Unknown mode' };
  }
  const picked = pickTargets();
  if (!picked.ok) return picked;
  const targets = picked.els;
  for (const el of targets) {
    if (!isVisible(el)) return { ok: false, error: 'Target input is not visible or editable.' };
    if ((el.tagName || '').toLowerCase() !== 'input') return { ok: false, error: 'Target element must be an <input>.' };
    const t = (el.type || 'text').toLowerCase();
    if (mode === 'password' && t !== 'password') {
      return { ok: false, error: 'Refused: password target must be <input type="password"> (got type=' + t + ').' };
    }
    if ((mode === 'totp' || mode === 'otp' || mode === 'pin') && !CODE_TYPES.includes(t)) {
      return { ok: false, error: 'Refused: code/PIN target must be a text/tel/number/password input (got type=' + t + ').' };
    }
  }
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
  for (const el of targets) {
    setter.call(el, '');
    el.dispatchEvent(new Event('input', { bubbles: true }));
  }
  targets[0].scrollIntoView({ block: 'center', inline: 'center' });
  targets[0].focus();
  window.__agyVaultTargets = targets;
  window.__agyVaultTarget = targets[0];
  window.__agyVaultLastForm = targets[0].form || null;
  return {
    ok: true,
    count: targets.length,
    split: targets.length > 1,
    type: (targets[0].type || 'text').toLowerCase(),
  };
})
"""

_JS_FOCUS_SPLIT_BOX = """
(function(idx) {
  const targets = window.__agyVaultTargets;
  if (!Array.isArray(targets) || idx < 0 || idx >= targets.length) {
    return { ok: false, error: 'Split input index out of range.' };
  }
  const el = targets[idx];
  if (!el || el.disabled || el.readOnly) {
    return { ok: false, error: 'Split input box is not editable.' };
  }
  el.scrollIntoView({ block: 'center', inline: 'center' });
  el.focus();
  if (el.value) {
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
    setter.call(el, '');
    el.dispatchEvent(new Event('input', { bubbles: true }));
  }
  return { ok: true, idx: idx };
})
"""

_JS_VERIFY_AND_DISPATCH = """
(function(expectedLen) {
  const targets = Array.isArray(window.__agyVaultTargets) && window.__agyVaultTargets.length > 0
    ? window.__agyVaultTargets
    : (window.__agyVaultTarget ? [window.__agyVaultTarget] : []);
  delete window.__agyVaultTargets;
  delete window.__agyVaultTarget;
  if (targets.length === 0) return { ok: false, len: 0 };
  let totalLen = 0;
  for (const el of targets) {
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    totalLen += String(el.value || '').length;
  }
  return {
    ok: totalLen > 0,
    len: totalLen,
    matched: totalLen === expectedLen,
    split_boxes: targets.length > 1 ? targets.length : 0,
  };
})
"""

_JS_SUBMIT_FORM = """
(function() {
  const lastForm = window.__agyVaultLastForm || null;
  delete window.__agyVaultLastForm;
  const pw = Array.from(document.querySelectorAll('input[type="password"]'))
    .find(el => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    });
  const form = lastForm || (pw && pw.form) || document.querySelector('form');
  if (form) {
    const btn = form.querySelector('button[type="submit"], input[type="submit"], button:not([type="button"]):not([type="reset"])');
    if (btn && !btn.disabled) {
      btn.click();
      return { ok: true, method: 'button_click' };
    }
  }
  const btns = Array.from(document.querySelectorAll('button, input[type="submit"]')).filter(b => {
    const r = b.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0 || b.disabled) return false;
    const txt = (b.innerText || b.value || b.getAttribute('aria-label') || '').trim().toLowerCase();
    return /^(sign in|log in|login|submit|continue|next|verify|confirm|ok|proceed|authenticate|unlock)$/.test(txt);
  });
  if (btns.length > 0) {
    btns[0].click();
    return { ok: true, method: 'text_button_click' };
  }
  return { ok: false, method: 'enter_fallback' };
})
"""


class CdpCredentialInjector:
    """Connects to Chromium over CDP and performs domain-pinned blind credential injection."""

    def __init__(self, cdp_url: str, *, timeout_sec: float = 15.0) -> None:
        self.cdp_url = (cdp_url or "").strip().rstrip("/")
        self.timeout_sec = max(5.0, float(timeout_sec))

    @property
    def configured(self) -> bool:
        return bool(self.cdp_url)

    def _list_tabs_sync(self) -> list[dict[str, Any]]:
        url = f"{self.cdp_url}/json/list"
        parsed = urllib.parse.urlparse(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "Host": f"localhost:{port}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception as exc:
            raise CdpError(f"Could not reach Chromium CDP at {self.cdp_url}: {exc}") from exc
        if not isinstance(data, list):
            return []
        return [t for t in data if isinstance(t, dict) and t.get("type") == "page"]

    async def list_open_tabs(self) -> list[dict[str, str]]:
        """List strictly non-sensitive Chromium page tab summaries (id, origin, title)."""
        if not self.configured:
            return []
        tabs = await asyncio.to_thread(self._list_tabs_sync)
        out: list[dict[str, str]] = []
        for t in tabs:
            url = str(t.get("url") or "")
            parsed = urllib.parse.urlparse(url)
            if (parsed.scheme or "").lower() not in ("http", "https"):
                continue
            tid = str(t.get("id") or "").strip()
            if not tid:
                continue
            out.append(
                {
                    "id": tid,
                    "origin": safe_origin(url),
                    "title": str(t.get("title") or "").strip()[:80] or safe_origin(url),
                }
            )
        return out

    def _rewrite_ws_url(self, ws_url: str) -> str:
        """Rewrite Chromium's returned ws://localhost:9222/... to match configured cdp_url host:port."""
        base = urllib.parse.urlparse(self.cdp_url)
        target = urllib.parse.urlparse(ws_url)
        scheme = "wss" if base.scheme == "https" else "ws"
        netloc = base.netloc or target.netloc
        path = target.path or "/"
        query = f"?{target.query}" if target.query else ""
        return f"{scheme}://{netloc}{path}{query}"

    async def _cdp_call(
        self,
        ws: _MinimalWebSocket,
        msg_id: int,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload = {"id": msg_id, "method": method, "params": params or {}}
        await ws.send_text(json.dumps(payload, ensure_ascii=False))
        deadline = time.monotonic() + self.timeout_sec
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise CdpError(f"CDP command {method} timed out.")
            raw = await ws.recv_text(timeout=rem)
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == msg_id:
                if "error" in msg:
                    err_m = (msg["error"] or {}).get("message") or "CDP error"
                    raise CdpError(f"CDP {method} failed: {err_m}")
                return msg.get("result") or {}

    async def _eval_json(
        self, ws: _MinimalWebSocket, next_id: list[int], expression: str
    ) -> Any:
        next_id[0] += 1
        res = await self._cdp_call(
            ws,
            next_id[0],
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": False},
        )
        if res.get("exceptionDetails"):
            raise CdpError("Browser script evaluation error.")
        return (res.get("result") or {}).get("value")

    async def _focus_and_insert(
        self,
        ws: _MinimalWebSocket,
        next_id: list[int],
        *,
        selector: str | None,
        mode: str,
        secret_value: str,
    ) -> int:
        """
        Focus the target input (or split 4-8 box group for totp/otp/pin) and inject via CDP
        Input.insertText without ever placing secret characters inside JS source strings.
        Returns split box count (0 for single input, N for N split boxes).
        """
        sel_json = json.dumps(selector or "")
        mode_json = json.dumps(mode)
        pick = await self._eval_json(
            ws, next_id, f"({_JS_FOCUS_FIELD})({sel_json}, {mode_json})"
        )
        if not isinstance(pick, dict) or not pick.get("ok"):
            err = (pick or {}).get("error") if isinstance(pick, dict) else "Focus failed"
            raise CdpError(str(err))

        is_split = bool(pick.get("split"))
        box_count = int(pick.get("count") or 1)

        if is_split and box_count > 1:
            if len(secret_value) > box_count:
                raise CdpError(
                    f"Code length ({len(secret_value)}) exceeds {box_count} split input boxes."
                )
            for idx, ch in enumerate(secret_value):
                step = await self._eval_json(
                    ws, next_id, f"({_JS_FOCUS_SPLIT_BOX})({idx})"
                )
                if not isinstance(step, dict) or not step.get("ok"):
                    err = (step or {}).get("error") if isinstance(step, dict) else "Split focus failed"
                    raise CdpError(str(err))
                next_id[0] += 1
                await self._cdp_call(ws, next_id[0], "Input.insertText", {"text": ch})
                if idx + 1 < len(secret_value):
                    await asyncio.sleep(0.02)
        else:
            # Re-check activeElement right before inserting text (extra guard for password field!)
            if mode == "password":
                active_ok = await self._eval_json(
                    ws,
                    next_id,
                    "(function(){ const a=document.activeElement; return Boolean(a && a.tagName==='INPUT' && (a.type||'').toLowerCase()==='password'); })()",
                )
                if not active_ok:
                    raise CdpError("Refused: focused element is no longer <input type='password'>.")

            # Inject via real trusted browser Input.insertText (never puts value into page JS source!)
            next_id[0] += 1
            await self._cdp_call(ws, next_id[0], "Input.insertText", {"text": secret_value})

        verify = await self._eval_json(
            ws, next_id, f"({_JS_VERIFY_AND_DISPATCH})({len(secret_value)})"
        )
        if not isinstance(verify, dict) or not verify.get("ok"):
            raise CdpError(f"Failed to fill {mode} field (input remained empty).")
        return box_count if (is_split and box_count > 1) else 0

    async def _submit_active_form(
        self, ws: _MinimalWebSocket, next_id: list[int]
    ) -> bool:
        sub_res = await self._eval_json(ws, next_id, f"({_JS_SUBMIT_FORM})()")
        if isinstance(sub_res, dict) and sub_res.get("ok"):
            return True
        # Fallback: press Enter via CDP on the focused input
        next_id[0] += 1
        await self._cdp_call(
            ws,
            next_id[0],
            "Input.dispatchKeyEvent",
            {
                "type": "keyDown",
                "key": "Enter",
                "code": "Enter",
                "windowsVirtualKeyCode": 13,
                "nativeVirtualKeyCode": 13,
            },
        )
        next_id[0] += 1
        await self._cdp_call(
            ws,
            next_id[0],
            "Input.dispatchKeyEvent",
            {
                "type": "keyUp",
                "key": "Enter",
                "code": "Enter",
                "windowsVirtualKeyCode": 13,
                "nativeVirtualKeyCode": 13,
            },
        )
        return True

    async def blind_fill(
        self,
        *,
        allowed_domains: list[str],
        username: str,
        password: str,
        totp_secret: str = "",
        pin: str = "",
        user_selector: str | None = None,
        pass_selector: str | None = None,
        totp_selector: str | None = None,
        pin_selector: str | None = None,
        fill_username: bool = True,
        fill_password: bool = True,
        fill_totp: bool = False,
        fill_pin: bool = False,
        submit: bool = False,
        tab_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Locate a matching Chromium tab, verify strict domain pinning, inject credentials
        blindly via CDP, and return strictly non-secret confirmation metadata.
        """
        if not self.configured:
            raise CdpError("Chromium CDP is not configured (set chromium_cdp_url in add-on options).")
        if not allowed_domains:
            raise CdpError("Refused: secret has no allowed domains configured for domain pinning.")

        tabs = await asyncio.to_thread(self._list_tabs_sync)
        if not tabs:
            raise CdpError("No open Chromium page tabs found.")

        chosen: dict[str, Any] | None = None
        if tab_id:
            for t in tabs:
                if str(t.get("id") or "") == tab_id:
                    chosen = t
                    break
            if chosen is None:
                raise CdpError(f"Chromium tab {tab_id!r} not found.")
            if not is_url_allowed_for_domains(str(chosen.get("url") or ""), allowed_domains):
                raise CdpError(
                    f"Domain pinning mismatch: tab origin {safe_origin(str(chosen.get('url') or ''))} "
                    f"is not in allowed domains {allowed_domains}."
                )
        else:
            for t in tabs:
                if is_url_allowed_for_domains(str(t.get("url") or ""), allowed_domains):
                    chosen = t
                    break
            if chosen is None:
                open_origins = sorted({safe_origin(str(t.get("url") or "")) for t in tabs})
                raise CdpError(
                    f"Domain pinning mismatch: no open Chromium tab matches allowed domains "
                    f"{allowed_domains} (open origins: {open_origins})."
                )

        raw_ws_url = str(chosen.get("webSocketDebuggerUrl") or "")
        if not raw_ws_url:
            raise CdpError("Selected Chromium tab does not expose webSocketDebuggerUrl.")
        ws_url = self._rewrite_ws_url(raw_ws_url)

        ws = await _MinimalWebSocket.connect(ws_url, timeout=self.timeout_sec)
        next_id = [0]
        filled: list[str] = []
        split_boxes = 0
        submitted = False
        try:
            # Re-verify LIVE window.location.href inside the page (anti-redirect race guard)
            live_url = await self._eval_json(ws, next_id, "window.location.href")
            if not isinstance(live_url, str) or not is_url_allowed_for_domains(live_url, allowed_domains):
                raise CdpError(
                    f"Domain pinning mismatch on live tab: {safe_origin(str(live_url or ''))} "
                    f"not in {allowed_domains}."
                )
            origin = safe_origin(live_url)

            if fill_username and username:
                await self._focus_and_insert(
                    ws, next_id, selector=user_selector, mode="username", secret_value=username
                )
                filled.append("username")

            if fill_password and password:
                await self._focus_and_insert(
                    ws, next_id, selector=pass_selector, mode="password", secret_value=password
                )
                filled.append("password")

            if fill_totp:
                if not totp_secret:
                    raise CdpError("TOTP requested, but this Bitwarden secret has no totp_secret saved.")
                code = generate_totp(totp_secret)
                sb = await self._focus_and_insert(
                    ws, next_id, selector=totp_selector, mode="totp", secret_value=code
                )
                if sb:
                    split_boxes = sb
                filled.append("totp")

            if fill_pin:
                if not pin:
                    raise CdpError("PIN requested, but this Bitwarden secret has no PIN saved.")
                sb = await self._focus_and_insert(
                    ws, next_id, selector=pin_selector, mode="pin", secret_value=pin
                )
                if sb:
                    split_boxes = sb
                filled.append("pin")

            if submit:
                submitted = await self._submit_active_form(ws, next_id)

            res: dict[str, Any] = {
                "ok": True,
                "origin": origin,
                "tab_id": str(chosen.get("id") or ""),
                "filled": filled,
                "submitted": submitted,
            }
            if split_boxes:
                res["split_boxes"] = split_boxes
            return res
        finally:
            await ws.close()

    async def blind_fill_ephemeral_code(
        self,
        *,
        code: str,
        allowed_domains: list[str] | None = None,
        tab_id: str | None = None,
        selector: str | None = None,
        mode: str = "otp",
        submit: bool = True,
    ) -> dict[str, Any]:
        """
        Blind-inject an ephemeral one-time code (SMS/email OTP or temporary PIN) entered in
        the authenticated HA Ingress Vault UI directly into Chromium. Never logged or stored.
        """
        if not self.configured:
            raise CdpError("Chromium CDP is not configured (set chromium_cdp_url in add-on options).")
        clean_code = (code or "").strip()
        if not clean_code or len(clean_code) > 32:
            raise ValueError("One-time code must be 1 to 32 characters.")
        norm_mode = "pin" if str(mode or "").strip().lower() == "pin" else "otp"
        norm_domains = normalize_domains(allowed_domains) if allowed_domains else []
        if not tab_id and not norm_domains:
            raise ValueError("Select a Chromium tab or specify an allowed domain for one-time code injection.")

        tabs = await asyncio.to_thread(self._list_tabs_sync)
        if not tabs:
            raise CdpError("No open Chromium page tabs found.")

        chosen: dict[str, Any] | None = None
        if tab_id:
            for t in tabs:
                if str(t.get("id") or "") == tab_id:
                    chosen = t
                    break
            if chosen is None:
                raise CdpError(f"Chromium tab {tab_id!r} not found.")
            if norm_domains and not is_url_allowed_for_domains(str(chosen.get("url") or ""), norm_domains):
                raise CdpError(
                    f"Domain pinning mismatch: selected tab {safe_origin(str(chosen.get('url') or ''))} "
                    f"is not in {norm_domains}."
                )
        else:
            for t in tabs:
                if is_url_allowed_for_domains(str(t.get("url") or ""), norm_domains):
                    chosen = t
                    break
            if chosen is None:
                open_origins = sorted({safe_origin(str(t.get("url") or "")) for t in tabs})
                raise CdpError(
                    f"Domain pinning mismatch: no open Chromium tab matches {norm_domains} "
                    f"(open origins: {open_origins})."
                )

        chosen_url = str(chosen.get("url") or "")
        expected_origin = safe_origin(chosen_url)
        if expected_origin == "(unknown)":
            raise CdpError("Selected Chromium tab does not have an HTTP/HTTPS origin.")

        raw_ws_url = str(chosen.get("webSocketDebuggerUrl") or "")
        if not raw_ws_url:
            raise CdpError("Selected Chromium tab does not expose webSocketDebuggerUrl.")
        ws_url = self._rewrite_ws_url(raw_ws_url)

        ws = await _MinimalWebSocket.connect(ws_url, timeout=self.timeout_sec)
        next_id = [0]
        try:
            # Anti-redirect race guard: re-verify LIVE window.location.href inside the page
            live_url = await self._eval_json(ws, next_id, "window.location.href")
            live_origin = safe_origin(str(live_url or ""))
            if norm_domains:
                if not isinstance(live_url, str) or not is_url_allowed_for_domains(live_url, norm_domains):
                    raise CdpError(
                        f"Domain pinning mismatch on live tab: {live_origin} not in {norm_domains}."
                    )
            else:
                if live_origin != expected_origin:
                    raise CdpError(
                        f"Tab navigated unexpectedly ({expected_origin} -> {live_origin}); injection aborted."
                    )

            split_boxes = await self._focus_and_insert(
                ws, next_id, selector=selector, mode=norm_mode, secret_value=clean_code
            )
            submitted = await self._submit_active_form(ws, next_id) if submit else False
            res: dict[str, Any] = {
                "ok": True,
                "origin": live_origin,
                "tab_id": str(chosen.get("id") or ""),
                "filled": [norm_mode],
                "submitted": submitted,
            }
            if split_boxes:
                res["split_boxes"] = split_boxes
            return res
        finally:
            del clean_code
            await ws.close()


# ---------------------------------------------------------------------------
# Unified VaultBroker + Unix Domain Socket server for non-root `agy` CLIs
# ---------------------------------------------------------------------------


class VaultBroker:
    """
    Coordinates Bitwarden Secrets Manager (`BwsClient`), Chromium blind injector
    (`CdpCredentialInjector`), pending Telegram requests (`PendingRequestStore`),
    and the restricted Unix socket exposed to non-root `vault-list` / `vault-fill`.
    """

    def __init__(
        self,
        *,
        bws: BwsClient,
        cdp: CdpCredentialInjector,
        pending: PendingRequestStore | None = None,
        socket_path: str = DEFAULT_VAULT_SOCKET,
        on_secret_saved: Callable[[PendingCredentialRequest | None, dict[str, Any]], Awaitable[None]] | None = None,
        on_otp_injected: Callable[[PendingCredentialRequest | None, dict[str, Any]], Awaitable[None]] | None = None,
    ) -> None:
        self.bws = bws
        self.cdp = cdp
        self.pending = pending or PendingRequestStore()
        self.socket_path = socket_path
        self.on_secret_saved = on_secret_saved
        self.on_otp_injected = on_otp_injected
        self._server: asyncio.AbstractServer | None = None

    async def start_socket_server(self) -> None:
        if self._server is not None:
            return
        sock_file = Path(self.socket_path)
        sock_file.parent.mkdir(parents=True, exist_ok=True)
        if sock_file.exists():
            try:
                sock_file.unlink()
            except OSError:
                pass
        self._server = await asyncio.start_unix_server(
            self._handle_unix_client, path=self.socket_path
        )
        # Allow non-root `agy` user to connect to the restricted broker socket
        try:
            os.chmod(self.socket_path, 0o666)
        except OSError as exc:
            log.warning("[vault] chmod 0666 on %s failed: %s", self.socket_path, exc)
        log.info("[vault] Broker Unix socket listening at %s", self.socket_path)

    async def stop_socket_server(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None
        try:
            Path(self.socket_path).unlink(missing_ok=True)
        except OSError:
            pass

    async def save_from_ui(
        self,
        *,
        key: str,
        label: str,
        domains: str | list[str],
        username: str,
        password: str,
        totp_secret: str = "",
        pin: str = "",
        request_id: str = "",
        notify: bool = True,
    ) -> dict[str, Any]:
        """Save credentials from the HA Ingress UI straight to Bitwarden (zero logging)."""
        norm_domains = normalize_domains(domains)
        meta = await self.bws.upsert_login(
            key=key,
            label=label,
            domains=norm_domains,
            username=username,
            password=password,
            totp_secret=totp_secret,
            pin=pin,
        )
        req = self.pending.consume(request_id) if request_id else None
        # Always notify when fulfilling a pending agent request; allow silent batch CSV imports otherwise.
        if self.on_secret_saved is not None and (notify or req is not None):
            try:
                await self.on_secret_saved(req, meta)
            except Exception as exc:
                log.warning("[vault] Post-save callback failed: %s", exc)
        return meta

    async def update_domains_from_ui(
        self,
        *,
        secret_id: str,
        domains: str | list[str],
        label: str | None = None,
    ) -> dict[str, Any]:
        """Update pinned allowed domains (e.g. adding :port) on an existing Bitwarden secret."""
        norm_domains = normalize_domains(domains)
        return await self.bws.update_domains(
            secret_id=secret_id,
            domains=norm_domains,
            label=label,
        )

    async def inject_otp_from_ui(
        self,
        *,
        code: str,
        tab_id: str = "",
        domains: str | list[str] = "",
        selector: str = "",
        mode: str = "otp",
        submit: bool = True,
        request_id: str = "",
    ) -> dict[str, Any]:
        """
        Blind-inject an ephemeral one-time code / PIN from the HA Ingress UI straight into
        Chromium without ever storing it in Bitwarden, disk, logs, or LLM context.
        """
        pending_req = self.pending.get(request_id) if request_id else None
        eff_domains = normalize_domains(domains) if domains else []
        if not eff_domains and pending_req is not None and pending_req.domains:
            eff_domains = list(pending_req.domains)

        res = await self.cdp.blind_fill_ephemeral_code(
            code=code,
            allowed_domains=eff_domains or None,
            tab_id=(tab_id or "").strip() or None,
            selector=(selector or "").strip() or None,
            mode=mode,
            submit=bool(submit),
        )
        consumed = self.pending.consume(request_id) if request_id else None
        log.info(
            "[vault] blind-injected ephemeral %s origin=%s split_boxes=%s submitted=%s",
            res.get("filled"),
            res.get("origin"),
            res.get("split_boxes", 0),
            res.get("submitted"),
        )
        if self.on_otp_injected is not None:
            try:
                await self.on_otp_injected(consumed, res)
            except Exception as exc:
                log.warning("[vault] Post-OTP-inject callback failed: %s", exc)
        return res

    async def handle_broker_request(self, req: dict[str, Any]) -> dict[str, Any]:
        """Handle restricted JSON-RPC requests from non-root `vault-list` / `vault-fill`."""
        action = str(req.get("action") or "").strip().lower()
        try:
            if action == "list":
                if not self.bws.configured:
                    return {
                        "ok": False,
                        "error": "Bitwarden Secrets Manager is not configured (set bws_access_token and bws_project_id in add-on config).",
                    }
                items = await self.bws.list_metadata()
                return {"ok": True, "secrets": items}

            if action == "fill":
                secret_ref = str(req.get("secret") or "").strip()
                if not secret_ref:
                    return {"ok": False, "error": "Missing 'secret' key or ID."}
                meta, payload = await self.bws.get_login_for_injection(secret_ref)
                try:
                    res = await self.cdp.blind_fill(
                        allowed_domains=meta["domains"],
                        username=payload["username"],
                        password=payload["password"],
                        totp_secret=payload["totp_secret"],
                        pin=payload.get("pin", ""),
                        user_selector=req.get("user_selector") or None,
                        pass_selector=req.get("pass_selector") or None,
                        totp_selector=req.get("totp_selector") or None,
                        pin_selector=req.get("pin_selector") or None,
                        fill_username=bool(req.get("fill_username", True)),
                        fill_password=bool(req.get("fill_password", True)),
                        fill_totp=bool(req.get("fill_totp", False)),
                        fill_pin=bool(req.get("fill_pin", False)),
                        submit=bool(req.get("submit", False)),
                        tab_id=req.get("tab_id") or None,
                    )
                    res["secret"] = meta["key"]
                    res["label"] = meta["label"]
                    log.info(
                        "[vault] blind-filled key=%s origin=%s filled=%s split_boxes=%s submitted=%s",
                        meta["key"],
                        res.get("origin"),
                        res.get("filled"),
                        res.get("split_boxes", 0),
                        res.get("submitted"),
                    )
                    return res
                finally:
                    payload.clear()

            return {"ok": False, "error": f"Unsupported broker action: {action!r}"}
        except (BwsError, CdpError, ValueError) as exc:
            log.warning("[vault] broker action=%s failed: %s", action, exc)
            return {"ok": False, "error": str(exc)}
        except Exception:
            log.warning("[vault] broker action=%s failed with unexpected internal error", action)
            return {"ok": False, "error": "Internal vault broker error."}

    async def _handle_unix_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not raw:
                return
            try:
                req = json.loads(raw.decode("utf-8", errors="replace"))
                if not isinstance(req, dict):
                    raise ValueError("Request must be a JSON object.")
            except Exception:
                resp: dict[str, Any] = {"ok": False, "error": "Invalid JSON request."}
            else:
                resp = await self.handle_broker_request(req)
            writer.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
