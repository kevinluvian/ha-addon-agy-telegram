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
    if note:
        try:
            obj = json.loads(note)
            if isinstance(obj, dict):
                if isinstance(obj.get("label"), str) and obj["label"].strip():
                    label = obj["label"].strip()
                domains = normalize_domains(obj.get("domains"))
                has_totp = bool(obj.get("has_totp", False))
        except Exception:
            pass
    return {"label": label, "domains": domains, "has_totp": has_totp}


def _metadata_only_record(raw_item: dict[str, Any]) -> dict[str, Any]:
    """Extract strictly non-sensitive metadata from a `bws` secret JSON object."""
    key = str(raw_item.get("key") or "")
    meta = _parse_secret_note(raw_item.get("note"), key)
    has_totp = meta["has_totp"]
    # Also detect totp_secret presence without ever copying its value
    raw_val = raw_item.get("value")
    if isinstance(raw_val, str) and raw_val.startswith("{"):
        try:
            parsed_val = json.loads(raw_val)
            if isinstance(parsed_val, dict) and str(parsed_val.get("totp_secret") or "").strip():
                has_totp = True
        except Exception:
            pass
    return {
        "id": str(raw_item.get("id") or ""),
        "key": key,
        "label": meta["label"],
        "domains": meta["domains"],
        "has_totp": has_totp,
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

        secret_payload: dict[str, str] = {
            "username": clean_user,
            "password": password,
        }
        if clean_totp:
            secret_payload["totp_secret"] = clean_totp

        note_json = json.dumps(
            {
                "label": clean_label,
                "domains": norm_domains,
                "has_totp": bool(clean_totp),
                "source": "ha-vault-ui",
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        value_json = json.dumps(secret_payload, ensure_ascii=False, separators=(",", ":"))
        scrub = [password, clean_totp, value_json]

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
                "[vault] %s Bitwarden secret key=%s domains=%s has_totp=%s",
                "updated" if updated else "created",
                meta["key"],
                meta["domains"],
                meta["has_totp"],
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


# ---------------------------------------------------------------------------
# Pending Credential Requests (in-memory only, auto-expiring)
# ---------------------------------------------------------------------------


@dataclass
class PendingCredentialRequest:
    request_id: str
    key: str
    label: str
    domains: list[str]
    chat_id: int
    thread_id: int | None = None
    prompt_msg_id: int | None = None
    notify_agent: bool = False
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + DEFAULT_REQUEST_TTL_SEC)

    def to_public_dict(self) -> dict[str, Any]:
        remaining = max(0, int(self.expires_at - time.time()))
        return {
            "request_id": self.request_id,
            "key": self.key,
            "label": self.label,
            "domains": list(self.domains),
            "notify_agent": self.notify_agent,
            "expires_in_sec": remaining,
        }


class PendingRequestStore:
    """In-memory queue of active credential requests created by /vault or agy directives."""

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
        thread_id: int | None = None,
        prompt_msg_id: int | None = None,
        notify_agent: bool = False,
    ) -> PendingCredentialRequest:
        self._sweep()
        norm_key = ""
        if key.strip():
            try:
                norm_key = normalize_secret_key(key)
            except ValueError:
                norm_key = ""
        norm_doms = normalize_domains(domains)
        req_id = secrets.token_urlsafe(16)
        now = time.time()
        req = PendingCredentialRequest(
            request_id=req_id,
            key=norm_key,
            label=(label or norm_key.removeprefix("login/") or "New Login").strip()[:120],
            domains=norm_doms,
            chat_id=chat_id,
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
  function pickElement() {
    if (sel) {
      const el = document.querySelector(sel);
      if (!el) return { ok: false, error: 'Selector not found: ' + sel };
      return { ok: true, el: el };
    }
    const inputs = Array.from(document.querySelectorAll('input')).filter(isVisible);
    if (mode === 'password') {
      const pw = inputs.find(i => (i.type || '').toLowerCase() === 'password');
      if (!pw) return { ok: false, error: 'No visible password input found on page.' };
      return { ok: true, el: pw };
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
      return { ok: true, el: nonPw[0] };
    }
    if (mode === 'totp') {
      const cand = inputs.find(i => {
        const ac = (i.getAttribute('autocomplete') || '').toLowerCase();
        const meta = ((i.name || '') + ' ' + (i.id || '') + ' ' + (i.placeholder || '')).toLowerCase();
        return ac === 'one-time-code' || /totp|otp|2fa|mfa|code|token/.test(meta);
      });
      if (!cand) return { ok: false, error: 'No visible TOTP/OTP input found.' };
      return { ok: true, el: cand };
    }
    return { ok: false, error: 'Unknown mode' };
  }
  const picked = pickElement();
  if (!picked.ok) return picked;
  const el = picked.el;
  if (!isVisible(el)) return { ok: false, error: 'Target input is not visible or editable.' };
  const tag = (el.tagName || '').toLowerCase();
  if (tag !== 'input') return { ok: false, error: 'Target element must be an <input>.' };
  const inputType = (el.type || 'text').toLowerCase();
  if (mode === 'password' && inputType !== 'password') {
    return { ok: false, error: 'Refused: password target must be <input type="password"> (got type=' + inputType + ').' };
  }
  el.scrollIntoView({ block: 'center', inline: 'center' });
  el.focus();
  // Clear any existing value using React/Vue-compatible native setter
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
  setter.call(el, '');
  el.dispatchEvent(new Event('input', { bubbles: true }));
  window.__agyVaultTarget = el;
  return { ok: true, type: inputType };
})
"""

_JS_VERIFY_AND_DISPATCH = """
(function(expectedLen) {
  const el = window.__agyVaultTarget;
  delete window.__agyVaultTarget;
  if (!el) return { ok: false, len: 0 };
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
  return { ok: el.value.length > 0, len: el.value.length, matched: el.value.length === expectedLen };
})
"""

_JS_SUBMIT_FORM = """
(function() {
  const pw = Array.from(document.querySelectorAll('input[type="password"]'))
    .find(el => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    });
  const form = (pw && pw.form) || document.querySelector('form');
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
    return /^(sign in|log in|login|submit|continue|next|verify)$/.test(txt);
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
    ) -> None:
        sel_json = json.dumps(selector or "")
        mode_json = json.dumps(mode)
        pick = await self._eval_json(
            ws, next_id, f"({_JS_FOCUS_FIELD})({sel_json}, {mode_json})"
        )
        if not isinstance(pick, dict) or not pick.get("ok"):
            err = (pick or {}).get("error") if isinstance(pick, dict) else "Focus failed"
            raise CdpError(str(err))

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

    async def blind_fill(
        self,
        *,
        allowed_domains: list[str],
        username: str,
        password: str,
        totp_secret: str = "",
        user_selector: str | None = None,
        pass_selector: str | None = None,
        totp_selector: str | None = None,
        fill_username: bool = True,
        fill_password: bool = True,
        fill_totp: bool = False,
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
                await self._focus_and_insert(
                    ws, next_id, selector=totp_selector, mode="totp", secret_value=code
                )
                filled.append("totp")

            if submit:
                sub_res = await self._eval_json(ws, next_id, f"({_JS_SUBMIT_FORM})()")
                if isinstance(sub_res, dict) and sub_res.get("ok"):
                    submitted = True
                else:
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
                    submitted = True

            return {
                "ok": True,
                "origin": origin,
                "tab_id": str(chosen.get("id") or ""),
                "filled": filled,
                "submitted": submitted,
            }
        finally:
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
    ) -> None:
        self.bws = bws
        self.cdp = cdp
        self.pending = pending or PendingRequestStore()
        self.socket_path = socket_path
        self.on_secret_saved = on_secret_saved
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
        request_id: str = "",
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
        )
        req = self.pending.consume(request_id) if request_id else None
        if self.on_secret_saved is not None:
            try:
                await self.on_secret_saved(req, meta)
            except Exception as exc:
                log.warning("[vault] Post-save callback failed: %s", exc)
        return meta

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
                        user_selector=req.get("user_selector") or None,
                        pass_selector=req.get("pass_selector") or None,
                        totp_selector=req.get("totp_selector") or None,
                        fill_username=bool(req.get("fill_username", True)),
                        fill_password=bool(req.get("fill_password", True)),
                        fill_totp=bool(req.get("fill_totp", False)),
                        submit=bool(req.get("submit", False)),
                        tab_id=req.get("tab_id") or None,
                    )
                    res["secret"] = meta["key"]
                    res["label"] = meta["label"]
                    log.info(
                        "[vault] blind-filled key=%s origin=%s filled=%s submitted=%s",
                        meta["key"],
                        res.get("origin"),
                        res.get("filled"),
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
