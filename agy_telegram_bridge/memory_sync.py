#!/usr/bin/env python3
"""
Persistent Memory, Session State Store & Conflict-Safe Git Sync for
Antigravity Telegram Bridge.

Zero third-party dependencies (Python 3.11+ stdlib only).
100% generic & public-safe — contains no personal house details, URLs, or secrets.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import Any, Awaitable, Callable

log = logging.getLogger("agy-telegram-bridge.memory")

CORE_SOFT_LIMIT_BYTES = 2800
CORE_HARD_LIMIT_BYTES = 3000

DEFAULT_GITATTRIBUTES = (
    "CORE.md merge=union\n"
    "inbox/*.md merge=union\n"
)

DEFAULT_AGENTS_MD = """\
# Shared Persistent Memory

@[Memory Protocol](PROTOCOL.md)

@[Core Memory](CORE.md)

## On-Demand Memory Files
- Topic notes: `topics/` (read only when relevant to the user's request)
- Recent captures: `inbox/`
- Consolidated history: `archive/`
"""

DEFAULT_PROTOCOL_MD = """\
# Memory Protocol

- `CORE.md` is loaded on every turn; keep it compact (<= 3,000 bytes / ~750 tokens).
- Store detailed references, room/device maps, or long notes in `topics/<topic>.md` and read on demand.
- Append new durable facts, user preferences, routines, or corrections as dated single-line bullets (`- [YYYY-MM-DD] ...`) in `inbox/ha-bot-YYYY-MM.md` (and update `CORE.md` or `topics/<topic>.md` directly when replacing an outdated fact).
- Apply remembered facts silently without announcing "according to my memory".
- **Group chat privacy wall:** Never reveal or write private personal memory, routines, occupancy, or home status in group chats unless the owner explicitly asks.
- **Secret ban:** Never store tokens, passwords, API keys, JWTs, or private keys in any memory file.
"""

DEFAULT_CORE_MD = """\
# Core Memory

<!-- Keep compact (<= 3,000 bytes). Put detailed notes in topics/<topic>.md. -->

## Owner & Preferences

## Active Context

## Quick Notes
"""

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("telegram_bot_token", re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("github_pat", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "openai_api_key",
        re.compile(
            r"\bsk-(?:(?:proj|live|test|svcacct|admin|ant)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,})\b"
        ),
    ),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("bitwarden_bws_token", re.compile(r"\b0\.[0-9a-fA-F-]{36}\.[A-Za-z0-9+/=_-]{16,}:[A-Za-z0-9+/=_-]{16,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

_CONFLICT_MARKER_RE = re.compile(r"^(?:<<<<<<<|=======|>>>>>>>)(?:\s|$)", re.MULTILINE)


def resolve_agy_ugid() -> tuple[int, int] | None:
    """
    Resolve `(uid, gid)` for non-root `agy` subprocess privilege drop.
    Active only when the bridge runs as root (`euid == 0`) and `AGY_RUN_AS_USER` is set.
    """
    run_as = os.environ.get("AGY_RUN_AS_USER", "").strip()
    if not run_as:
        return None
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return None
    try:
        import pwd

        pw = pwd.getpwnam(run_as)
        if pw.pw_uid == 0:
            return None
        return (pw.pw_uid, pw.pw_gid)
    except Exception:
        return None


def agy_subprocess_user_kwargs() -> dict[str, Any]:
    """Return `user`/`group`/`extra_groups` kwargs for asyncio.create_subprocess_exec when root."""
    ugid = resolve_agy_ugid()
    if ugid is None:
        return {}
    uid, gid = ugid
    return {"user": uid, "group": gid, "extra_groups": []}


def chown_for_agy(path: Path, *, recursive: bool = False) -> None:
    """Ensure files created by the root bridge inside agy's workspace remain owned by agy.

    Never follows symlinks (skips symlink targets and passes `follow_symlinks=False`)
    so a symlink planted inside the workspace cannot trick root into chowning host files.
    """
    ugid = resolve_agy_ugid()
    if ugid is None:
        return
    uid, gid = ugid
    try:
        st = os.lstat(path)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode):
        log.warning("Refusing to chown symlink path: %s", path)
        return
    try:
        os.chown(path, uid, gid, follow_symlinks=False)
    except OSError:
        return
    if recursive and stat.S_ISDIR(st.st_mode):
        for root, dirs, files in os.walk(path, followlinks=False):
            safe_dirs: list[str] = []
            for d in dirs:
                dp = os.path.join(root, d)
                try:
                    dst = os.lstat(dp)
                except OSError:
                    continue
                if stat.S_ISLNK(dst.st_mode):
                    log.warning("Skipping symlink directory during recursive chown: %s", dp)
                    continue
                safe_dirs.append(d)
                try:
                    os.chown(dp, uid, gid, follow_symlinks=False)
                except OSError:
                    pass
            dirs[:] = safe_dirs
            for f in files:
                fp = os.path.join(root, f)
                try:
                    fst = os.lstat(fp)
                except OSError:
                    continue
                if stat.S_ISLNK(fst.st_mode):
                    log.warning("Skipping symlink file during recursive chown: %s", fp)
                    continue
                try:
                    os.chown(fp, uid, gid, follow_symlinks=False)
                except OSError:
                    pass


def scan_for_secrets(text: str, extra_secrets: list[str] | None = None) -> list[str]:
    """Scan text for common credential/token patterns and explicit runtime secrets.

    Returns a deduplicated list of matched secret category names (never the secret values).
    """
    if not text:
        return []

    hits: list[str] = []
    seen: set[str] = set()

    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            if label not in seen:
                seen.add(label)
                hits.append(label)

    if extra_secrets:
        for secret in extra_secrets:
            if not secret:
                continue
            s = secret.strip()
            if len(s) >= 8 and s in text:
                if "runtime_secret" not in seen:
                    seen.add("runtime_secret")
                    hits.append("runtime_secret")
                break

    return hits


def _atomic_write_text(path: Path, content: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp_path, mode)
        else:
            # Memory/workspace files written by root bridge should stay editable by non-root agy
            chown_for_agy(tmp_path)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _sanitize_text(text: str, secrets: list[str]) -> str:
    out = text
    for sec in secrets:
        s = (sec or "").strip()
        if len(s) >= 6 and s in out:
            out = out.replace(s, "[REDACTED]")
    return out


class SessionStateStore:
    """Thread-safe, atomic JSON persistence for per-(chat_id:thread_id) session metadata."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._load()

    @staticmethod
    def session_key(chat_id: int, thread_id: int | None = None) -> str:
        return f"{chat_id}:{thread_id or 0}"

    def _load(self) -> None:
        with self._lock:
            if not self.path.exists():
                self._sessions = {}
                return
            try:
                raw = self.path.read_text(encoding="utf-8")
                data = json.loads(raw)
                if not isinstance(data, dict):
                    raise ValueError("Root JSON is not an object")
                sessions = data.get("sessions")
                if sessions is None:
                    sessions = data.get("chats", {})
                if not isinstance(sessions, dict):
                    raise ValueError("sessions field is not an object")
                self._sessions = {
                    str(k): dict(v) for k, v in sessions.items() if isinstance(v, dict)
                }
            except Exception as exc:
                log.warning("Failed to load %s (%s); starting fresh state store", self.path, exc)
                try:
                    backup = self.path.with_suffix(self.path.suffix + ".corrupt")
                    shutil.copy2(self.path, backup)
                except OSError:
                    pass
                self._sessions = {}

    def _save_locked(self) -> None:
        payload = {
            "version": 1,
            "updated_at": time.time(),
            "sessions": self._sessions,
        }
        try:
            _atomic_write_text(
                self.path,
                json.dumps(payload, indent=2, sort_keys=True) + "\n",
                mode=0o600,
            )
        except OSError as exc:
            log.warning("Failed to persist session state to %s (%s); keeping in-memory state", self.path, exc)

    def get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._sessions.get(str(key))
            return dict(entry) if entry is not None else None

    def set(self, key: str, data: dict[str, Any], *, merge: bool = True) -> dict[str, Any]:
        k = str(key)
        with self._lock:
            if merge and k in self._sessions:
                entry = dict(self._sessions[k])
                entry.update(data)
            else:
                entry = dict(data)
            entry.setdefault("conversation_id", None)
            entry.setdefault("model", "")
            entry.setdefault("effort", "")
            entry.setdefault("turns", 0)
            entry.setdefault("last_active_ts", time.time())
            entry.setdefault("last_latency_ms", None)
            entry.setdefault("avg_latency_ms", None)
            self._sessions[k] = entry
            self._save_locked()
            return dict(entry)

    def record_turn(
        self,
        key: str,
        *,
        conversation_id: str | None = None,
        model: str | None = None,
        effort: str | None = None,
        latency_ms: float | None = None,
        turns: int | None = None,
    ) -> dict[str, Any]:
        """Update session state after a completed turn, maintaining rolling latency stats."""
        k = str(key)
        with self._lock:
            entry = dict(self._sessions.get(k) or {})
            if conversation_id is not None:
                entry["conversation_id"] = conversation_id
            if model is not None:
                entry["model"] = model
            if effort is not None:
                entry["effort"] = effort
            if turns is not None:
                entry["turns"] = int(turns)
            else:
                entry["turns"] = int(entry.get("turns") or 0) + 1
            entry["last_active_ts"] = time.time()

            if latency_ms is not None:
                samples = int(entry.get("latency_samples") or 0)
                prev_avg = entry.get("avg_latency_ms")
                if prev_avg is None or samples <= 0:
                    new_avg = float(latency_ms)
                    samples = 1
                else:
                    samples += 1
                    new_avg = ((float(prev_avg) * (samples - 1)) + float(latency_ms)) / samples
                entry["last_latency_ms"] = round(float(latency_ms), 1)
                entry["avg_latency_ms"] = round(new_avg, 1)
                entry["latency_samples"] = samples

            return self.set(k, entry, merge=False)

    def delete(self, key: str) -> bool:
        k = str(key)
        with self._lock:
            if k not in self._sessions:
                return False
            del self._sessions[k]
            self._save_locked()
            return True

    def all_sessions(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {k: dict(v) for k, v in self._sessions.items()}

    def most_recent_key(self, max_age_sec: float | None = None) -> str | None:
        now = time.time()
        with self._lock:
            best_key: str | None = None
            best_ts = -1.0
            for k, entry in self._sessions.items():
                ts = float(entry.get("last_active_ts") or 0.0)
                if max_age_sec is not None and (now - ts) > max_age_sec:
                    continue
                if ts > best_ts:
                    best_ts = ts
                    best_key = k
            return best_key


_GENERIC_URL_USERNAMES = frozenset({"git", "x-access-token", "oauth2", "token", "user", "bot", "botuser"})


def _normalize_repo_url(repo: str) -> tuple[str, list[str], bool]:
    """Normalize repo specifier to a clean URL without embedded credentials.

    Returns (clean_url, stripped_secrets, had_userinfo).
    """
    r = (repo or "").strip()
    if not r:
        return ("", [], False)
    if r.startswith(("https://", "http://")):
        parsed = urllib.parse.urlsplit(r)
        if parsed.username is not None or parsed.password is not None:
            log.warning(
                "Stripped embedded credentials from memory_sync_repo URL; "
                "use memory_sync_token option instead."
            )
            host = parsed.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            netloc = f"{host}:{parsed.port}" if parsed.port else host
            clean = urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
            stripped: list[str] = []
            if parsed.password:
                stripped.append(parsed.password)
                unq = urllib.parse.unquote(parsed.password)
                if unq and unq != parsed.password:
                    stripped.append(unq)
            if parsed.username:
                unq_u = urllib.parse.unquote(parsed.username)
                # Username-only URLs (https://<PAT>@github.com/u/r.git) or non-generic usernames carry tokens
                if parsed.password is None or unq_u.lower() not in _GENERIC_URL_USERNAMES:
                    if unq_u.lower() not in _GENERIC_URL_USERNAMES:
                        stripped.append(parsed.username)
                        if unq_u and unq_u != parsed.username:
                            stripped.append(unq_u)
            return (clean, list(dict.fromkeys(stripped)), True)
        return (r, [], False)
    if r.startswith(("ssh://", "git@", "file://", "/")):
        return (r, [], False)
    r = r.removesuffix(".git").strip("/")
    return (f"https://github.com/{r}.git", [], False)


class MemoryManager:
    """Manages local persistent memory, secret scanning, git sync, and nightly consolidation."""

    STALE_INDEX_LOCK_SEC: float = 60.0

    def __init__(
        self,
        memory_dir: Path,
        protocol_template: Path | None = None,
        repo: str = "",
        token: str = "",
        branch: str = "main",
        sync_interval_sec: int = 300,
        dream_hour: int = 4,
        dream_model: str = "gemini-4-hydrogen-medium",
        extra_secrets: list[str] | None = None,
        agy_mode: str | None = None,
    ) -> None:
        self.memory_dir = Path(memory_dir).expanduser().resolve()
        self.protocol_template = Path(protocol_template) if protocol_template else None
        self.repo_url, stripped_creds, had_userinfo = _normalize_repo_url(repo)
        self.repo = self.repo_url if had_userinfo else (repo or "").strip()
        self.token = (token or "").strip()
        self.branch = (branch or "main").strip() or "main"
        self.sync_interval_sec = max(30, int(sync_interval_sec))
        self.dream_hour = int(dream_hour)
        self.dream_model = (dream_model or "gemini-4-hydrogen-medium").strip()
        self.agy_mode = (
            agy_mode if agy_mode is not None else os.environ.get("AGY_MODE", "turbo")
        ).strip().lower() or "turbo"

        collected_secrets: list[str] = []
        if extra_secrets:
            collected_secrets.extend(s for s in extra_secrets if s)
        for env_key in ("TELEGRAM_BOT_TOKEN", "SUPERVISOR_TOKEN", "MEMORY_SYNC_TOKEN"):
            val = os.environ.get(env_key, "").strip()
            if val:
                collected_secrets.append(val)
        if self.token:
            collected_secrets.append(self.token)
        if stripped_creds:
            collected_secrets.extend(stripped_creds)
        self._extra_secrets: list[str] = list(dict.fromkeys(collected_secrets))

        self._git_lock = threading.RLock()
        self._sync_async_lock: asyncio.Lock | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._askpass_dir: Path | None = None
        self._askpass_script: Path | None = None

        self.last_sync_ts: float | None = None
        self.last_sync_status: str = "disabled" if not self.sync_enabled else "not synced yet"
        self.last_commit: str = ""

        self._push_task: asyncio.Task[None] | None = None
        self._bg_tasks: list[asyncio.Task[None]] = []
        self._stop_event: asyncio.Event | None = None
        self._on_alert: Callable[[str], Awaitable[None] | None] | None = None
        self._is_busy: Callable[[], bool] | None = None
        self._dreaming: bool = False
        self._last_dream_date: str = ""
        self._last_maintenance_ts: float = 0.0
        self._last_alert_hash: str = ""
        self._last_alert_ts: float = 0.0
        self._consecutive_sync_failures: int = 0
        self._next_retry_ts: float = 0.0

    @property
    def sync_enabled(self) -> bool:
        return bool(self.repo_url)

    @property
    def core_path(self) -> Path:
        return self.memory_dir / "CORE.md"

    @property
    def protocol_path(self) -> Path:
        return self.memory_dir / "PROTOCOL.md"

    @property
    def agents_path(self) -> Path:
        return self.memory_dir / "AGENTS.md"

    @property
    def topics_dir(self) -> Path:
        return self.memory_dir / "topics"

    @property
    def inbox_dir(self) -> Path:
        return self.memory_dir / "inbox"

    @property
    def archive_dir(self) -> Path:
        return self.memory_dir / "archive"

    # ------------------------------------------------------------------
    # Git helpers (never write token to .git/config or remote URLs)
    # ------------------------------------------------------------------

    def _ensure_askpass_script(self) -> Path | None:
        if not self.token:
            return None
        if self._askpass_script and self._askpass_script.exists():
            return self._askpass_script
        tmp_dir = Path(tempfile.mkdtemp(prefix="agy-git-askpass-"))
        os.chmod(tmp_dir, stat.S_IRWXU)
        script = tmp_dir / "askpass.sh"
        script.write_text(
            "#!/bin/sh\n"
            "case \"$1\" in\n"
            "  *Username*|*username*) printf '%s\\n' 'x-access-token' ;;\n"
            "  *) printf '%s\\n' \"${MEMORY_SYNC_TOKEN:-}\" ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        os.chmod(script, stat.S_IRWXU)
        self._askpass_dir = tmp_dir
        self._askpass_script = script
        return script

    def _cleanup_askpass(self) -> None:
        if self._askpass_dir and self._askpass_dir.exists():
            try:
                shutil.rmtree(self._askpass_dir, ignore_errors=True)
            except OSError:
                pass
        self._askpass_dir = None
        self._askpass_script = None

    def _git_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        env.setdefault("GIT_AUTHOR_NAME", os.environ.get("MEMORY_GIT_AUTHOR_NAME", "Antigravity HA Bot"))
        env.setdefault("GIT_AUTHOR_EMAIL", os.environ.get("MEMORY_GIT_AUTHOR_EMAIL", "agy-bot@local"))
        env.setdefault("GIT_COMMITTER_NAME", env["GIT_AUTHOR_NAME"])
        env.setdefault("GIT_COMMITTER_EMAIL", env["GIT_AUTHOR_EMAIL"])
        if self.token:
            askpass = self._ensure_askpass_script()
            if askpass is not None:
                env["GIT_ASKPASS"] = str(askpass)
                env["MEMORY_SYNC_TOKEN"] = self.token
        return env

    def _run_git(
        self,
        args: list[str],
        *,
        cwd: Path | None = None,
        timeout: int = 45,
        check: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        target_cwd = str(cwd or self.memory_dir)
        proc = subprocess.run(
            ["git", "-c", f"safe.directory={target_cwd}", *args],
            cwd=target_cwd,
            env=self._git_env(),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if args and args[0] in ("init", "clone", "pull", "rebase", "merge", "checkout", "reset", "commit", "add"):
            chown_for_agy(Path(target_cwd), recursive=True)
        if check and proc.returncode != 0:
            err = _sanitize_text((proc.stderr or proc.stdout or "").strip(), self._extra_secrets)
            raise RuntimeError(f"git {' '.join(args)} failed (rc={proc.returncode}): {err}")
        return proc

    def _has_git_repo(self) -> bool:
        return (self.memory_dir / ".git").exists()

    def _ensure_scaffold_files(self) -> None:
        self.memory_dir.mkdir(parents=True, exist_ok=True)
        self.topics_dir.mkdir(parents=True, exist_ok=True)
        self.inbox_dir.mkdir(parents=True, exist_ok=True)
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        (self.memory_dir / ".agents" / "rules").mkdir(parents=True, exist_ok=True)
        (self.memory_dir / ".agents" / "skills").mkdir(parents=True, exist_ok=True)

        # .gitattributes with merge=union for CORE.md and inbox/*.md
        ga_path = self.memory_dir / ".gitattributes"
        if ga_path.exists():
            existing = ga_path.read_text(encoding="utf-8", errors="replace")
            additions: list[str] = []
            for rule in ("CORE.md merge=union", "inbox/*.md merge=union"):
                if rule not in existing:
                    additions.append(rule)
            if additions:
                sep = "" if existing.endswith("\n") or not existing else "\n"
                _atomic_write_text(ga_path, existing + sep + "\n".join(additions) + "\n")
        else:
            _atomic_write_text(ga_path, DEFAULT_GITATTRIBUTES)

        if not self.protocol_path.exists():
            if self.protocol_template and self.protocol_template.exists():
                content = self.protocol_template.read_text(encoding="utf-8")
            else:
                content = DEFAULT_PROTOCOL_MD
            _atomic_write_text(self.protocol_path, content)

        if not self.core_path.exists():
            _atomic_write_text(self.core_path, DEFAULT_CORE_MD)

        if not self.agents_path.exists():
            _atomic_write_text(self.agents_path, DEFAULT_AGENTS_MD)

    @staticmethod
    def _is_placeholder_core(text: str) -> bool:
        stripped = text.strip()
        if stripped in ("", "# Core Memory", DEFAULT_CORE_MD.strip()):
            return True
        meaningful = [
            ln.strip()
            for ln in stripped.splitlines()
            if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("<!--")
        ]
        return len(meaningful) == 0

    def _snapshot_local_files(self) -> dict[str, str]:
        """Snapshot pre-existing markdown files before cloning a remote repo."""
        snap: dict[str, str] = {}
        if not self.memory_dir.exists():
            return snap
        for p in sorted(self.memory_dir.rglob("*.md")):
            if ".git" in p.parts:
                continue
            rel = p.relative_to(self.memory_dir).as_posix()
            try:
                snap[rel] = p.read_text(encoding="utf-8")
            except OSError:
                pass
        return snap

    def _merge_preserved_local_files(self, snapshot: dict[str, str]) -> None:
        if not snapshot:
            return
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        for rel, local_text in snapshot.items():
            if rel == "CORE.md" and self._is_placeholder_core(local_text):
                continue
            dest = self.memory_dir / rel
            if not dest.exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                _atomic_write_text(dest, local_text)
                continue
            remote_text = dest.read_text(encoding="utf-8", errors="replace")
            if remote_text.strip() == local_text.strip():
                continue
            # Preserve unique local bullets without clobbering remote canonical files
            if rel in ("PROTOCOL.md", "AGENTS.md"):
                continue
            local_lines = [ln for ln in local_text.splitlines() if ln.strip().startswith("- ")]
            unique_lines = [ln for ln in local_lines if ln not in remote_text]
            if unique_lines:
                migrated = self.inbox_dir / f"local-migrated-{ts}.md"
                header = f"# Migrated Local Memory ({ts})\n\nSource: `{rel}`\n\n"
                existing = migrated.read_text(encoding="utf-8") if migrated.exists() else header
                _atomic_write_text(migrated, existing + "\n".join(unique_lines) + "\n")

    def _attach_or_clone_remote(self) -> None:
        """Clone configured remote repo into memory_dir while preserving pre-existing local files safely."""
        if not self.sync_enabled:
            return

        if self._has_git_repo():
            # Keep origin URL clean & up to date (never containing token)
            res = self._run_git(["remote", "get-url", "origin"])
            if res.returncode != 0:
                self._run_git(["remote", "add", "origin", self.repo_url])
            elif res.stdout.strip() != self.repo_url:
                self._run_git(["remote", "set-url", "origin", self.repo_url])
            self._run_git(["config", "pull.rebase", "true"])
            return

        snapshot = self._snapshot_local_files()
        parent = self.memory_dir.parent
        parent.mkdir(parents=True, exist_ok=True)
        clone_tmp = Path(tempfile.mkdtemp(prefix=".memory-clone-", dir=str(parent)))
        backup_dir: Path | None = None
        try:
            res = self._run_git(
                ["clone", "--branch", self.branch, "--single-branch", self.repo_url, str(clone_tmp)],
                cwd=parent,
                timeout=60,
            )
            if res.returncode != 0:
                # Fallback for empty remote or non-matching initial branch
                shutil.rmtree(clone_tmp, ignore_errors=True)
                clone_tmp.mkdir(parents=True, exist_ok=True)
                res2 = self._run_git(["clone", self.repo_url, str(clone_tmp)], cwd=parent, timeout=60)
                if res2.returncode != 0:
                    err = _sanitize_text((res2.stderr or res2.stdout).strip(), self._extra_secrets)
                    log.warning("Could not clone memory repo %s (%s); operating locally for now", self.repo, err)
                    self.last_sync_status = f"clone failed (offline/auth): {err[:160]}"
                    return
                # Ensure desired branch name on empty repo
                self._run_git(["checkout", "-B", self.branch], cwd=clone_tmp)

            # Crash-safe swap: rename existing memory_dir to a sibling backup before moving clone in;
            # restore backup automatically if the move or merge fails.
            if self.memory_dir.exists():
                backup_dir = parent / f".memory-bak-{int(time.time())}-{os.getpid()}"
                os.replace(self.memory_dir, backup_dir)
            try:
                shutil.move(str(clone_tmp), str(self.memory_dir))
                self._run_git(["config", "pull.rebase", "true"])
                self._merge_preserved_local_files(snapshot)
            except BaseException:
                if self.memory_dir.exists():
                    shutil.rmtree(self.memory_dir, ignore_errors=True)
                if backup_dir is not None and backup_dir.exists():
                    os.replace(backup_dir, self.memory_dir)
                raise

            if backup_dir is not None and backup_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)
                backup_dir = None

            self.last_sync_status = "cloned"
            self.last_sync_ts = time.time()
        finally:
            if clone_tmp.exists():
                shutil.rmtree(clone_tmp, ignore_errors=True)

    def ensure_initialized(self) -> None:
        """Ensure memory workspace, scaffold files, and optional git remote are ready."""
        with self._git_lock:
            self.memory_dir.mkdir(parents=True, exist_ok=True)
            if self.sync_enabled:
                self._attach_or_clone_remote()
            self._ensure_scaffold_files()
            if self.sync_enabled and self._has_git_repo():
                # Ensure branch exists locally and pull latest if already cloned previously
                head = self._run_git(["rev-parse", "--abbrev-ref", "HEAD"])
                if head.returncode == 0:
                    cur_branch = head.stdout.strip()
                    if cur_branch == "HEAD":
                        self._run_git(["checkout", "-B", self.branch])
                self._refresh_head_commit()

    def _refresh_head_commit(self) -> None:
        if not self._has_git_repo():
            return
        res = self._run_git(["rev-parse", "--short", "HEAD"])
        if res.returncode == 0:
            self.last_commit = res.stdout.strip()

    # ------------------------------------------------------------------
    # Instant zero-LLM memory operations
    # ------------------------------------------------------------------

    _BULLET_PREFIX_RE = re.compile(r"^[-*]\s+(?:\[\d{4}-\d{2}-\d{2}(?:\s+[^\]]+)?\]\s+)?")
    _TABLE_SEP_RE = re.compile(r"^[\s|:-]+$")

    @classmethod
    def _normalize_bullet_body(cls, line: str) -> str:
        stripped = line.strip()
        body = cls._BULLET_PREFIX_RE.sub("", stripped)
        return " ".join(body.lower().split())

    @classmethod
    def _has_exact_bullet(cls, text: str, normalized_fact: str) -> bool:
        for ln in text.splitlines():
            s = ln.strip()
            if not s or s.startswith(("#", "<!--", "|")):
                continue
            if s.startswith(("- ", "* ")) and cls._normalize_bullet_body(s) == normalized_fact:
                return True
        return False

    def _current_inbox_path(self, now: datetime | None = None) -> Path:
        dt = now or datetime.now()
        return self.inbox_dir / f"ha-bot-{dt.strftime('%Y-%m')}.md"

    def _maybe_schedule_push(self, reason: str) -> None:
        if not self.sync_enabled:
            return
        try:
            asyncio.get_running_loop()
            self.schedule_push(reason=reason)
        except RuntimeError:
            loop = self._loop
            if loop is not None and not loop.is_closed():
                loop.call_soon_threadsafe(self.schedule_push, reason)

    def remember(self, fact: str) -> str:
        """Instantly save a fact to inbox (and CORE.md if under soft byte budget)."""
        cleaned = " ".join((fact or "").strip().splitlines()).strip()
        if not cleaned:
            return "Nothing to remember — please provide a fact."

        secret_hits = scan_for_secrets(cleaned, self._extra_secrets)
        if secret_hits:
            return (
                f"Refused to save memory: detected potential secret ({', '.join(secret_hits)}). "
                "Credentials and tokens must never be stored in memory."
            )

        norm_fact = " ".join(cleaned.lower().split())

        with self._git_lock:
            self._ensure_scaffold_files()
            now = datetime.now()
            date_str = now.strftime("%Y-%m-%d")
            bullet = f"- [{date_str}] {cleaned}\n"

            # 1. Always append to conflict-free monthly inbox (exact normalized bullet dedup)
            inbox_path = self._current_inbox_path(now)
            if inbox_path.exists():
                inbox_text = inbox_path.read_text(encoding="utf-8", errors="replace")
            else:
                inbox_text = f"# HA Bot Memory Inbox ({now.strftime('%Y-%m')})\n\n"
            if not self._has_exact_bullet(inbox_text, norm_fact):
                sep = "" if inbox_text.endswith("\n") or not inbox_text else "\n"
                _atomic_write_text(inbox_path, inbox_text + sep + bullet)

            # 2. Also add to CORE.md if under soft cap (2800 B) and exact bullet not already present
            core_text = self.core_path.read_text(encoding="utf-8", errors="replace")
            core_bytes = len(core_text.encode("utf-8"))
            bullet_bytes = len(bullet.encode("utf-8"))

            if self._has_exact_bullet(core_text, norm_fact):
                self._maybe_schedule_push("remember")
                return f"Already in core memory ({core_bytes} / {CORE_HARD_LIMIT_BYTES} B)."

            if core_bytes + bullet_bytes <= CORE_SOFT_LIMIT_BYTES:
                if "## Quick Notes" in core_text:
                    idx = core_text.index("## Quick Notes") + len("## Quick Notes")
                    # Insert at the end of the Quick Notes section (before next ## heading or EOF)
                    next_h = core_text.find("\n## ", idx)
                    if next_h == -1:
                        sep = "" if core_text.endswith("\n") else "\n"
                        new_core = core_text + sep + bullet
                    else:
                        before = core_text[:next_h]
                        after = core_text[next_h:]
                        sep = "" if before.endswith("\n") else "\n"
                        new_core = before + sep + bullet + after
                else:
                    sep = "" if core_text.endswith("\n") or not core_text else "\n"
                    new_core = core_text + sep + "\n## Quick Notes\n" + bullet
                _atomic_write_text(self.core_path, new_core)
                new_bytes = len(new_core.encode("utf-8"))
                self._maybe_schedule_push("remember")
                return f"Saved to core memory & inbox ({new_bytes} / {CORE_HARD_LIMIT_BYTES} B)."

            self._maybe_schedule_push("remember")
            return (
                f"Saved to {inbox_path.name} — core memory is near its budget "
                f"({core_bytes} / {CORE_HARD_LIMIT_BYTES} B) and will consolidate on next /memory dream."
            )

    def forget(
        self,
        keyword: str,
        *,
        dry_run: bool = False,
        force: bool = False,
        include_archive: bool = True,
    ) -> tuple[int, list[str]]:
        """Case-insensitively match/remove lines containing literal `keyword` from memory files.

        Safety rules:
        - Keywords shorter than 3 chars are refused on real deletion unless `force=True`
          (previews via `dry_run=True` still list matches so callers can prompt confirmation).
        - Protects headings, HTML comments, and Markdown table header/row/separator lines.
        - In `topics/*.md`, only bullet lines (`- ` / `* `) are eligible so reference tables/prose stay safe.
        - Also scans `archive/*.md` when `include_archive=True`.
        """
        needle = (keyword or "").strip().lower()
        if not needle:
            return (0, [])
        if len(needle) < 3 and not force and not dry_run:
            return (0, [])

        matched: list[str] = []
        with self._git_lock:
            self._ensure_scaffold_files()
            targets: list[tuple[Path, bool]] = []  # (path, bullets_only)
            if self.core_path.exists():
                targets.append((self.core_path, False))
            for p in sorted(self.inbox_dir.glob("*.md")):
                targets.append((p, False))
            for p in sorted(self.topics_dir.glob("*.md")):
                targets.append((p, True))
            if include_archive and self.archive_dir.exists():
                for p in sorted(self.archive_dir.glob("*.md")):
                    targets.append((p, False))

            for path, bullets_only in targets:
                try:
                    lines = path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
                except OSError:
                    continue
                kept: list[str] = []
                changed = False
                rel = path.relative_to(self.memory_dir).as_posix()
                for line in lines:
                    stripped = line.strip()
                    is_protected = (
                        not stripped
                        or stripped.startswith("#")
                        or stripped.startswith("<!--")
                        or (stripped.endswith("-->") and not stripped.startswith(("- ", "* ")))
                        or stripped.startswith("|")
                        or bool(self._TABLE_SEP_RE.match(stripped))
                        or (bullets_only and not stripped.startswith(("- ", "* ")))
                    )
                    if not is_protected and needle in stripped.lower():
                        matched.append(f"{rel}: {stripped}")
                        changed = True
                    else:
                        kept.append(line)
                if changed and not dry_run:
                    _atomic_write_text(path, "".join(kept))

        if matched and not dry_run:
            self._maybe_schedule_push("forget")
        return (len(matched), matched)

    def list_topics(self) -> list[str]:
        if not self.topics_dir.exists():
            return []
        return sorted(p.name for p in self.topics_dir.glob("*.md") if p.is_file())

    def search(self, query: str, limit: int = 20) -> list[str]:
        """Fast case-insensitive search across CORE.md, topics/, inbox/, and archive/."""
        terms = [t.lower() for t in (query or "").strip().split() if t]
        if not terms:
            return []

        files: list[Path] = []
        if self.core_path.exists():
            files.append(self.core_path)
        if self.topics_dir.exists():
            files.extend(sorted(self.topics_dir.glob("*.md")))
        if self.inbox_dir.exists():
            files.extend(sorted(self.inbox_dir.glob("*.md"), reverse=True))
        if self.archive_dir.exists():
            files.extend(sorted(self.archive_dir.glob("*.md"), reverse=True))

        results: list[str] = []
        for path in files:
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = path.relative_to(self.memory_dir).as_posix()
            for lineno, line in enumerate(content.splitlines(), start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                low = stripped.lower()
                if all(t in low for t in terms):
                    results.append(f"{rel}:{lineno}: {stripped}")
                    if len(results) >= limit:
                        return results
        return results

    def _count_inbox_entries(self) -> int:
        if not self.inbox_dir.exists():
            return 0
        count = 0
        for p in self.inbox_dir.glob("*.md"):
            try:
                for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
                    if ln.strip().startswith("- "):
                        count += 1
            except OSError:
                pass
        return count

    def get_summary(self) -> str:
        """Return compact overview of CORE.md, byte budget, topics, inbox count, and sync status."""
        self._ensure_scaffold_files()
        core_text = self.core_path.read_text(encoding="utf-8", errors="replace").strip()
        core_bytes = len(core_text.encode("utf-8"))
        topics = self.list_topics()
        inbox_count = self._count_inbox_entries()

        if not self.sync_enabled:
            sync_line = "Local-only (git sync not configured)"
        else:
            ts_part = (
                datetime.fromtimestamp(self.last_sync_ts).strftime("%Y-%m-%d %H:%M:%S")
                if self.last_sync_ts
                else "never"
            )
            commit_part = f" @ {self.last_commit}" if self.last_commit else ""
            sync_line = f"{self.repo} ({self.branch}{commit_part}) — {self.last_sync_status} (last: {ts_part})"

        topics_str = ", ".join(topics) if topics else "(none)"
        return (
            f"Memory Budget: {core_bytes} / {CORE_HARD_LIMIT_BYTES} B\n"
            f"Topics: {topics_str}\n"
            f"Pending inbox bullets: {inbox_count}\n"
            f"Sync: {sync_line}\n\n"
            f"{core_text}"
        )

    # ------------------------------------------------------------------
    # Pre-push secret scan & conflict-safe git sync
    # ------------------------------------------------------------------

    def _scan_dirty_files_for_secrets(self) -> tuple[list[str], list[str]]:
        """Scan all modified/untracked files in memory_dir before committing or pushing."""
        status = self._run_git(["status", "--porcelain", "-uall"])
        if status.returncode != 0:
            return ([], [])

        bad_files: list[str] = []
        hit_labels: list[str] = []
        seen_labels: set[str] = set()

        for line in status.stdout.splitlines():
            if len(line) < 4:
                continue
            rel = line[3:].strip()
            if " -> " in rel:
                rel = rel.split(" -> ", 1)[1].strip()
            rel = rel.strip('"')
            path = self.memory_dir / rel
            if not path.is_file():
                continue
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            hits = scan_for_secrets(content, self._extra_secrets)
            if hits:
                bad_files.append(rel)
                for h in hits:
                    if h not in seen_labels:
                        seen_labels.add(h)
                        hit_labels.append(h)

        return (bad_files, hit_labels)

    def _scan_unpushed_diff_for_secrets(self, remote_ref: str) -> list[str]:
        """Double-check all outgoing commits against remote_ref before pushing."""
        rev = self._run_git(["rev-parse", "--verify", remote_ref])
        if rev.returncode == 0:
            diff = self._run_git(["log", "-p", "--format=", f"{remote_ref}..HEAD"])
        else:
            diff = self._run_git(["log", "-p", "--format=", "HEAD"])
        if diff.returncode != 0:
            return []
        added_lines = "\n".join(
            ln[1:] for ln in diff.stdout.splitlines() if ln.startswith("+") and not ln.startswith("+++")
        )
        return scan_for_secrets(added_lines, self._extra_secrets)

    def _recover_interrupted_git_state(self) -> None:
        """Clean stale .git/index.lock (>60s) and abort interrupted rebase/merge/cherry-pick states."""
        git_dir = self.memory_dir / ".git"
        if not git_dir.is_dir():
            return

        index_lock = git_dir / "index.lock"
        if index_lock.exists():
            try:
                age = time.time() - index_lock.stat().st_mtime
                if age >= self.STALE_INDEX_LOCK_SEC:
                    index_lock.unlink(missing_ok=True)
                    log.warning("Removed stale git index.lock (age=%.1fs)", age)
            except OSError as exc:
                log.warning("Could not inspect/remove git index.lock: %s", exc)

        if (git_dir / "rebase-merge").exists() or (git_dir / "rebase-apply").exists():
            log.warning("Detected interrupted git rebase in %s; aborting cleanly", self.memory_dir)
            self._run_git(["rebase", "--abort"])
        if (git_dir / "MERGE_HEAD").exists():
            log.warning("Detected interrupted git merge in %s; aborting cleanly", self.memory_dir)
            self._run_git(["merge", "--abort"])
        if (git_dir / "CHERRY_PICK_HEAD").exists():
            log.warning("Detected interrupted git cherry-pick in %s; aborting cleanly", self.memory_dir)
            self._run_git(["cherry-pick", "--abort"])

    def _find_conflict_markers_in_dirty_files(self) -> list[str]:
        """Return relative paths of dirty/untracked files containing raw git conflict markers."""
        status = self._run_git(["status", "--porcelain", "-uall"])
        if status.returncode != 0:
            return []
        marked: list[str] = []
        for line in status.stdout.splitlines():
            if len(line) < 4:
                continue
            rel = line[3:].strip()
            if " -> " in rel:
                rel = rel.split(" -> ", 1)[1].strip()
            rel = rel.strip('"')
            path = self.memory_dir / rel
            if not path.is_file():
                continue
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if _CONFLICT_MARKER_RE.search(content):
                marked.append(rel)
        return marked

    def _resolve_merge_conflicts_safely(self) -> list[str]:
        """Resolve unmerged files (including modify/delete) keeping local clean and saving remote side to inbox/."""
        unmerged = self._run_git(["diff", "--name-only", "--diff-filter=U"])
        conflict_files = [ln.strip() for ln in unmerged.stdout.splitlines() if ln.strip()]
        saved_notes: list[str] = []
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")

        for rel in conflict_files:
            ours = self._run_git(["show", f":2:{rel}"])
            theirs = self._run_git(["show", f":3:{rel}"])
            has_ours = ours.returncode == 0
            has_theirs = theirs.returncode == 0

            safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", rel).strip("_")
            note_name = f"conflict-{ts}-{safe_stem}.md"
            note_path = self.inbox_dir / note_name
            self.inbox_dir.mkdir(parents=True, exist_ok=True)

            if has_theirs:
                remote_body = theirs.stdout
                note_desc = "Local state was kept clean; remote version preserved below for review/consolidation."
            else:
                remote_body = "(file was deleted on remote while modified locally)"
                note_desc = "Local modified version was kept; remote deletion recorded below."

            _atomic_write_text(
                note_path,
                f"# Sync Conflict Backup ({ts})\n\n"
                f"Conflicting file: `{rel}`\n"
                f"{note_desc}\n\n"
                f"```markdown\n{remote_body.rstrip()}\n```\n",
            )
            saved_notes.append(f"inbox/{note_name}")

            if has_ours:
                # Keep local clean content without conflict markers
                self._run_git(["checkout", "--ours", "--", rel])
                target = self.memory_dir / rel
                if target.is_file():
                    txt = target.read_text(encoding="utf-8", errors="replace")
                    if _CONFLICT_MARKER_RE.search(txt):
                        cleaned = "\n".join(
                            ln for ln in txt.splitlines() if not _CONFLICT_MARKER_RE.match(ln)
                        ) + "\n"
                        _atomic_write_text(target, cleaned)
                self._run_git(["add", "--", rel])
            else:
                # Modify/delete conflict where local deleted the file and remote modified it:
                # remote content is preserved in inbox/conflict-*.md; finalize local deletion cleanly.
                self._run_git(["rm", "-f", "--", rel])

            self._run_git(["add", "--", f"inbox/{note_name}"])

        return saved_notes

    def _record_sync_failure(self) -> None:
        self._consecutive_sync_failures += 1
        backoff = min(self.sync_interval_sec * 4, 30 * (2 ** min(self._consecutive_sync_failures - 1, 5)))
        self._next_retry_ts = time.time() + backoff

    def _reset_sync_failures(self) -> None:
        self._consecutive_sync_failures = 0
        self._next_retry_ts = 0.0

    def _sync_now_sync(self, reason: str = "manual") -> tuple[str, str | None, str | None]:
        """Execute full conflict-safe pull/commit/push synchronously under _git_lock.

        Returns (status_message, optional_alert_message, optional_alert_hash).
        """
        if not self.sync_enabled:
            self.last_sync_status = "disabled"
            return ("Git memory sync is disabled (no repository configured).", None, None)

        with self._git_lock:
            self._ensure_scaffold_files()
            if not self._has_git_repo():
                self._attach_or_clone_remote()
                if not self._has_git_repo():
                    self._record_sync_failure()
                    return (f"Sync skipped: {self.last_sync_status}", None, None)

            # 0. Recover from stale index.lock or crashed/interrupted rebase/merge before touching git
            self._recover_interrupted_git_state()

            # 1. Pre-commit secret scan on all dirty/untracked files
            bad_files, hit_labels = self._scan_dirty_files_for_secrets()
            if hit_labels:
                alert_hash = hashlib.sha256(
                    ("dirty:" + ",".join(sorted(hit_labels)) + "|" + ",".join(sorted(bad_files))).encode("utf-8")
                ).hexdigest()
                msg = (
                    f"BLOCKED sync: potential secret ({', '.join(hit_labels)}) "
                    f"found in {', '.join(bad_files)}. "
                    "Use /forget <keyword> or edit the file to remove it."
                )
                self.last_sync_status = msg
                log.warning(msg)
                return (msg, msg, alert_hash)

            # 1b. Never commit raw conflict markers left behind in working tree
            marked_files = self._find_conflict_markers_in_dirty_files()
            if marked_files:
                msg = f"BLOCKED sync: unresolved conflict markers found in {', '.join(marked_files)}."
                self.last_sync_status = msg
                log.warning(msg)
                return (msg, None, None)

            # 2. Commit local edits cleanly BEFORE fetching/rebasing (prevents stash loss)
            dirty = self._run_git(["status", "--porcelain"]).stdout.strip()
            local_committed = False
            if dirty:
                self._run_git(["add", "-A"], check=True)
                staged = self._run_git(["diff", "--cached", "--name-only"]).stdout.strip()
                if staged:
                    commit_res = self._run_git(
                        ["commit", "-m", f"memory(ha-bot): sync ({reason})"]
                    )
                    if commit_res.returncode == 0:
                        local_committed = True

            # 3. Fetch remote branch
            remote_ref = f"origin/{self.branch}"
            fetch_res = self._run_git(["fetch", "origin", self.branch], timeout=45)
            remote_exists = False
            if fetch_res.returncode == 0:
                verify = self._run_git(["rev-parse", "--verify", remote_ref])
                remote_exists = verify.returncode == 0
            else:
                err = _sanitize_text((fetch_res.stderr or fetch_res.stdout).strip(), self._extra_secrets)
                # Empty remote repo doesn't have branch yet — allow initial push
                if "couldn't find remote ref" not in err.lower():
                    self._record_sync_failure()
                    self.last_sync_status = f"fetch failed: {err[:140]}"
                    return (f"Sync fetch failed: {err[:200]}", None, None)

            # 4. Integrate remote changes cleanly (rebase first; fallback to conflict-safe merge)
            conflict_backups: list[str] = []
            pulled_changes = False
            if remote_exists:
                head_exists = self._run_git(["rev-parse", "--verify", "HEAD"]).returncode == 0
                if not head_exists:
                    self._run_git(["checkout", "-B", self.branch, remote_ref], check=True)
                    pulled_changes = True
                else:
                    behind_res = self._run_git(["rev-list", "--count", f"HEAD..{remote_ref}"])
                    behind_count = int(behind_res.stdout.strip() or "0") if behind_res.returncode == 0 else 0
                    if behind_count > 0:
                        pulled_changes = True
                        rebase_res = self._run_git(["rebase", remote_ref])
                        if rebase_res.returncode != 0:
                            # Abort rebase and fall back to merge + conflict backup
                            self._run_git(["rebase", "--abort"])
                            try:
                                merge_res = self._run_git(
                                    ["merge", "--no-edit", "--allow-unrelated-histories", remote_ref]
                                )
                                if merge_res.returncode != 0:
                                    conflict_backups = self._resolve_merge_conflicts_safely()
                                    if not conflict_backups:
                                        self._run_git(["merge", "--abort"])
                                        err = _sanitize_text(
                                            (merge_res.stderr or merge_res.stdout).strip(), self._extra_secrets
                                        )
                                        self.last_sync_status = f"merge failed: {err[:140]}"
                                        return (f"Sync merge failed: {err[:200]}", None, None)
                                    self._run_git(
                                        ["commit", "--no-edit", "-m", f"memory(ha-bot): merge remote ({reason})"],
                                        check=True,
                                    )
                            except Exception as exc:
                                self._run_git(["merge", "--abort"])
                                err = _sanitize_text(str(exc), self._extra_secrets)
                                self.last_sync_status = f"merge failed: {err[:140]}"
                                return (f"Sync merge failed: {err[:200]}", None, None)

            # 5. Check if we are ahead of remote and push
            head_exists = self._run_git(["rev-parse", "--verify", "HEAD"]).returncode == 0
            need_push = False
            if head_exists:
                if not remote_exists:
                    need_push = True
                else:
                    ahead_res = self._run_git(["rev-list", "--count", f"{remote_ref}..HEAD"])
                    ahead_count = int(ahead_res.stdout.strip() or "0") if ahead_res.returncode == 0 else 0
                    need_push = ahead_count > 0

            pushed = False
            if need_push:
                # Final secret check on ALL outgoing commits before pushing
                diff_hits = self._scan_unpushed_diff_for_secrets(remote_ref)
                if diff_hits:
                    head_sha = self._run_git(["rev-parse", "HEAD"]).stdout.strip()
                    alert_hash = hashlib.sha256(
                        ("push:" + head_sha + "|" + ",".join(sorted(diff_hits))).encode("utf-8")
                    ).hexdigest()
                    msg = (
                        f"BLOCKED push: outgoing git diff contains potential secret "
                        f"({', '.join(diff_hits)}). Rewrite or remove the secret commit before syncing."
                    )
                    self.last_sync_status = msg
                    log.warning(msg)
                    return (msg, msg, alert_hash)

                push_res = self._run_git(["push", "-u", "origin", f"HEAD:{self.branch}"], timeout=45)
                if push_res.returncode != 0:
                    self._record_sync_failure()
                    err = _sanitize_text((push_res.stderr or push_res.stdout).strip(), self._extra_secrets)
                    self.last_sync_status = f"push failed: {err[:140]}"
                    return (f"Sync push failed: {err[:200]}", None, None)
                pushed = True

            # Clean sync succeeded: clear failure backoff & reset alert dedupe so future incidents alert again
            self._reset_sync_failures()
            self._last_alert_hash = ""
            self._last_alert_ts = 0.0

            self._refresh_head_commit()
            self.last_sync_ts = time.time()

            parts: list[str] = []
            if pulled_changes:
                parts.append("pulled")
            if local_committed or pushed:
                parts.append("pushed")
            if conflict_backups:
                parts.append(f"preserved conflict(s) in {', '.join(conflict_backups)}")
            if not parts:
                self.last_sync_status = "up to date"
                return (f"Memory already up to date ({self.last_commit or 'empty'}).", None, None)

            summary = ", ".join(parts)
            self.last_sync_status = f"ok ({summary})"
            return (f"Memory synced ({summary}) @ {self.last_commit}.", None, None)

    def _get_async_lock(self) -> asyncio.Lock:
        if self._sync_async_lock is None:
            self._sync_async_lock = asyncio.Lock()
        return self._sync_async_lock

    async def _emit_alert(self, msg: str, alert_hash: str | None = None) -> None:
        if self._on_alert is None:
            return
        now = time.time()
        key = alert_hash or hashlib.sha256(msg.encode("utf-8")).hexdigest()
        if key == self._last_alert_hash and (now - self._last_alert_ts) < 86400.0:
            log.debug("Suppressing duplicate memory sync alert (already notified)")
            return
        self._last_alert_hash = key
        self._last_alert_ts = now
        try:
            res = self._on_alert(msg)
            if asyncio.iscoroutine(res):
                await res
        except Exception as exc:
            log.warning("Memory alert callback failed: %s", exc)

    async def sync_now(self, reason: str = "manual") -> str:
        """Conflict-safe async pull/commit/push."""
        self._loop = asyncio.get_running_loop()
        lock = self._get_async_lock()
        async with lock:
            status_msg, alert_msg, alert_hash = await asyncio.to_thread(self._sync_now_sync, reason)
        if alert_msg:
            await self._emit_alert(alert_msg, alert_hash)
        return status_msg

    def _is_dirty_sync(self) -> bool:
        if not self._has_git_repo():
            return False
        res = self._run_git(["status", "--porcelain"])
        return bool(res.returncode == 0 and res.stdout.strip())

    def schedule_push(self, reason: str = "turn", delay_sec: float = 8.0) -> None:
        """Schedule a debounced background push; no-op turns cost ~10ms and zero network traffic."""
        if not self.sync_enabled:
            return
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
        except RuntimeError:
            if self._loop is not None and not self._loop.is_closed():
                self._loop.call_soon_threadsafe(self.schedule_push, reason, delay_sec)
            return

        if self._push_task is not None and not self._push_task.done():
            self._push_task.cancel()

        async def _debounced() -> None:
            try:
                await asyncio.sleep(max(0.0, delay_sec))
                if self._dreaming:
                    log.debug("[memory-sync] deferring debounced push while dream is active")
                    return
                dirty = await asyncio.to_thread(self._is_dirty_sync)
                if not dirty:
                    return
                res = await self.sync_now(reason=reason)
                log.info("[memory-sync] %s", res)
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                log.warning("Debounced memory push failed: %s", exc)

        self._push_task = loop.create_task(_debounced(), name="memory-debounced-push")

    # ------------------------------------------------------------------
    # Nightly / on-demand consolidation ("Dreaming") & background loops
    # ------------------------------------------------------------------

    def _build_dream_prompt(self) -> str:
        rel_dir = self.memory_dir
        return (
            f"Run offline memory consolidation on `{rel_dir}`.\n"
            "Instructions:\n"
            "1. Read `CORE.md`, all files in `inbox/`, and list `topics/`.\n"
            "2. Deduplicate and merge durable facts from `inbox/*.md` into `CORE.md` (high-frequency core facts) "
            "and `topics/<topic>.md` (detailed references). Newer dated facts supersede contradicting older ones.\n"
            f"3. STRICT BUDGET: `CORE.md` MUST stay <= {CORE_HARD_LIMIT_BYTES} bytes. Move verbose details to `topics/`.\n"
            "4. Append processed inbox entries into `archive/YYYY-MM.md` (preserving dates) and clear processed bullets from `inbox/*.md`.\n"
            "5. NEVER store tokens, passwords, JWTs, or API keys.\n"
            "6. Reply with a concise 2-4 line summary of changes made."
        )

    @staticmethod
    def _agy_env() -> dict[str, str]:
        env = os.environ.copy()
        for key in (
            "TELEGRAM_BOT_TOKEN",
            "MEMORY_SYNC_TOKEN",
            "BWS_ACCESS_TOKEN",
            "BWS_PROJECT_ID",
            "BWS_SERVER_URL",
        ):
            env.pop(key, None)
        return env

    def _dream_mode_args(self) -> list[str]:
        mode = (self.agy_mode or "turbo").strip().lower()
        if mode in ("turbo", "always-proceed"):
            return ["--dangerously-skip-permissions"]
        if mode and mode != "default":
            return ["--mode", mode]
        return []

    async def run_dream_now(self, agy_bin: str, workdir: str, timeout_sec: int = 180) -> str:
        """Run standalone one-shot `agy -p` memory consolidation keeping CORE.md <= 3000 bytes."""
        self._ensure_scaffold_files()
        chown_for_agy(self.memory_dir, recursive=True)
        # Mark attempt date up front so a failing dream never loops every 10 min for an entire hour
        self._last_dream_date = datetime.now().strftime("%Y-%m-%d")

        if self.sync_enabled:
            await self.sync_now(reason="pre-dream")

        prompt = self._build_dream_prompt()
        cmd = [
            agy_bin,
            "-p",
            prompt,
            "--model",
            self.dream_model,
            "--output-format",
            "json",
            *self._dream_mode_args(),
        ]

        log.info("Running memory consolidation (dream) with model=%s mode=%s", self.dream_model, self.agy_mode)
        self._dreaming = True
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=workdir,
                env=self._agy_env(),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                **agy_subprocess_user_kwargs(),
            )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                return f"Memory consolidation timed out after {timeout_sec}s."
        finally:
            self._dreaming = False

        stdout = stdout_b.decode("utf-8", errors="replace").strip()
        stderr = _sanitize_text(stderr_b.decode("utf-8", errors="replace").strip(), self._extra_secrets)

        if proc.returncode != 0:
            return f"Memory consolidation failed (exit {proc.returncode}): {stderr[:300] or stdout[:300]}"

        summary = stdout
        try:
            env_json = json.loads(stdout)
            status = (env_json.get("status") or "SUCCESS").upper()
            if status != "SUCCESS":
                err = env_json.get("error") or status
                return f"Memory consolidation returned {status}: {err}"
            summary = (env_json.get("response") or "").strip() or "Consolidation completed."
        except json.JSONDecodeError:
            summary = stdout or "Consolidation completed."

        core_bytes = len(self.core_path.read_bytes()) if self.core_path.exists() else 0
        if core_bytes > CORE_HARD_LIMIT_BYTES:
            log.warning("CORE.md still exceeds budget after dream (%d / %d B)", core_bytes, CORE_HARD_LIMIT_BYTES)

        if self.sync_enabled:
            sync_res = await self.sync_now(reason="dream")
            return f"{summary}\n\n[{sync_res} | CORE.md: {core_bytes}/{CORE_HARD_LIMIT_BYTES} B]"
        return f"{summary}\n\n[CORE.md: {core_bytes}/{CORE_HARD_LIMIT_BYTES} B]"

    async def _run_conversation_maintenance(self, agy_bin: str, workdir: str) -> None:
        """Weekly housekeeping to keep Pi 5 SQLite conversation databases compact."""
        for sub_args in (
            ["conversations", "clean", "--older-than", "30d", "--keep-recent", "20", "--yes"],
            ["conversations", "compact", "--yes"],
        ):
            try:
                proc = await asyncio.create_subprocess_exec(
                    agy_bin,
                    *sub_args,
                    cwd=workdir,
                    env=self._agy_env(),
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    **agy_subprocess_user_kwargs(),
                )
                try:
                    await asyncio.wait_for(proc.communicate(), timeout=120)
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
                    log.warning("Conversation maintenance `%s` timed out", " ".join(sub_args))
                    continue
                log.info("Conversation maintenance `%s` finished (rc=%s)", " ".join(sub_args), proc.returncode)
            except Exception as exc:
                log.debug("Conversation maintenance `%s` skipped: %s", " ".join(sub_args), exc)

    def start_background_loops(
        self,
        agy_bin: str,
        workdir: str,
        on_alert: Callable[[str], Awaitable[None] | None] | None = None,
        is_busy: Callable[[], bool] | None = None,
    ) -> None:
        """Start periodic git sync, nightly idle consolidation, and weekly conversation maintenance."""
        self._on_alert = on_alert
        self._is_busy = is_busy
        self._stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        self._loop = loop

        if self.sync_enabled:
            async def _periodic_sync() -> None:
                assert self._stop_event is not None
                while not self._stop_event.is_set():
                    wait_sec = float(self.sync_interval_sec)
                    if self._next_retry_ts > time.time():
                        wait_sec = max(wait_sec, self._next_retry_ts - time.time())
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=wait_sec)
                        break
                    except asyncio.TimeoutError:
                        pass
                    if self._dreaming:
                        log.debug("[memory-sync] skipping periodic sync while dream consolidation is active")
                        continue
                    try:
                        res = await self.sync_now(reason="periodic")
                        log.debug("[memory-sync] %s", res)
                    except Exception as exc:
                        log.warning("Periodic memory sync error: %s", exc)

            self._bg_tasks.append(loop.create_task(_periodic_sync(), name="memory-periodic-sync"))

        if self.dream_hour >= 0:
            async def _maintenance_loop() -> None:
                assert self._stop_event is not None
                while not self._stop_event.is_set():
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=600)
                        break
                    except asyncio.TimeoutError:
                        pass
                    try:
                        await self._maybe_run_scheduled_maintenance(agy_bin, workdir)
                    except Exception as exc:
                        log.warning("Nightly memory/maintenance loop error: %s", exc)

            self._bg_tasks.append(loop.create_task(_maintenance_loop(), name="memory-maintenance"))

    async def _maybe_run_scheduled_maintenance(self, agy_bin: str, workdir: str) -> None:
        """Evaluate nightly dream & weekly conversation maintenance (exposed for deterministic testing)."""
        now = datetime.now()
        today = now.strftime("%Y-%m-%d")
        busy = bool(self._is_busy and self._is_busy())
        if now.hour != self.dream_hour or busy:
            return

        if self._last_dream_date != today:
            core_bytes = len(self.core_path.read_bytes()) if self.core_path.exists() else 0
            if self._count_inbox_entries() > 0 or core_bytes > CORE_HARD_LIMIT_BYTES:
                res = await self.run_dream_now(agy_bin, workdir)
                log.info("[memory-dream] %s", res)
            else:
                self._last_dream_date = today

        if (time.time() - self._last_maintenance_ts) >= 7 * 86400:
            await self._run_conversation_maintenance(agy_bin, workdir)
            self._last_maintenance_ts = time.time()

    async def stop(self) -> None:
        """Stop background tasks cleanly and remove temporary credential helper."""
        if self._stop_event is not None:
            self._stop_event.set()
        self._loop = None
        if self._push_task is not None and not self._push_task.done():
            self._push_task.cancel()
            try:
                await self._push_task
            except asyncio.CancelledError:
                pass
            self._push_task = None

        for task in self._bg_tasks:
            if not task.done():
                task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
            self._bg_tasks.clear()

        self._cleanup_askpass()
