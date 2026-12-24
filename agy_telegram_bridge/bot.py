#!/usr/bin/env python3
"""
Telegram <-> Google Antigravity CLI (agy) Bridge (v2.3.0).

Zero third-party dependencies (Python 3.11+ stdlib only).
Integrates:
- Telegram Bot API 10.5 AI Agents (streaming rich/text drafts, native Stop button
  with tdlib#891 workaround, Rich Messages + safe HTML fallback, private/forum
  topics, configurable group processing emoji reactions, ephemeral group commands,
  rich media/album inputs, interactive inline keyboards, opt-in Guest/Inline/
  Business/Bot-to-Bot modes)
- Local Telegram Voice / Audio / Video-Note Speech-to-Text (Wyoming / HA Core STT)
- Interactive 3D HTML Preview (double-sandboxed HA Ingress) & inline H.264 MP4 delivery
- Low-latency persistent pre-warmed `agy` sessions with SessionStateStore resume,
  LRU + idle eviction, critical-path stdin-first dispatch, and per-turn telemetry
- Persistent cross-conversation memory & conflict-safe GitHub sync (MemoryManager)
"""

from __future__ import annotations

import asyncio
import hashlib
import html as html_lib
import json
import logging
import os
import re
import secrets
import shlex
import signal
import stat
import sys
import tempfile
import time
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Awaitable, Callable

try:
    from .memory_sync import (
        MemoryManager,
        SessionStateStore,
        agy_subprocess_user_kwargs,
        chown_for_agy,
        resolve_agy_ugid,
        scan_for_secrets,
    )
    from .tg_api import TelegramAPI, TelegramAPIError
    from .tg_format import (
        RECOMMENDED_PROCESSING_EMOJIS,
        TELEGRAM_RICH_MAX_LEN,
        TELEGRAM_TEXT_MAX_LEN,
        extract_browser_action_requests,
        extract_otp_requests,
        extract_outbound_media,
        extract_vault_requests,
        flatten_rich_message,
        markdown_to_telegram_html,
        matches_wake_word,
        needs_rich_message,
        normalize_reaction_emoji,
        parse_wake_words,
        safe_tail_preview,
        sanitize_file_links,
        sanitize_rich_markdown,
        split_markdown_chunks,
        strip_outbound_media_tags,
        strip_vault_request_tags,
        truncate_utf16,
        utf16_len,
    )
    from .vault_broker import (
        BwsClient,
        CdpCredentialInjector,
        PendingCredentialRequest,
        PendingRequestStore,
        VaultBroker,
    )
    from .vault_ingress import MAX_PREVIEW_ITEM_BYTES, VaultIngressServer
    from .voice_stt import STTConfig, STTResult, VoiceSTTService
except ImportError:
    from memory_sync import (  # type: ignore[no-redef]
        MemoryManager,
        SessionStateStore,
        agy_subprocess_user_kwargs,
        chown_for_agy,
        resolve_agy_ugid,
        scan_for_secrets,
    )
    from tg_api import TelegramAPI, TelegramAPIError  # type: ignore[no-redef]
    from tg_format import (  # type: ignore[no-redef]
        RECOMMENDED_PROCESSING_EMOJIS,
        TELEGRAM_RICH_MAX_LEN,
        TELEGRAM_TEXT_MAX_LEN,
        extract_browser_action_requests,
        extract_otp_requests,
        extract_outbound_media,
        extract_vault_requests,
        flatten_rich_message,
        markdown_to_telegram_html,
        matches_wake_word,
        needs_rich_message,
        normalize_reaction_emoji,
        parse_wake_words,
        safe_tail_preview,
        sanitize_file_links,
        sanitize_rich_markdown,
        split_markdown_chunks,
        strip_outbound_media_tags,
        strip_vault_request_tags,
        truncate_utf16,
        utf16_len,
    )
    from vault_broker import (  # type: ignore[no-redef]
        BwsClient,
        CdpCredentialInjector,
        PendingCredentialRequest,
        PendingRequestStore,
        VaultBroker,
    )
    from vault_ingress import MAX_PREVIEW_ITEM_BYTES, VaultIngressServer  # type: ignore[no-redef]
    from voice_stt import STTConfig, STTResult, VoiceSTTService  # type: ignore[no-redef]

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("agy-telegram-bridge")

MODEL_PRESETS: dict[str, str] = {
    "fast": "gemini-4-hydrogen-low",
    "balanced": "gemini-4-neon-low",
    "smart": "gemini-4-neon-medium",
    "deep": "gemini-4-neon-high",
    "max": "gemini-4-neon-xhigh",
    "orchestrator": "gemini-pro-orchestrator-neon",
}

EFFORT_LEVELS: tuple[str, ...] = ("low", "medium", "high", "xhigh", "default")
_MODEL_EFFORT_SUFFIXES: tuple[str, ...] = ("-low", "-medium", "-high", "-xhigh", "-max")
_VALID_MODEL_SLUG_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,80}$")

ALLOWED_UPDATES: list[str] = [
    "message",
    "callback_query",
    "inline_query",
    "guest_message",
    "stopped_message_generation",
    "business_connection",
    "business_message",
]

MAX_DOWNLOAD_BYTES = 20 * 1024 * 1024  # 20 MiB Telegram Cloud Bot API limit
MAX_OUTBOUND_MEDIA_BYTES = 50_000_000  # 50 MB Telegram Bot API upload cap (leaves multipart headroom)
OUTBOUND_SECRET_SCAN_MAX_BYTES = 10 * 1024 * 1024  # 10 MiB text/HTML outbound secret-scan cap
OUTBOUND_TEXT_SCAN_EXTS: frozenset[str] = frozenset(
    {
        ".txt",
        ".md",
        ".json",
        ".yaml",
        ".yml",
        ".csv",
        ".log",
        ".py",
        ".sh",
        ".html",
        ".htm",
        ".xhtml",
        ".svg",
        ".xml",
        ".css",
        ".conf",
        ".ini",
        ".toml",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".sql",
    }
)
VOICE_STT_MAX_DURATION_SEC = 300
VOICE_STT_RESTRICTED_DURATION_SEC = 60
VIDEO_NOTE_STT_MAX_DURATION_SEC = 60
VIDEO_THUMB_MAX_BYTES = 200 * 1024  # 200 KB Telegram video thumbnail limit
INBOX_MAX_AGE_SEC = 24 * 3600
INBOX_PROTECT_YOUNG_SEC = 15 * 60
INBOX_MAX_TOTAL_BYTES = 100 * 1024 * 1024

KNOWN_COMMANDS: frozenset[str] = frozenset(
    {
        "start",
        "help",
        "new",
        "stop",
        "status",
        "topic",
        "model",
        "effort",
        "memory",
        "remember",
        "forget",
        "fast",
        "deep",
        "compact",
        "vault",
        "savepass",
        "browser",
    }
)


class TurnTimeoutError(RuntimeError):
    """Raised when `agy` produces no stdout event within the turn idle watchdog."""


def parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    val = str(raw).strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    return default


def parse_int(raw: str | None, default: int) -> int:
    if raw is None or not str(raw).strip():
        return default
    try:
        return int(str(raw).strip())
    except ValueError:
        return default


def parse_float(raw: str | None, default: float) -> float:
    if raw is None or not str(raw).strip():
        return default
    try:
        return float(str(raw).strip())
    except ValueError:
        return default


def parse_id_list(raw: str | None, *, env_name: str = "ID list") -> list[int]:
    ids: list[int] = []
    if not raw:
        return ids
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            ids.append(int(part))
        except ValueError as exc:
            raise ValueError(
                f"Invalid numeric Telegram ID {part!r} in {env_name} (expected comma-separated integers)"
            ) from exc
    return ids


def parse_allowed_ids(raw: str) -> set[int]:
    return set(parse_id_list(raw, env_name="ALLOWED_USER_IDS"))


def extract_topic_thread_id(msg: dict[str, Any]) -> int:
    """
    Return the real topic thread ID for a Telegram message.

    In non-forum supergroups, replies carry `message_thread_id` pointing to the
    reply-chain root even though `is_topic_message` is False/absent — treating
    that as a topic spins up isolated amnesia sessions. Only honor
    `message_thread_id` when `is_topic_message` is true or in a private chat.
    """
    chat_type = str((msg.get("chat") or {}).get("type") or "private")
    if chat_type == "private":
        return int(msg.get("message_thread_id") or 0)
    if msg.get("is_topic_message"):
        return int(msg.get("message_thread_id") or 0)
    return 0


def _slice_utf16(text: str, offset: int, length: int) -> str:
    """Slice `text` using Telegram's UTF-16 code-unit entity offset and length."""
    if not text or length <= 0 or offset < 0:
        return ""
    raw = text.encode("utf-16-le")
    start = offset * 2
    end = (offset + length) * 2
    if start >= len(raw):
        return ""
    return raw[start:end].decode("utf-16-le", errors="ignore")


def normalize_model_and_effort(model: str | None, effort: str | None) -> tuple[str, str]:
    """
    Resolve model presets and normalize `--effort` so we NEVER double-specify
    effort on a slug already ending with `-low`/`-medium`/`-high`/`-xhigh`/`-max`,
    and NEVER pass `--effort` with `*orchestrator*` models.
    """
    m = (model or "").strip()
    if m.lower() in MODEL_PRESETS:
        m = MODEL_PRESETS[m.lower()]
    elif m.lower() in ("default", "none", "clear", "auto"):
        m = ""

    e = (effort or "").strip().lower()
    if e in ("default", "none", "clear"):
        e = ""

    m_low = m.lower()
    if m_low and ("orchestrator" in m_low or m_low.endswith(_MODEL_EFFORT_SUFFIXES)):
        e = ""

    return m, e


def build_agy_cmd(
    agy_bin: str,
    mode: str = "auto",
    model: str = "",
    effort: str = "",
    *,
    extra_args: str = "",
    conversation_id: str | None = None,
    one_shot_prompt: str | None = None,
    output_format: str = "stream-json",
) -> list[str]:
    """Construct an `agy` CLI invocation for persistent stream-json or one-shot `-p`."""
    if one_shot_prompt is not None:
        cmd = [agy_bin, "-p", one_shot_prompt, "--output-format", output_format]
    else:
        cmd = [
            agy_bin,
            "--input-format",
            "stream-json",
            "--output-format",
            output_format,
        ]

    m = (mode or "auto").strip().lower()
    if m in ("turbo", "always-proceed"):
        cmd.append("--dangerously-skip-permissions")
    elif m and m != "default":
        cmd.extend(["--mode", m])

    norm_model, norm_effort = normalize_model_and_effort(model, effort)
    if norm_model:
        cmd.extend(["--model", norm_model])
    if norm_effort:
        cmd.extend(["--effort", norm_effort])

    if conversation_id:
        cmd.extend(["--conversation", conversation_id])

    extra = (extra_args or "").strip()
    if extra:
        cmd.extend(shlex.split(extra))
    return cmd


def friendly_tool_label(
    tool_name: str,
    tool_info: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """
    Map an `agy` tool call into a safe, concise `(category, label)` without leaking
    raw arguments, tokens, or secrets.
    """
    name = (tool_name or "tool").strip()
    low = name.lower()
    params = (tool_info or {}).get("parameters") or {}

    if low in ("run_command", "bash", "shell", "terminal"):
        cmd_str = str(
            params.get("CommandLine")
            or params.get("command")
            or params.get("cmd")
            or ""
        ).lower()
        if "ha-ctl" in cmd_str or "supervisor/core/api" in cmd_str:
            if " call " in f" {cmd_str} " or "/services/" in cmd_str:
                return ("ha", "Updating Home Assistant…")
            return ("ha", "Checking Home Assistant…")
        if "git " in cmd_str:
            return ("code", "Running git…")
        return ("cmd", "Running command…")

    if low in ("search_web", "google_search", "web_search"):
        return ("search", "Searching web…")
    if low in ("browse", "google:browse", "fetch_url", "read_url", "browser"):
        return ("web", "Reading web page…")
    if low in (
        "read_file",
        "view_file",
        "find_by_name",
        "grep_search",
        "list_dir",
        "view_file_outline",
    ):
        return ("read", "Reading files…")
    if low in ("write_to_file", "replace_file_content", "multi_replace_file_content", "edit_file"):
        return ("write", "Editing files…")
    if "subagent" in low or "swarm" in low:
        return ("agent", "Consulting subagent…")

    safe_name = re.sub(r"[^A-Za-z0-9_.:-]", "", name)[:32] or "tool"
    return ("tool", f"Using {safe_name}…")


def _sanitize_filename(name: str, fallback: str = "file.bin") -> str:
    base = Path(name).name if name else fallback
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    return (cleaned[:80] or fallback)


def _format_duration_ms(ms: float | None) -> str:
    if ms is None:
        return "n/a"
    if ms >= 1000:
        return f"{ms / 1000.0:.2f}s"
    return f"{ms:.0f}ms"


_SENSITIVE_SUBPROCESS_ENV_KEYS: tuple[str, ...] = (
    "TELEGRAM_BOT_TOKEN",
    "MEMORY_SYNC_TOKEN",
    "BWS_ACCESS_TOKEN",
    "BWS_PROJECT_ID",
    "BWS_SERVER_URL",
)
_SUPERVISOR_ENV_KEYS: tuple[str, ...] = (
    "SUPERVISOR_TOKEN",
    "HA_TOKEN",
)


def _agy_subprocess_env(*, strip_supervisor: bool = False) -> dict[str, str]:
    """Return a sanitized environment for `agy` subprocesses without bridge secrets."""
    env = os.environ.copy()
    for key in _SENSITIVE_SUBPROCESS_ENV_KEYS:
        env.pop(key, None)
    if strip_supervisor:
        for key in _SUPERVISOR_ENV_KEYS:
            env.pop(key, None)
    return env


def _is_stale_conversation_error(msg: str) -> bool:
    low = (msg or "").lower()
    return "conversation" in low and any(
        tok in low for tok in ("not found", "invalid", "corrupt", "expired", "unknown", "does not exist")
    )


@dataclass
class TurnResult:
    text: str
    cancelled: bool = False
    conversation_id: str | None = None
    ttft_ms: float | None = None
    first_tool_ms: float | None = None
    total_ms: float = 0.0
    tools_count: int = 0
    usage: dict[str, Any] = field(default_factory=dict)


@dataclass
class AgySession:
    session_key: str
    chat_id: int
    thread_id: int
    cmd_builder: Callable[[str | None], list[str]]
    workdir: str
    model: str = ""
    effort: str = ""
    conversation_id: str | None = None
    turns: int = 0
    turn_idle_timeout_sec: float = 300.0
    strip_supervisor_env: bool = False
    prev_model: str | None = None
    prev_effort: str | None = None
    model_unverified: bool = False
    last_active_ts: float = field(default_factory=time.time)
    proc: asyncio.subprocess.Process | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    busy: bool = False
    _stderr_task: asyncio.Task[None] | None = None
    _spawned_with_resume: bool = False

    @property
    def alive(self) -> bool:
        return self.proc is not None and self.proc.returncode is None

    async def start(self) -> None:
        if self.alive:
            return
        workdir_path = Path(self.workdir)
        workdir_path.mkdir(parents=True, exist_ok=True)
        chown_for_agy(workdir_path)
        cmd = self.cmd_builder(self.conversation_id)
        self._spawned_with_resume = bool(self.conversation_id)
        user_kw = agy_subprocess_user_kwargs()
        log.info(
            "Starting agy session key=%s resume=%s uid=%s: %s",
            self.session_key,
            self._spawned_with_resume,
            user_kw.get("user", "inherit"),
            " ".join(cmd),
        )
        self.proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=self.workdir,
            env=_agy_subprocess_env(strip_supervisor=self.strip_supervisor_env),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=10 * 1024 * 1024,  # 10 MiB NDJSON line buffer
            **user_kw,
        )
        self.last_active_ts = time.time()
        self._stderr_task = asyncio.create_task(self._drain_stderr())

    async def prewarm(self) -> None:
        async with self.lock:
            try:
                await self.start()
            except Exception as exc:
                log.warning("Prewarm failed for session %s: %s", self.session_key, exc)

    async def _drain_stderr(self) -> None:
        proc = self.proc
        if proc is None or proc.stderr is None:
            return
        try:
            while True:
                line = await proc.stderr.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").rstrip()
                if text:
                    log.warning("[agy %s stderr] %s", self.session_key, text)
        except asyncio.CancelledError:
            pass

    async def close(self, *, force: bool = False, keep_conversation_id: bool = False) -> None:
        proc = self.proc
        self.proc = None
        try:
            if proc is not None and proc.returncode is None:
                if force:
                    try:
                        proc.terminate()
                    except ProcessLookupError:
                        pass
                elif proc.stdin is not None:
                    try:
                        proc.stdin.close()
                    except Exception:
                        pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=5.0)
                except asyncio.TimeoutError:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    await proc.wait()
        finally:
            if self._stderr_task is not None:
                self._stderr_task.cancel()
                self._stderr_task = None
            if not keep_conversation_id:
                self.conversation_id = None
                self.turns = 0
            self._spawned_with_resume = False

    async def close_locked(self, *, force: bool = False, keep_conversation_id: bool = False) -> None:
        """Close the subprocess while holding self.lock so it never races with _ask_locked."""
        async with self.lock:
            await self.close(force=force, keep_conversation_id=keep_conversation_id)

    async def cancel_active_turn(self) -> None:
        """Gracefully interrupt an in-flight turn via SIGINT, falling back to terminate/kill."""
        proc = self.proc
        if proc is None or proc.returncode is not None:
            return
        try:
            proc.send_signal(signal.SIGINT)
        except (ProcessLookupError, ValueError, OSError):
            return
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
            return
        except asyncio.TimeoutError:
            pass
        # If process stayed alive (either finished SIGINT turn or hung), force stop if still busy
        if self.busy and self.proc is proc and proc.returncode is None:
            await self.close(force=True, keep_conversation_id=True)

    async def ask(
        self,
        prompt: str,
        *,
        on_sent: Callable[[], Any] | None = None,
        on_text_delta: Callable[[str], Awaitable[None]] | None = None,
        on_tool_start: Callable[[int, str, dict[str, Any]], Awaitable[None]] | None = None,
        on_tool_done: Callable[[int, str], Awaitable[None]] | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> TurnResult:
        async with self.lock:
            self.busy = True
            self.last_active_ts = time.time()
            try:
                return await self._ask_locked(
                    prompt,
                    on_sent=on_sent,
                    on_text_delta=on_text_delta,
                    on_tool_start=on_tool_start,
                    on_tool_done=on_tool_done,
                    cancel_event=cancel_event,
                    allow_resume_retry=True,
                )
            finally:
                self.busy = False
                self.last_active_ts = time.time()

    async def _ask_locked(
        self,
        prompt: str,
        *,
        on_sent: Callable[[], Any] | None,
        on_text_delta: Callable[[str], Awaitable[None]] | None,
        on_tool_start: Callable[[int, str, dict[str, Any]], Awaitable[None]] | None,
        on_tool_done: Callable[[int, str], Awaitable[None]] | None,
        cancel_event: asyncio.Event | None,
        allow_resume_retry: bool,
    ) -> TurnResult:
        t0 = time.monotonic()
        await self.start()
        proc = self.proc
        assert proc is not None and proc.stdin is not None and proc.stdout is not None
        stdin = proc.stdin
        stdout = proc.stdout

        user_event = {
            "event": "user",
            "message": {"content": prompt},
        }
        payload = (json.dumps(user_event, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            stdin.write(payload)
            await stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            if self.proc is proc:
                await self.close(force=True, keep_conversation_id=not allow_resume_retry)
            if allow_resume_retry:
                self.conversation_id = None
                return await self._ask_locked(
                    prompt,
                    on_sent=on_sent,
                    on_text_delta=on_text_delta,
                    on_tool_start=on_tool_start,
                    on_tool_done=on_tool_done,
                    cancel_event=cancel_event,
                    allow_resume_retry=False,
                )
            raise

        # Critical-path: fire reactions / typing / initial thinking draft right after stdin drain
        if on_sent is not None:
            res_cb = on_sent()
            if asyncio.iscoroutine(res_cb):
                await res_cb

        text_deltas: list[str] = []
        seen_tool_steps: set[int] = set()
        done_tool_steps: set[int] = set()
        synthetic_step = 0
        ttft_ms: float | None = None
        first_tool_ms: float | None = None
        usage: dict[str, Any] = {}

        while True:
            try:
                if self.turn_idle_timeout_sec > 0:
                    raw_line = await asyncio.wait_for(
                        stdout.readline(), timeout=self.turn_idle_timeout_sec
                    )
                else:
                    raw_line = await stdout.readline()
            except asyncio.TimeoutError:
                log.warning(
                    "Turn watchdog fired on session %s after %.0fs of stdout silence",
                    self.session_key,
                    self.turn_idle_timeout_sec,
                )
                if self.proc is proc:
                    await self.close(force=True, keep_conversation_id=True)
                raise TurnTimeoutError(
                    f"Antigravity produced no output for {self.turn_idle_timeout_sec:.0f}s"
                )
            except (ValueError, asyncio.LimitOverrunError) as exc:
                log.warning("Oversized NDJSON stdout line from agy %s: %s", self.session_key, exc)
                if self.proc is proc:
                    await self.close(force=True, keep_conversation_id=True)
                raise RuntimeError("Antigravity emitted an oversized output line (>10 MiB)") from exc

            if not raw_line:
                code = await proc.wait()
                was_resumed = self._spawned_with_resume
                if self.proc is proc:
                    await self.close(force=False, keep_conversation_id=True)
                else:
                    self._spawned_with_resume = False
                total_ms = (time.monotonic() - t0) * 1000.0

                if cancel_event is not None and cancel_event.is_set():
                    return TurnResult(
                        text="".join(text_deltas).strip(),
                        cancelled=True,
                        conversation_id=self.conversation_id,
                        ttft_ms=ttft_ms,
                        first_tool_ms=first_tool_ms,
                        total_ms=total_ms,
                        tools_count=len(seen_tool_steps),
                        usage=usage,
                    )

                if (
                    allow_resume_retry
                    and was_resumed
                    and not self.model_unverified
                    and not seen_tool_steps
                    and not text_deltas
                ):
                    log.warning(
                        "Resumed agy session %s exited early (rc=%s); retrying fresh without --conversation",
                        self.session_key,
                        code,
                    )
                    self.conversation_id = None
                    return await self._ask_locked(
                        prompt,
                        on_sent=None,
                        on_text_delta=on_text_delta,
                        on_tool_start=on_tool_start,
                        on_tool_done=on_tool_done,
                        cancel_event=cancel_event,
                        allow_resume_retry=False,
                    )

                if text_deltas:
                    return TurnResult(
                        text="".join(text_deltas).strip(),
                        cancelled=False,
                        conversation_id=self.conversation_id,
                        ttft_ms=ttft_ms,
                        first_tool_ms=first_tool_ms,
                        total_ms=total_ms,
                        tools_count=len(seen_tool_steps),
                        usage=usage,
                    )
                raise RuntimeError(f"agy process exited unexpectedly (exit code {code})")

            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                log.debug("Non-JSON stdout from agy %s: %s", self.session_key, line[:200])
                continue

            evt_type = evt.get("event")

            if evt_type == "init":
                init_data = evt.get("init") or evt
                conv_id = evt.get("conversation_id") or init_data.get("conversation_id")
                if conv_id:
                    self.conversation_id = str(conv_id)
                self.model_unverified = False

            elif evt_type == "step_update":
                self.model_unverified = False
                step = evt.get("step_update") or evt
                conv_id = step.get("conversation_id")
                if conv_id:
                    self.conversation_id = str(conv_id)
                step_type = step.get("step_type")
                state = (step.get("state") or "").upper()

                if step_type == "agent_response":
                    delta = step.get("text_delta")
                    if delta:
                        if ttft_ms is None:
                            ttft_ms = (time.monotonic() - t0) * 1000.0
                        text_deltas.append(delta)
                        if on_text_delta is not None and not (
                            cancel_event is not None and cancel_event.is_set()
                        ):
                            await on_text_delta(delta)

                elif step_type == "tool":
                    raw_idx = step.get("step_index")
                    if isinstance(raw_idx, int):
                        s_idx = raw_idx
                    else:
                        synthetic_step -= 1
                        s_idx = synthetic_step
                    tool_info = step.get("tool_info") or {}
                    tool_name = step.get("tool_name") or tool_info.get("name") or "tool"

                    if s_idx not in seen_tool_steps:
                        seen_tool_steps.add(s_idx)
                        if first_tool_ms is None:
                            first_tool_ms = (time.monotonic() - t0) * 1000.0
                        if on_tool_start is not None and not (
                            cancel_event is not None and cancel_event.is_set()
                        ):
                            await on_tool_start(s_idx, str(tool_name), tool_info)

                    if state == "DONE" and s_idx not in done_tool_steps:
                        done_tool_steps.add(s_idx)
                        if on_tool_done is not None and not (
                            cancel_event is not None and cancel_event.is_set()
                        ):
                            await on_tool_done(s_idx, str(tool_name))

            elif evt_type == "result":
                res = evt.get("result") or evt
                conv_id = res.get("conversation_id") or evt.get("conversation_id")
                if conv_id:
                    self.conversation_id = str(conv_id)
                if isinstance(res.get("usage"), dict):
                    usage = res["usage"]
                total_ms = (time.monotonic() - t0) * 1000.0
                status = (res.get("status") or "SUCCESS").upper()

                if status in ("INTERRUPTED", "CANCELED") or (
                    cancel_event is not None and cancel_event.is_set()
                ):
                    return TurnResult(
                        text=(res.get("response") or "".join(text_deltas)).strip(),
                        cancelled=True,
                        conversation_id=self.conversation_id,
                        ttft_ms=ttft_ms,
                        first_tool_ms=first_tool_ms,
                        total_ms=total_ms,
                        tools_count=len(seen_tool_steps),
                        usage=usage,
                    )

                if status != "SUCCESS":
                    if (
                        allow_resume_retry
                        and self._spawned_with_resume
                        and not seen_tool_steps
                        and not text_deltas
                    ):
                        log.warning(
                            "Resumed agy session %s returned %s; retrying fresh without --conversation",
                            self.session_key,
                            status,
                        )
                        await self.close(force=True, keep_conversation_id=False)
                        return await self._ask_locked(
                            prompt,
                            on_sent=None,
                            on_text_delta=on_text_delta,
                            on_tool_start=on_tool_start,
                            on_tool_done=on_tool_done,
                            cancel_event=cancel_event,
                            allow_resume_retry=False,
                        )
                    err = res.get("error") or res.get("message") or f"status={status}"
                    raise RuntimeError(f"Antigravity returned {status}: {err}")

                self.turns += 1
                self._spawned_with_resume = False
                self.model_unverified = False
                response_text = (res.get("response") or "".join(text_deltas)).strip()
                return TurnResult(
                    text=response_text,
                    cancelled=False,
                    conversation_id=self.conversation_id,
                    ttft_ms=ttft_ms,
                    first_tool_ms=first_tool_ms,
                    total_ms=total_ms,
                    tools_count=len(seen_tool_steps),
                    usage=usage,
                )


def _format_elapsed_sec(seconds: float) -> str:
    s = int(max(0.0, seconds))
    if s < 4:
        return ""
    if s < 60:
        return f"{s}s"
    return f"{s // 60}m {s % 60:02d}s"


class StreamResponder:
    """
    Per-turn non-blocking streaming progress & partial-reply controller.

    All `on_text_delta` / `on_tool_start` / `on_tool_done` callbacks return
    immediately without awaiting Telegram network RTT, coalescing updates via a
    single background flusher task so `agy` stdout consumption is never stalled.
    """

    def __init__(
        self,
        tg: TelegramAPI,
        *,
        chat_id: int,
        chat_type: str,
        thread_id: int | None,
        reply_to_msg_id: int | None,
        business_connection_id: str | None,
        streaming_mode: str,
        rich_mode: str,
        show_tool_activity: bool,
        draft_id: int | None,
        ai_action_icons: dict[str, tuple[str, str]] | None = None,
        heartbeat_sec: float = 4.0,
        empty_fallback_text: str = "Done.",
    ) -> None:
        self.tg = tg
        self.chat_id = chat_id
        self.chat_type = chat_type
        self.thread_id = thread_id or None
        self.reply_to_msg_id = reply_to_msg_id
        self.business_connection_id = business_connection_id
        self.streaming_mode = streaming_mode
        self.rich_mode = rich_mode
        self.show_tool_activity = show_tool_activity
        self.draft_id = draft_id
        self.ai_action_icons = ai_action_icons or {}
        self.heartbeat_sec = max(0.05, float(heartbeat_sec))
        self.empty_fallback_text = empty_fallback_text

        self._lock = asyncio.Lock()
        self._locked = False
        self._dirty_event = asyncio.Event()
        self._stop_event = asyncio.Event()
        self._force_flush = False
        self._flusher_task: asyncio.Task[None] | None = None
        self._buffer: list[str] = []
        self._tool_steps: list[tuple[int, str, str, bool]] = []  # (idx, category, label, done)
        self._started_ts: float = time.monotonic()
        self._last_flush_ts: float = 0.0
        self._last_flushed_len: int = 0
        self._next_allowed_ts: float = 0.0
        self._edit_msg_id: int | None = None
        self._edit_count: int = 0
        self._last_sent_content: str = ""

        # Decide initial transport
        is_private = (chat_type == "private") and not business_connection_id
        self._private_persistent_edit = is_private and (streaming_mode == "edit")
        if streaming_mode == "off":
            self.transport = "off"
        elif is_private and streaming_mode in ("auto", "draft") and draft_id:
            if streaming_mode == "auto" and rich_mode != "off":
                self.transport = "rich_draft"
            else:
                self.transport = "plain_draft"
        elif streaming_mode in ("auto", "edit"):
            self.transport = "edit"
        else:
            self.transport = "off"

    @property
    def edit_message_id(self) -> int | None:
        return self._edit_msg_id

    @property
    def current_text(self) -> str:
        return "".join(self._buffer)

    def _ensure_flusher(self) -> None:
        if self._locked or self.transport == "off":
            return
        if self._flusher_task is None or self._flusher_task.done():
            self._flusher_task = asyncio.create_task(self._flusher_loop())

    async def _sleep_or_stop(self, seconds: float) -> bool:
        """Sleep up to `seconds`, waking in 0ms if `_stop_event` fires. Returns True if stopped."""
        if self._locked or self._stop_event.is_set():
            return True
        if seconds <= 0:
            return False
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=seconds)
            return True
        except asyncio.TimeoutError:
            return self._locked or self._stop_event.is_set()

    async def start_thinking(self) -> None:
        """Send initial Thinking indicator and start background coalescing flusher."""
        if self.transport not in ("rich_draft", "plain_draft") and not self._private_persistent_edit:
            return
        await self._flush(force=True)
        if not self._locked and self.transport != "off":
            self._ensure_flusher()

    async def _flusher_loop(self) -> None:
        """Background coalescing writer + short draft heartbeat loop (re-renders after app reopen)."""
        try:
            while not self._locked and not self._stop_event.is_set() and self.transport != "off":
                timed_out = False
                dirty_wait = asyncio.create_task(self._dirty_event.wait())
                stop_wait = asyncio.create_task(self._stop_event.wait())
                try:
                    done, pending = await asyncio.wait(
                        {dirty_wait, stop_wait},
                        timeout=self.heartbeat_sec,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for p in pending:
                        p.cancel()
                        try:
                            await p
                        except asyncio.CancelledError:
                            pass
                    if stop_wait in done:
                        break
                    if not done:
                        timed_out = True
                except asyncio.CancelledError:
                    dirty_wait.cancel()
                    stop_wait.cancel()
                    raise

                if self._locked or self._stop_event.is_set() or self.transport == "off":
                    break

                if timed_out:
                    if (
                        self.transport in ("rich_draft", "plain_draft")
                        and (time.monotonic() - self._last_flush_ts) >= self.heartbeat_sec * 0.95
                    ):
                        await self._flush(force=True)
                    continue

                self._dirty_event.clear()
                force = self._force_flush
                self._force_flush = False

                now = time.monotonic()
                # Respect 429 backoff without blocking agy stdout reader
                if now < self._next_allowed_ts:
                    if await self._sleep_or_stop(min(self._next_allowed_ts - now, 2.0)):
                        break

                now = time.monotonic()
                if not force:
                    min_gap = 0.4 if self.transport in ("rich_draft", "plain_draft") else 1.5
                    gap = now - self._last_flush_ts
                    if gap < min_gap:
                        if await self._sleep_or_stop(min_gap - gap):
                            break
                        self._dirty_event.clear()

                await self._flush(force=force)
        except asyncio.CancelledError:
            pass

    async def on_tool_start(self, step_index: int, tool_name: str, tool_info: dict[str, Any]) -> None:
        if not self.show_tool_activity or self._locked:
            return
        cat, label = friendly_tool_label(tool_name, tool_info)
        self._tool_steps.append((step_index, cat, label, False))
        if len(self._tool_steps) > 6:
            self._tool_steps = self._tool_steps[-6:]
        if self.transport in ("rich_draft", "plain_draft") or self._private_persistent_edit:
            self._ensure_flusher()
            self._force_flush = True
            self._dirty_event.set()

    async def on_tool_done(self, step_index: int, tool_name: str) -> None:
        if not self.show_tool_activity or self._locked:
            return
        for idx, (s_idx, cat, label, _done) in enumerate(self._tool_steps):
            if s_idx == step_index:
                self._tool_steps[idx] = (s_idx, cat, label, True)
                break
        if self.transport == "rich_draft" or self._private_persistent_edit:
            self._ensure_flusher()
            self._dirty_event.set()

    async def on_text_delta(self, delta: str) -> None:
        if self._locked or not delta:
            return
        self._buffer.append(delta)
        if self.transport == "off":
            return
        self._ensure_flusher()
        if self._last_flushed_len == 0 or (self.transport == "edit" and self._edit_msg_id is None):
            self._force_flush = True
        self._dirty_event.set()

    async def drain(self) -> None:
        """Flush any currently buffered preview (primarily for deterministic tests)."""
        if not self._locked and self.transport != "off":
            await self._flush(force=True)

    def _elapsed_suffix(self) -> str:
        elapsed = _format_elapsed_sec(time.monotonic() - self._started_ts)
        return f" ({elapsed})" if elapsed else ""

    def _render_thinking_html(self) -> str:
        suffix = self._elapsed_suffix()
        if not self._tool_steps or not self.show_tool_activity:
            return f"<tg-thinking>Thinking…{suffix}</tg-thinking>"
        lines: list[str] = []
        for _idx, cat, label, done in self._tool_steps:
            esc_lbl = html_lib.escape(label)
            if done:
                lines.append(f"✓ {esc_lbl}")
            else:
                icon = self.ai_action_icons.get(cat)
                if icon:
                    emoji_id, fallback_em = icon
                    lines.append(
                        f'<tg-emoji emoji-id="{html_lib.escape(emoji_id)}">{fallback_em}</tg-emoji> {esc_lbl}'
                    )
                else:
                    lines.append(esc_lbl)
        if suffix and lines:
            lines[-1] = f"{lines[-1]}{suffix}"
        return f"<tg-thinking>{'<br>'.join(lines)}</tg-thinking>"

    def _render_rich_draft_html(self) -> str:
        thinking = self._render_thinking_html()
        partial = strip_vault_request_tags(strip_outbound_media_tags(self.current_text))
        if not partial:
            return thinking
        # Fence-safe & UTF-16-safe tail preview well below 32768 limit
        preview_src = safe_tail_preview(partial, 28000)
        body_html = markdown_to_telegram_html(preview_src)
        # Keep block-level <pre> and <blockquote> outside <p>...</p> for valid Rich HTML
        block_re = re.compile(
            r"(<pre>.*?</pre>|<blockquote(?:\s+expandable)?>.*?</blockquote>)",
            re.DOTALL,
        )
        parts: list[str] = [thinking]
        for seg in block_re.split(body_html):
            if not seg or not seg.strip():
                continue
            if block_re.fullmatch(seg):
                parts.append(seg)
            else:
                for para in re.split(r"\n{2,}", seg.strip()):
                    p_txt = para.strip()
                    if p_txt:
                        parts.append(f"<p>{p_txt}</p>")
        return "\n".join(parts)

    def _render_plain_draft_text(self) -> str:
        partial = sanitize_file_links(
            strip_vault_request_tags(strip_outbound_media_tags(self.current_text))
        ).strip()
        if not partial:
            suffix = self._elapsed_suffix()
            if self._tool_steps and self.show_tool_activity:
                active = [lbl for _, _, lbl, done in self._tool_steps if not done]
                base = active[-1] if active else self._tool_steps[-1][2]
                return f"{base}{suffix}"
            return f"Thinking…{suffix}" if suffix else ""
        if utf16_len(partial) > 4000:
            return "…\n" + truncate_utf16(partial, 3990, from_end=True)
        return partial

    def _render_edit_thinking_text(self) -> str:
        suffix = self._elapsed_suffix()
        if self._tool_steps and self.show_tool_activity:
            active = [lbl for _, _, lbl, done in self._tool_steps if not done]
            base = active[-1] if active else self._tool_steps[-1][2]
            return f"⏳ {base}{suffix}"
        return f"⏳ Thinking…{suffix}"

    async def _flush(self, *, force: bool) -> None:
        async with self._lock:
            if self._locked or self.transport == "off":
                return
            now = time.monotonic()
            if now < self._next_allowed_ts:
                return
            if not force and self.transport in ("rich_draft", "plain_draft") and (now - self._last_flush_ts) < 0.35:
                return

            if self.transport == "rich_draft":
                assert self.draft_id is not None
                rich_html = self._render_rich_draft_html()
                try:
                    await self.tg.send_rich_message_draft(
                        self.chat_id,
                        self.draft_id,
                        {"html": rich_html},
                        message_thread_id=self.thread_id,
                        can_stop=True,
                        keep_on_stop=False,
                    )
                    self._last_flush_ts = time.monotonic()
                    self._last_flushed_len = sum(len(s) for s in self._buffer)
                    return
                except TelegramAPIError as exc:
                    if exc.is_rate_limit and exc.retry_after is not None:
                        self._next_allowed_ts = time.monotonic() + exc.retry_after + 0.2
                        return
                    if exc.is_bad_request:
                        log.debug(
                            "sendRichMessageDraft 400 (%s); falling back to sendMessageDraft",
                            exc.description,
                        )
                        self.transport = "plain_draft"
                        # Fall through immediately to plain_draft
                    else:
                        log.debug("sendRichMessageDraft error: %s", exc)
                        return
                except Exception as exc:
                    log.debug("sendRichMessageDraft error: %s", exc)
                    return

            if self.transport == "plain_draft":
                assert self.draft_id is not None
                draft_text = self._render_plain_draft_text()
                try:
                    await self.tg.send_message_draft(
                        self.chat_id,
                        self.draft_id,
                        text=draft_text,
                        message_thread_id=self.thread_id,
                        can_stop=True,
                        keep_on_stop=False,
                    )
                    self._last_flush_ts = time.monotonic()
                    self._last_flushed_len = sum(len(s) for s in self._buffer)
                    return
                except TelegramAPIError as exc:
                    if exc.is_rate_limit and exc.retry_after is not None:
                        self._next_allowed_ts = time.monotonic() + exc.retry_after + 0.2
                        return
                    if exc.is_bad_request:
                        log.debug(
                            "sendMessageDraft 400 (%s); falling back to %s",
                            exc.description,
                            "edit" if self.streaming_mode == "auto" else "off",
                        )
                        self.transport = "edit" if self.streaming_mode == "auto" else "off"
                    else:
                        log.debug("sendMessageDraft error: %s", exc)
                        return
                except Exception as exc:
                    log.debug("sendMessageDraft error: %s", exc)
                    return

            if self.transport == "edit":
                partial = sanitize_file_links(strip_outbound_media_tags(self.current_text)).strip()
                if not partial:
                    if self._private_persistent_edit:
                        preview = self._render_edit_thinking_text()
                    else:
                        return
                elif utf16_len(partial) > 3900:
                    preview = truncate_utf16(partial, 3890) + "…"
                else:
                    preview = partial
                if preview == self._last_sent_content:
                    return
                try:
                    if self._edit_msg_id is None:
                        reply_params = (
                            {"message_id": self.reply_to_msg_id, "allow_sending_without_reply": True}
                            if self.reply_to_msg_id is not None
                            else None
                        )
                        msg = await self.tg.send_message(
                            self.chat_id,
                            preview,
                            message_thread_id=self.thread_id,
                            business_connection_id=self.business_connection_id,
                            reply_parameters=reply_params,
                            link_preview_options={"is_disabled": True},
                            retry_on_429=False,
                        )
                        self._edit_msg_id = msg.get("message_id")
                    else:
                        if self._edit_count >= 15:
                            return
                        await self.tg.edit_message_text(
                            preview,
                            chat_id=self.chat_id,
                            message_id=self._edit_msg_id,
                            business_connection_id=self.business_connection_id,
                            link_preview_options={"is_disabled": True},
                            retry_on_429=False,
                        )
                        self._edit_count += 1
                    self._last_sent_content = preview
                    self._last_flush_ts = time.monotonic()
                    self._last_flushed_len = sum(len(s) for s in self._buffer)
                except TelegramAPIError as exc:
                    if exc.is_not_modified:
                        return
                    if exc.is_rate_limit and exc.retry_after is not None:
                        self._next_allowed_ts = time.monotonic() + exc.retry_after + 0.2
                        return
                    log.debug("edit stream failed: %s", exc)
                except Exception as exc:
                    log.debug("edit stream failed: %s", exc)

    async def lock_and_stop(self) -> None:
        """
        Freeze the preview writer and drain any in-flight HTTP flush cleanly before
        finalization so `_edit_msg_id` is always captured and drafts never arrive
        out-of-order after the final message.
        """
        self._locked = True
        self._stop_event.set()
        self._dirty_event.set()
        task = self._flusher_task
        self._flusher_task = None
        if task is not None and not task.done():
            try:
                await asyncio.wait_for(task, timeout=22.0)
            except asyncio.TimeoutError:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            except asyncio.CancelledError:
                pass
        async with self._lock:
            self._locked = True

    async def finalize(
        self,
        final_markdown: str,
        *,
        reply_parameters: dict[str, Any] | None = None,
        reply_markup: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Send (or finalize edited message with) the persistent reply."""
        await self.lock_and_stop()
        text = (final_markdown or "").strip() or self.empty_fallback_text

        if self._edit_msg_id is not None:
            mode = self.rich_mode
            use_rich = (mode == "on") or (mode == "auto" and needs_rich_message(text))
            sent: list[dict[str, Any]] = []
            if use_rich:
                rich_md = sanitize_rich_markdown(text)
                if utf16_len(rich_md) <= TELEGRAM_RICH_MAX_LEN - 768:
                    try:
                        res = await self.tg.edit_message_text(
                            chat_id=self.chat_id,
                            message_id=self._edit_msg_id,
                            rich_message={"markdown": rich_md},
                            reply_markup=reply_markup,
                            business_connection_id=self.business_connection_id,
                        )
                        if isinstance(res, dict):
                            sent.append(res)
                        return sent
                    except TelegramAPIError as exc:
                        if exc.is_not_modified:
                            return sent
                        if not exc.is_bad_request:
                            raise
                        log.debug("editMessageText(rich) 400 (%s); falling back to HTML", exc.description)

            chunks = split_markdown_chunks(text, limit=3800) or [text]
            first_html = markdown_to_telegram_html(chunks[0])
            try:
                res = await self.tg.edit_message_text(
                    first_html,
                    chat_id=self.chat_id,
                    message_id=self._edit_msg_id,
                    parse_mode="HTML",
                    reply_markup=reply_markup if len(chunks) == 1 else None,
                    link_preview_options={"is_disabled": True},
                    business_connection_id=self.business_connection_id,
                )
                if isinstance(res, dict):
                    sent.append(res)
            except TelegramAPIError as exc:
                if exc.is_not_modified:
                    pass
                elif exc.is_bad_request:
                    plain = truncate_utf16(sanitize_file_links(chunks[0]), TELEGRAM_TEXT_MAX_LEN)
                    try:
                        res = await self.tg.edit_message_text(
                            plain,
                            chat_id=self.chat_id,
                            message_id=self._edit_msg_id,
                            reply_markup=reply_markup if len(chunks) == 1 else None,
                            link_preview_options={"is_disabled": True},
                            business_connection_id=self.business_connection_id,
                        )
                        if isinstance(res, dict):
                            sent.append(res)
                    except TelegramAPIError as exc2:
                        if not exc2.is_not_modified:
                            raise
                else:
                    raise

            if len(chunks) > 1:
                overflow_md = "\n\n".join(chunks[1:])
                more = await self.tg.send_formatted_text(
                    self.chat_id,
                    overflow_md,
                    rich_mode="off",
                    message_thread_id=self.thread_id,
                    business_connection_id=self.business_connection_id,
                    reply_markup=reply_markup,
                )
                sent.extend(more)
            return sent

        return await self.tg.send_formatted_text(
            self.chat_id,
            text,
            rich_mode=self.rich_mode,
            message_thread_id=self.thread_id,
            business_connection_id=self.business_connection_id,
            reply_parameters=reply_parameters,
            reply_markup=reply_markup,
        )


@dataclass
class ActiveGeneration:
    draft_id: int
    chat_id: int
    thread_id: int
    session: AgySession
    cancel_event: asyncio.Event
    responder: StreamResponder


class BridgeBot:
    def __init__(self, *, tg: TelegramAPI | None = None) -> None:
        token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        if not token and tg is None:
            sys.exit("Error: TELEGRAM_BOT_TOKEN environment variable is required.")

        allowed_raw = os.environ.get("ALLOWED_USER_IDS", "").strip()
        if not allowed_raw:
            sys.exit(
                "Error: ALLOWED_USER_IDS environment variable is required (comma-separated Telegram user IDs)."
            )
        try:
            allowed_list = parse_id_list(allowed_raw, env_name="ALLOWED_USER_IDS")
        except ValueError as exc:
            sys.exit(f"Error: {exc}")
        if not allowed_list:
            sys.exit("Error: ALLOWED_USER_IDS must contain at least one numeric Telegram user ID.")
        self.owner_user_id: int = allowed_list[0]
        self.allowed_users: set[int] = set(allowed_list)

        # Core CLI & workspace paths
        self.agy_bin = os.environ.get("AGY_BIN", "agy").strip() or "agy"
        self.workdir = str(Path(os.environ.get("AGY_WORKDIR", os.getcwd())).expanduser().resolve())
        self.business_workdir = str((Path(self.workdir).parent / "business_sandbox").resolve())
        self.agy_mode = os.environ.get("AGY_MODE", "auto").strip().lower() or "auto"
        self.default_model = os.environ.get("AGY_MODEL", "").strip()
        self.default_effort = os.environ.get("AGY_EFFORT", "").strip().lower()
        self.agy_extra_args = os.environ.get("AGY_EXTRA_ARGS", "").strip()

        # Persona options
        self.persona_style = os.environ.get("PERSONA_STYLE", "butler").strip().lower() or "butler"
        self.owner_name = os.environ.get("OWNER_NAME", "").strip()

        # Telegram Bot API 10.5 AI Agents & Group Chat options
        self.streaming_mode = os.environ.get("STREAMING_MODE", "auto").strip().lower() or "auto"
        self.rich_messages = os.environ.get("RICH_MESSAGES", "auto").strip().lower() or "auto"
        self.show_tools = parse_bool(os.environ.get("SHOW_TOOL_ACTIVITY", "true"), default=True)
        raw_group_mode = os.environ.get("GROUP_MODE", "mention").strip().lower() or "mention"
        if raw_group_mode in ("wakeword", "wake-word", "wake"):
            raw_group_mode = "wake_word"
        if raw_group_mode not in ("mention", "wake_word", "all", "off"):
            log.warning("Unknown GROUP_MODE=%r; falling back to 'mention'", raw_group_mode)
            raw_group_mode = "mention"
        self.group_mode = raw_group_mode
        self.group_wake_words: list[str] = parse_wake_words(os.environ.get("GROUP_WAKE_WORDS", ""))
        self.group_wake_word_max_typos: int = max(
            0, min(2, parse_int(os.environ.get("GROUP_WAKE_WORD_MAX_TYPOS", "1"), 1))
        )
        try:
            self.allowed_group_ids: set[int] = set(
                parse_id_list(os.environ.get("ALLOWED_GROUP_IDS", ""), env_name="ALLOWED_GROUP_IDS")
            )
        except ValueError as exc:
            sys.exit(f"Error: {exc}")

        raw_proc_react = os.environ.get("GROUP_PROCESSING_REACTION", "👀")
        self.group_processing_reaction = self._resolve_reaction_option(
            "GROUP_PROCESSING_REACTION", raw_proc_react, fallback=("emoji", "👀")
        )
        raw_done_react = os.environ.get("GROUP_DONE_REACTION", "")
        self.group_done_reaction = self._resolve_reaction_option(
            "GROUP_DONE_REACTION", raw_done_react, fallback=(None, None)
        )

        self.enable_private_topics = parse_bool(os.environ.get("ENABLE_PRIVATE_TOPICS", "true"), True)
        self.enable_guest_mode = parse_bool(os.environ.get("ENABLE_GUEST_MODE", "false"), False)
        self.enable_inline_mode = parse_bool(os.environ.get("ENABLE_INLINE_MODE", "false"), False)
        self.enable_business_mode = parse_bool(os.environ.get("ENABLE_BUSINESS_MODE", "false"), False)
        self.allow_bot_to_bot = parse_bool(os.environ.get("ALLOW_BOT_TO_BOT", "false"), False)
        try:
            self.allowed_bot_ids: set[int] = set(
                parse_id_list(os.environ.get("ALLOWED_BOT_IDS", ""), env_name="ALLOWED_BOT_IDS")
            )
        except ValueError as exc:
            sys.exit(f"Error: {exc}")
        self.auto_configure_bot_settings = parse_bool(
            os.environ.get("AUTO_CONFIGURE_BOT_SETTINGS", "true"), True
        )

        # Latency, watchdog & session management
        self.prewarm_sessions = max(0, parse_int(os.environ.get("PREWARM_SESSIONS", "1"), 1))
        self.max_live_sessions = max(1, parse_int(os.environ.get("MAX_LIVE_SESSIONS", "4"), 4))
        self.session_idle_timeout_min = max(
            5, parse_int(os.environ.get("SESSION_IDLE_TIMEOUT_MIN", "60"), 60)
        )
        raw_turn_to = os.environ.get("TURN_TIMEOUT_SEC") or os.environ.get(
            "AGY_TURN_IDLE_TIMEOUT_SEC"
        )
        self.turn_timeout_sec: float = max(0.0, parse_float(raw_turn_to, 300.0))
        self.album_debounce_sec: float = max(
            0.05, parse_float(os.environ.get("ALBUM_DEBOUNCE_SEC"), 1.2)
        )

        # Secure Vault (Bitwarden Secrets Manager + HA Ingress UI + Chromium blind CDP fill)
        self.ha_external_url = os.environ.get("HA_EXTERNAL_URL", "").strip().rstrip("/")
        self.ha_addon_slug = os.environ.get("HA_ADDON_SLUG", "").strip()
        self.ha_ingress_panel: bool = True
        self.chromium_addon_slug = os.environ.get("CHROMIUM_ADDON_SLUG", "").strip()
        bws_token = os.environ.get("BWS_ACCESS_TOKEN", "").strip()
        bws_project_id = os.environ.get("BWS_PROJECT_ID", "").strip()
        bws_server_url = os.environ.get("BWS_SERVER_URL", "").strip()
        bws_bin = os.environ.get("BWS_BIN", "/usr/local/bin/bws").strip() or "/usr/local/bin/bws"
        chromium_cdp_url = os.environ.get("CHROMIUM_CDP_URL", "").strip()
        self.vault_socket_path = os.environ.get("VAULT_SOCKET_PATH", "").strip()
        self.ingress_port = parse_int(os.environ.get("INGRESS_PORT", "0"), 0)
        self.ttyd_internal_port = parse_int(os.environ.get("TTYD_INTERNAL_PORT", "8098"), 8098)
        self._pending_browser_handoffs: dict[str, dict[str, Any]] = {}

        extra_secrets = [s for s in (token, bws_token) if s]

        # Persistent State & Memory
        default_state = Path(self.workdir).parent / "state.json"
        self.state_store = SessionStateStore(
            Path(os.environ.get("STATE_FILE", str(default_state))).expanduser()
        )
        default_mem_dir = Path(self.workdir) / "memory"
        mem_dir = Path(os.environ.get("MEMORY_DIR", str(default_mem_dir))).expanduser()
        proto_tpl_raw = os.environ.get("MEMORY_PROTOCOL_TEMPLATE", "").strip()
        proto_tpl = Path(proto_tpl_raw) if proto_tpl_raw else None
        self.memory = MemoryManager(
            memory_dir=mem_dir,
            protocol_template=proto_tpl,
            repo=os.environ.get("MEMORY_SYNC_REPO", ""),
            token=os.environ.get("MEMORY_SYNC_TOKEN", ""),
            branch=os.environ.get("MEMORY_SYNC_BRANCH", "main"),
            sync_interval_sec=parse_int(os.environ.get("MEMORY_SYNC_INTERVAL_SEC", "300"), 300),
            dream_hour=parse_int(os.environ.get("MEMORY_DREAM_HOUR", "4"), 4),
            dream_model=os.environ.get("MEMORY_DREAM_MODEL", "gemini-4-hydrogen-medium"),
            agy_mode=self.agy_mode,
            extra_secrets=extra_secrets or None,
        )

        self.bws_client = BwsClient(
            access_token=bws_token,
            project_id=bws_project_id,
            server_url=bws_server_url,
            bws_bin=bws_bin,
        )
        self.cdp_injector = CdpCredentialInjector(chromium_cdp_url)
        self.vault_broker = VaultBroker(
            bws=self.bws_client,
            cdp=self.cdp_injector,
            pending=PendingRequestStore(),
            socket_path=self.vault_socket_path or "/run/agy-vault.sock",
            on_secret_saved=self._on_vault_secret_saved,
            on_otp_injected=self._on_vault_otp_injected,
        )
        self.vault_ingress: VaultIngressServer | None = (
            VaultIngressServer(
                self.vault_broker,
                listen_host="0.0.0.0",
                listen_port=self.ingress_port,
                ttyd_host="127.0.0.1",
                ttyd_port=self.ttyd_internal_port,
            )
            if self.ingress_port > 0
            else None
        )

        # Local / HA Voice Speech-to-Text service (Wyoming / HA Core STT)
        self.voice_stt = VoiceSTTService(STTConfig.from_env())
        self._voice_stt_cache: OrderedDict[tuple[str, int, int, str], tuple[Path, STTResult]] = (
            OrderedDict()
        )

        # Runtime state
        self.tg = tg or TelegramAPI(token)
        self.bot_id: int = 0
        self.bot_username: str = ""
        self.bot_usernames: set[str] = set()
        self.can_read_all_group_messages: bool | None = None
        self._bot_settings_applied: bool = False
        self._get_me_retry_delay: float = 1.0
        self.ai_action_icons: dict[str, tuple[str, str]] = {}

        self.sessions: dict[str, AgySession] = {}
        self.active_generations: dict[int, ActiveGeneration] = {}
        self.active_turns: dict[str, tuple[asyncio.Event, StreamResponder]] = {}
        self._ingress_locks: dict[str, asyncio.Lock] = {}
        self._running_sessions: set[str] = set()
        self._pending_queues: dict[str, list[tuple[dict[str, Any], asyncio.Task[bool] | None]]] = {}
        self._retry_prompts: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._pending_forgets: OrderedDict[str, tuple[int, str]] = OrderedDict()

        self._draft_counter: int = secrets.randbelow(2**30) + 1
        self._reaction_unsupported_chats: set[int] = set()
        self._implicit_topics: set[tuple[int, int]] = set()
        self._media_groups: dict[str, list[dict[str, Any]]] = {}
        self._media_group_timers: dict[str, asyncio.Task[None]] = {}
        self._business_connections: dict[str, dict[str, Any]] = {}
        self._inline_queries: OrderedDict[str, str] = OrderedDict()

        # Bot-to-Bot loop prevention state
        self._b2b_recent_hashes: dict[tuple[int, int], list[tuple[float, str]]] = {}
        self._b2b_last_ts: dict[tuple[int, int], float] = {}
        self._b2b_consecutive: dict[int, int] = {}

        self._stop_event = asyncio.Event()
        self._idle_task: asyncio.Task[None] | None = None
        self._identity_task: asyncio.Task[None] | None = None

    @staticmethod
    def _resolve_reaction_option(
        opt_name: str,
        raw: str | None,
        *,
        fallback: tuple[str | None, str | None],
    ) -> tuple[str | None, str | None]:
        if raw is None or not str(raw).strip():
            return (None, None)
        kind, val = normalize_reaction_emoji(raw)
        if kind is not None:
            return (kind, val)
        log.warning(
            "%s=%r is not a valid Telegram reaction emoji. Valid options include: %s. Falling back to %r.",
            opt_name,
            raw,
            " ".join(RECOMMENDED_PROCESSING_EMOJIS),
            fallback[1] or "(disabled)",
        )
        return fallback

    @staticmethod
    def _reaction_payload(spec: tuple[str | None, str | None]) -> list[dict[str, Any]] | None:
        kind, val = spec
        if not kind or not val:
            return None
        if kind == "custom_emoji":
            return [{"type": "custom_emoji", "custom_emoji_id": val}]
        return [{"type": "emoji", "emoji": val}]

    def _next_draft_id(self) -> int:
        self._draft_counter = (self._draft_counter % (2**31 - 2)) + 1
        return self._draft_counter

    def _is_butler_dm(
        self, chat_type: str, *, business_connection_id: str | None = None
    ) -> bool:
        return (
            self.persona_style == "butler"
            and chat_type == "private"
            and not business_connection_id
        )

    def _owner_addr(self) -> str:
        return f"Master {self.owner_name}" if self.owner_name else "Sir"

    def _build_agy_cmd(
        self,
        *,
        mode: str | None = None,
        model: str | None = None,
        effort: str | None = None,
        conversation_id: str | None = None,
        one_shot_prompt: str | None = None,
        output_format: str = "stream-json",
    ) -> list[str]:
        return build_agy_cmd(
            self.agy_bin,
            mode=self.agy_mode if mode is None else mode,
            model=self.default_model if model is None else model,
            effort=self.default_effort if effort is None else effort,
            extra_args=self.agy_extra_args,
            conversation_id=conversation_id,
            one_shot_prompt=one_shot_prompt,
            output_format=output_format,
        )

    def _session_key(
        self,
        chat_id: int,
        thread_id: int | None = None,
        *,
        prefix: str = "",
        business_connection_id: str | None = None,
    ) -> str:
        if business_connection_id:
            return f"biz:{business_connection_id}:{chat_id}"
        if prefix:
            return f"{prefix}:{chat_id}"
        return SessionStateStore.session_key(chat_id, thread_id)

    def _any_session_busy(self) -> bool:
        return any(s.busy for s in self.sessions.values())

    async def _finish_queued_reactions(
        self,
        items: list[tuple[dict[str, Any], asyncio.Task[bool] | None]],
        *,
        succeeded: bool,
    ) -> None:
        """Clear or finalize processing reactions on queued group messages."""
        for qm, rtask in items:
            if rtask is None:
                continue
            try:
                reacted = await rtask
            except Exception:
                reacted = False
            if reacted:
                q_chat_id = (qm.get("chat") or {}).get("id")
                q_msg_id = qm.get("message_id")
                if q_chat_id is not None and q_msg_id is not None:
                    await self._finish_group_reaction(
                        int(q_chat_id), int(q_msg_id), succeeded=succeeded
                    )

    async def _cancel_session_turn(self, session_key: str, sess: AgySession) -> None:
        """Cancel any active turn for `session_key` across draft, edit, group, and off modes."""
        dropped = self._pending_queues.pop(session_key, [])
        if dropped:
            await self._finish_queued_reactions(dropped, succeeded=False)
        active = self.active_turns.get(session_key)
        if active is not None:
            ev, resp = active
            ev.set()
            await resp.lock_and_stop()
        for gen in list(self.active_generations.values()):
            if gen.session is sess:
                gen.cancel_event.set()
                await gen.responder.lock_and_stop()
        if sess.busy:
            await sess.cancel_active_turn()

    async def _enforce_live_session_cap(self, exclude_key: str) -> None:
        alive = [s for k, s in self.sessions.items() if k != exclude_key and s.alive]
        if len(alive) < self.max_live_sessions:
            return
        candidates = sorted(
            (s for s in alive if not s.busy and not s.lock.locked()),
            key=lambda s: s.last_active_ts,
        )
        while len(alive) >= self.max_live_sessions and candidates:
            victim = candidates.pop(0)
            if victim.busy or victim.lock.locked():
                continue
            async with victim.lock:
                if victim.alive and not victim.busy:
                    log.info("LRU-evicting idle agy session %s (preserving conversation_id)", victim.session_key)
                    await victim.close(force=False, keep_conversation_id=True)
            alive = [s for k, s in self.sessions.items() if k != exclude_key and s.alive]

    def get_session(
        self,
        chat_id: int,
        thread_id: int | None = None,
        *,
        prefix: str = "",
        business_connection_id: str | None = None,
    ) -> AgySession:
        key = self._session_key(
            chat_id, thread_id, prefix=prefix, business_connection_id=business_connection_id
        )
        sess = self.sessions.get(key)
        if sess is not None:
            return sess

        is_isolated = bool(business_connection_id or prefix)
        stored = {} if is_isolated else (self.state_store.get(key) or {})
        model = stored.get("model") if stored.get("model") is not None else self.default_model
        effort = stored.get("effort") if stored.get("effort") is not None else self.default_effort
        eff_model = model if model else self.default_model
        eff_effort = effort if effort else self.default_effort

        if business_connection_id:
            # P0-4: Third-party business chats run in a restricted read-only sandbox with
            # NO private memory, NO HA skill, and NO SUPERVISOR_TOKEN!
            def _make_biz_cmd(conv_id: str | None) -> list[str]:
                return self._build_agy_cmd(
                    mode="plan",
                    model=sess.model,
                    effort=sess.effort,
                    conversation_id=conv_id,
                )

            sess = AgySession(
                session_key=key,
                chat_id=chat_id,
                thread_id=0,
                cmd_builder=_make_biz_cmd,
                workdir=self.business_workdir,
                model=eff_model,
                effort=eff_effort,
                conversation_id=None,
                turns=0,
                turn_idle_timeout_sec=self.turn_timeout_sec,
                strip_supervisor_env=True,
            )
        else:
            def _make_cmd(conv_id: str | None) -> list[str]:
                return self._build_agy_cmd(
                    model=sess.model,
                    effort=sess.effort,
                    conversation_id=conv_id,
                )

            sess = AgySession(
                session_key=key,
                chat_id=chat_id,
                thread_id=thread_id or 0,
                cmd_builder=_make_cmd,
                workdir=self.workdir,
                model=eff_model,
                effort=eff_effort,
                conversation_id=stored.get("conversation_id") if not prefix else None,
                turns=int(stored.get("turns") or 0),
                turn_idle_timeout_sec=self.turn_timeout_sec,
                strip_supervisor_env=bool(prefix == "guest"),
            )
        self.sessions[key] = sess
        return sess

    # ------------------------------------------------------------------
    # Startup bootstrap & resilient getMe identity (Bot API 10.5)
    # ------------------------------------------------------------------

    @property
    def _needs_all_group_messages(self) -> bool:
        """True when Telegram must deliver non-mention group messages to this bot."""
        return self.group_mode == "all" or (
            self.group_mode == "wake_word" and bool(self.group_wake_words)
        )

    async def _ensure_bot_identity(self, *, max_attempts: int = 3) -> bool:
        """Fetch BotFullInfo via getMe with exponential backoff; returns True once known."""
        if self.bot_id and self.bot_usernames:
            return True
        delay = self._get_me_retry_delay
        for attempt in range(max(1, max_attempts)):
            try:
                me = await self.tg.get_me()
                self.bot_id = int(me.get("id") or 0)
                self.bot_username = str(me.get("username") or "").lstrip("@")
                names = {self.bot_username.lower()} if self.bot_username else set()
                for u in me.get("active_usernames") or []:
                    if isinstance(u, str) and u.strip():
                        names.add(u.strip().lstrip("@").lower())
                self.bot_usernames = names
                raw_read_all = me.get("can_read_all_group_messages")
                self.can_read_all_group_messages = (
                    bool(raw_read_all) if raw_read_all is not None else None
                )
                log.info(
                    "Connected as @%s (id=%s, usernames=%s, topics=%s, sidebar=%s, read_all_groups=%s)",
                    self.bot_username,
                    self.bot_id,
                    sorted(self.bot_usernames),
                    me.get("has_topics_enabled"),
                    me.get("has_topic_sidebar"),
                    self.can_read_all_group_messages,
                )
                return bool(self.bot_id)
            except Exception as exc:
                log.warning(
                    "getMe attempt %d/%d failed: %s",
                    attempt + 1,
                    max_attempts,
                    exc,
                )
                if attempt + 1 < max_attempts:
                    await asyncio.sleep(delay)
                    delay = min(delay * 2.0, 15.0)
        return False

    async def _apply_bot_settings_and_commands(self) -> None:
        if self._bot_settings_applied:
            return
        if self.group_mode == "wake_word" and not self.group_wake_words:
            log.warning(
                "group_mode='wake_word' has no group_wake_words configured; "
                "only @mentions, replies, and commands will trigger the bot in groups."
            )
        elif self.group_mode == "mention" and self.group_wake_words:
            log.info(
                "group_wake_words=%s is configured while group_mode='mention'; "
                "set group_mode='wake_word' to activate wake-word triggering.",
                self.group_wake_words,
            )

        settings_ok = False
        if self.auto_configure_bot_settings:
            try:
                await self.tg.set_my_settings(
                    has_topics_enabled=self.enable_private_topics,
                    allows_users_to_create_topics=self.enable_private_topics,
                    has_topic_sidebar=self.enable_private_topics,
                    can_join_groups=(self.group_mode != "off"),
                    can_read_all_group_messages=self._needs_all_group_messages,
                    supports_guest_queries=self.enable_guest_mode,
                    supports_inline_queries=self.enable_inline_mode,
                    can_connect_to_business=self.enable_business_mode,
                    can_communicate_with_bots=self.allow_bot_to_bot,
                    callback_query_mode="default",
                )
                settings_ok = True
            except Exception as exc:
                log.warning("setMySettings skipped/unsupported: %s", exc)

        if self._needs_all_group_messages:
            if settings_ok and self.can_read_all_group_messages is False:
                try:
                    me = await self.tg.get_me()
                    raw_read_all = me.get("can_read_all_group_messages")
                    if raw_read_all is not None:
                        self.can_read_all_group_messages = bool(raw_read_all)
                except Exception as exc:
                    log.debug("Post-setMySettings getMe check failed: %s", exc)
            if self.can_read_all_group_messages is False:
                log.warning(
                    "group_mode='%s' requires receiving non-mention group messages, "
                    "but Telegram reports can_read_all_group_messages=False. "
                    "Disable Group Privacy in @BotFather (/setprivacy -> Disable) "
                    "or promote @%s to group admin.",
                    self.group_mode,
                    self.bot_username or "bot",
                )

        await self._register_commands()

        try:
            ss = await self.tg.get_sticker_set("AIActions")
            self._parse_ai_action_stickers(ss)
        except Exception as exc:
            log.debug("AIActions sticker set not loaded (non-fatal): %s", exc)
        self._bot_settings_applied = True

    async def _identity_retry_loop(self) -> None:
        try:
            while not self._stop_event.is_set() and not (self.bot_id and self.bot_usernames):
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=15.0)
                    break
                except asyncio.TimeoutError:
                    pass
                if await self._ensure_bot_identity(max_attempts=1):
                    await self._apply_bot_settings_and_commands()
                    break
        except asyncio.CancelledError:
            pass

    def _discover_addon_slug_sync(self) -> tuple[str, bool]:
        """Best-effort lookup of this HAOS add-on's installed slug & sidebar panel flag via Supervisor API."""
        sup_tok = os.environ.get("SUPERVISOR_TOKEN", "").strip()
        if not sup_tok:
            return ("", True)
        import urllib.request

        req = urllib.request.Request(
            "http://supervisor/addons/self/info",
            headers={"Authorization": f"Bearer {sup_tok}", "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            info = (data or {}).get("data") or {}
            slug = str(info.get("slug") or "").strip()
            panel = bool(info.get("ingress_panel", True))
            return (slug, panel)
        except Exception as exc:
            log.debug("Supervisor self/info slug lookup skipped: %s", exc)
            return ("", True)

    def _vault_ingress_url(self) -> str:
        if not self.ha_external_url:
            return ""
        if self.ha_addon_slug:
            if getattr(self, "ha_ingress_panel", True):
                return f"{self.ha_external_url}/{self.ha_addon_slug}"
            return f"{self.ha_external_url}/app/{self.ha_addon_slug}/ingress"
        return f"{self.ha_external_url}/config/apps"

    def _vault_open_keyboard(self, *, label: str = "🔐 Open HA Vault UI") -> dict[str, Any] | None:
        url = self._vault_ingress_url()
        if not url:
            return None
        return {
            "inline_keyboard": [
                [{"text": label, "url": url}]
            ]
        }

    def _chromium_ingress_url(self) -> str:
        """Build the Home Assistant Ingress URL for the live Chromium add-on Web UI."""
        raw_slug = (self.chromium_addon_slug or "").strip()
        if raw_slug.startswith(("http://", "https://")):
            return raw_slug
        if not self.ha_external_url:
            return ""
        if raw_slug:
            if raw_slug.startswith("/"):
                return f"{self.ha_external_url}{raw_slug}"
            return f"{self.ha_external_url}/app/{raw_slug}/ingress"
        if self.cdp_injector.cdp_url:
            try:
                host = (urllib.parse.urlparse(self.cdp_injector.cdp_url).hostname or "").strip().lower()
            except Exception:
                host = ""
            if re.fullmatch(r"(?:[0-9a-f]{8}|local)-[a-z0-9][a-z0-9_-]*", host):
                derived = host.replace("-", "_")
                return f"{self.ha_external_url}/app/{derived}/ingress"
        return f"{self.ha_external_url}/config/apps"

    def _sweep_browser_handoffs(self) -> None:
        now = time.time()
        expired = [hid for hid, rec in self._pending_browser_handoffs.items() if rec.get("expires_at", 0) <= now]
        for hid in expired:
            self._pending_browser_handoffs.pop(hid, None)
        if len(self._pending_browser_handoffs) > 50:
            oldest = sorted(self._pending_browser_handoffs.items(), key=lambda kv: kv[1].get("created_at", 0))
            for hid, _ in oldest[: len(self._pending_browser_handoffs) - 50]:
                self._pending_browser_handoffs.pop(hid, None)

    def _browser_handoff_keyboard(self, handoff_id: str) -> dict[str, Any]:
        rows: list[list[dict[str, Any]]] = []
        url = self._chromium_ingress_url()
        if url:
            rows.append([{"text": "🌐 Open Chromium", "url": url}])
        rows.append(
            [
                {"text": "✅ Done — Continue", "callback_data": f"bh:done:{handoff_id}"},
                {"text": "❌ Cancel", "callback_data": f"bh:cancel:{handoff_id}"},
            ]
        )
        return {"inline_keyboard": rows}

    async def _on_vault_secret_saved(
        self, req: PendingCredentialRequest | None, meta: dict[str, Any]
    ) -> None:
        """Notify owner DM (and waiting agent turn, if requested) with non-secret metadata only."""
        key = str(meta.get("key") or "")
        label = str(meta.get("label") or key)
        domains = ", ".join(meta.get("domains") or []) or "(none)"
        verb = "Updated" if meta.get("updated") else "Saved"
        chat_id = req.chat_id if req is not None else self.owner_user_id
        thread_id = req.thread_id if req is not None else None

        if req is not None and req.prompt_msg_id:
            try:
                await self.tg.call(
                    "editMessageReplyMarkup",
                    {
                        "chat_id": chat_id,
                        "message_id": req.prompt_msg_id,
                        "reply_markup": {"inline_keyboard": []},
                    },
                    timeout=10.0,
                )
            except Exception:
                pass

        try:
            await self.tg.send_formatted_text(
                chat_id,
                f"🔐 {verb} **{label}** (`{key}`) for `{domains}` straight to Bitwarden.",
                rich_mode="off",
                message_thread_id=thread_id or None,
            )
        except Exception as exc:
            log.warning("Failed sending vault confirmation DM: %s", exc)

        if req is not None and req.notify_agent:
            sess_key = self._session_key(chat_id, thread_id)
            followup = (
                f'[Vault confirmation: Owner saved Bitwarden credential "{key}" ("{label}") '
                f"for allowed domain(s): {domains}. Passwords are never visible to you — "
                f"use `vault-fill --secret {key} --submit` on the matching Chromium tab to proceed.]"
            )
            asyncio.create_task(
                self._run_turn_and_drain_queue(
                    sess_key=sess_key,
                    chat_id=chat_id,
                    chat_type="private",
                    chat_title="",
                    thread_id=thread_id or 0,
                    msg_id=None,
                    sender_id=self.owner_user_id,
                    sender_name=self.owner_name or "Owner",
                    prompt_text=followup,
                    business_connection_id=None,
                )
            )

    async def _on_vault_otp_injected(
        self, req: PendingCredentialRequest | None, res: dict[str, Any]
    ) -> None:
        """Notify owner DM (and waiting agent turn, if requested) after blind one-time code inject."""
        origin = str(res.get("origin") or "Chromium")
        split_n = int(res.get("split_boxes") or 0)
        submitted = bool(res.get("submitted"))
        box_note = f" ({split_n} split boxes)" if split_n else ""
        sub_note = " and submitted" if submitted else ""
        chat_id = req.chat_id if req is not None else self.owner_user_id
        thread_id = req.thread_id if req is not None else None

        if req is not None and req.prompt_msg_id:
            try:
                await self.tg.call(
                    "editMessageReplyMarkup",
                    {
                        "chat_id": chat_id,
                        "message_id": req.prompt_msg_id,
                        "reply_markup": {"inline_keyboard": []},
                    },
                    timeout=10.0,
                )
            except Exception:
                pass

        try:
            await self.tg.send_formatted_text(
                chat_id,
                f"⚡ Blind-injected one-time code into `{origin}`{box_note}{sub_note}.",
                rich_mode="off",
                message_thread_id=thread_id or None,
            )
        except Exception as exc:
            log.warning("Failed sending OTP injection confirmation DM: %s", exc)

        if req is not None and req.notify_agent:
            sess_key = self._session_key(chat_id, thread_id)
            followup = (
                f"[Vault confirmation: Owner blindly injected the one-time verification code into "
                f"Chromium on {origin}{box_note} (submitted={submitted}). The code is never visible "
                f"to you — inspect the current Chromium tab state now and continue the task.]"
            )
            asyncio.create_task(
                self._run_turn_and_drain_queue(
                    sess_key=sess_key,
                    chat_id=chat_id,
                    chat_type="private",
                    chat_title="",
                    thread_id=thread_id or 0,
                    msg_id=None,
                    sender_id=self.owner_user_id,
                    sender_name=self.owner_name or "Owner",
                    prompt_text=followup,
                    business_connection_id=None,
                )
            )

    async def bootstrap(self) -> None:
        """Initialize memory, vault broker/ingress, BotFullInfo (with retries), and Bot API 10.5 settings."""
        if not self.ha_addon_slug and os.environ.get("SUPERVISOR_TOKEN"):
            self.ha_addon_slug, self.ha_ingress_panel = await asyncio.to_thread(
                self._discover_addon_slug_sync
            )

        # Start privileged VaultBroker Unix socket & HA Ingress Vault/Terminal router
        if self.vault_socket_path:
            try:
                await self.vault_broker.start_socket_server()
            except Exception as exc:
                log.warning("Failed starting VaultBroker Unix socket: %s", exc)
        if self.vault_ingress is not None:
            try:
                await self.vault_ingress.start()
            except Exception as exc:
                log.warning("Failed starting VaultIngressServer on port %d: %s", self.ingress_port, exc)

        try:
            await asyncio.to_thread(self.memory.ensure_initialized)
            if self.memory.sync_enabled:
                sync_msg = await self.memory.sync_now(reason="startup")
                log.info("[memory-sync] startup: %s", sync_msg)
        except Exception as exc:
            log.warning("Memory initialization warning: %s", exc)

        # 1. Fetch BotFullInfo via getMe (retry on boot-before-network)
        got_me = await self._ensure_bot_identity(max_attempts=3)
        if got_me:
            await self._apply_bot_settings_and_commands()
        else:
            log.warning("Bot identity not yet available; retrying getMe in background")
            self._identity_task = asyncio.create_task(self._identity_retry_loop())

        # 5. Start memory background sync/dream loops + idle session sweeper
        async def _memory_alert(alert_msg: str) -> None:
            try:
                await self.tg.send_formatted_text(
                    self.owner_user_id,
                    f"⚠️ **Memory Sync Alert**\n{alert_msg}",
                    rich_mode="off",
                )
            except Exception as exc:
                log.warning("Failed sending memory alert DM: %s", exc)

        self.memory.start_background_loops(
            self.agy_bin,
            self.workdir,
            on_alert=_memory_alert,
            is_busy=self._any_session_busy,
        )
        self._idle_task = asyncio.create_task(self._idle_eviction_loop())

        # 6. Pre-warm up to PREWARM_SESSIONS asynchronously
        if self.prewarm_sessions > 0:
            asyncio.create_task(self._prewarm_startup_sessions())

    def _parse_ai_action_stickers(self, sticker_set: dict[str, Any]) -> None:
        emoji_map = {
            "🔎": "search",
            "🔍": "search",
            "🌐": "web",
            "📄": "read",
            "📖": "read",
            "✏": "write",
            "✍": "write",
            "⚙": "cmd",
            "💻": "code",
            "🏠": "ha",
            "🤖": "agent",
        }
        for st in sticker_set.get("stickers") or []:
            cid = st.get("custom_emoji_id")
            em = (st.get("emoji") or "").replace("\ufe0f", "")
            if cid and em in emoji_map and emoji_map[em] not in self.ai_action_icons:
                self.ai_action_icons[emoji_map[em]] = (str(cid), st.get("emoji") or em)

    async def _register_commands(self) -> None:
        private_cmds = [
            {"command": "start", "description": "Welcome & quick overview"},
            {"command": "help", "description": "Show commands & tips"},
            {"command": "new", "description": "Start a fresh conversation (keeps memory)"},
            {"command": "stop", "description": "Cancel active turn or reset session"},
            {"command": "status", "description": "Session, model, latency & memory info"},
            {"command": "topic", "description": "Create, rename, or delete a topic"},
            {"command": "model", "description": "View or switch Antigravity model"},
            {"command": "effort", "description": "View or switch reasoning effort"},
            {"command": "memory", "description": "Inspect, search, sync, or dream memory"},
            {"command": "remember", "description": "Save a fact to persistent memory"},
            {"command": "forget", "description": "Remove matching facts from memory"},
            {"command": "vault", "description": "Save/list Bitwarden logins or inject one-time code"},
            {"command": "browser", "description": "Open live Chromium UI & inspect open tabs"},
            {"command": "fast", "description": "One-shot fast query (Hydrogen Low)"},
            {"command": "deep", "description": "One-shot deep query (Neon High)"},
            {"command": "compact", "description": "Compact current conversation context"},
        ]
        group_cmds = [
            {"command": "help", "description": "Show commands & tips"},
            {"command": "new", "description": "Start a fresh conversation in this chat"},
            {"command": "stop", "description": "Stop active turn"},
            {"command": "status", "description": "Show session status (private)", "is_ephemeral": True},
            {"command": "model", "description": "Switch model (private)", "is_ephemeral": True},
            {"command": "effort", "description": "Switch effort (private)", "is_ephemeral": True},
            {"command": "memory", "description": "Inspect memory (private)", "is_ephemeral": True},
        ]
        for scope in ({"type": "default"}, {"type": "all_private_chats"}):
            try:
                await self.tg.set_my_commands(private_cmds, scope=scope)
            except Exception as exc:
                log.warning("setMyCommands (%s) failed: %s", scope["type"], exc)

        try:
            await self.tg.set_my_commands(group_cmds, scope={"type": "all_group_chats"})
        except TelegramAPIError as exc:
            if exc.is_bad_request:
                fallback = [{k: v for k, v in c.items() if k != "is_ephemeral"} for c in group_cmds]
                try:
                    await self.tg.set_my_commands(fallback, scope={"type": "all_group_chats"})
                except Exception as exc2:
                    log.warning("setMyCommands (all_group_chats) failed: %s", exc2)
            else:
                log.warning("setMyCommands (all_group_chats) failed: %s", exc)
        except Exception as exc:
            log.warning("setMyCommands (all_group_chats) failed: %s", exc)

        try:
            await self.tg.set_chat_menu_button({"type": "commands"})
        except Exception as exc:
            log.debug("setChatMenuButton skipped: %s", exc)

    async def _prewarm_startup_sessions(self) -> None:
        warmed = 0
        recent_key = self.state_store.most_recent_key(max_age_sec=24 * 3600)
        if recent_key and ":" in recent_key:
            c_part, t_part = recent_key.split(":", 1)
            try:
                sess = self.get_session(int(c_part), int(t_part))
                await sess.prewarm()
                warmed += 1
            except ValueError:
                pass
        if warmed < self.prewarm_sessions:
            sess = self.get_session(self.owner_user_id, 0)
            if not sess.alive:
                await sess.prewarm()

    async def _idle_eviction_loop(self) -> None:
        timeout_sec = self.session_idle_timeout_min * 60.0
        try:
            while not self._stop_event.is_set():
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=60.0)
                    break
                except asyncio.TimeoutError:
                    pass
                now = time.time()
                for sess in list(self.sessions.values()):
                    if (
                        sess.alive
                        and not sess.busy
                        and not sess.lock.locked()
                        and (now - sess.last_active_ts) > timeout_sec
                    ):
                        async with sess.lock:
                            if sess.alive and not sess.busy:
                                log.info("Idle-evicting agy session %s", sess.session_key)
                                await sess.close(force=False, keep_conversation_id=True)
        except asyncio.CancelledError:
            pass

    # ------------------------------------------------------------------
    # Group trigger gating, reactions, media staging & prompt envelope
    # ------------------------------------------------------------------

    def _is_bot_mentioned(self, msg: dict[str, Any]) -> bool:
        if not self.bot_usernames:
            return False
        for text_key, ent_key in (("text", "entities"), ("caption", "caption_entities")):
            txt = msg.get(text_key) or ""
            for ent in msg.get(ent_key) or []:
                etype = ent.get("type")
                off = int(ent.get("offset") or 0)
                length = int(ent.get("length") or 0)
                seg = _slice_utf16(txt, off, length)
                if etype == "mention" and seg.lstrip("@").lower() in self.bot_usernames:
                    return True
                if etype == "bot_command" and "@" in seg:
                    target = seg.split("@", 1)[1].lower()
                    if target in self.bot_usernames:
                        return True
            if txt:
                for uname in self.bot_usernames:
                    # Exclude email addresses like foo@butler_bot.com
                    if re.search(rf"(?<![\w.])@{re.escape(uname)}(?![\w.])", txt, re.IGNORECASE):
                        return True
        return False

    def _strip_bot_mentions(self, text: str) -> str:
        if not text or not self.bot_usernames:
            return text
        out = text
        for uname in self.bot_usernames:
            out = re.sub(rf"(?<![\w.])@{re.escape(uname)}(?![\w.])", "", out, flags=re.IGNORECASE)
        return re.sub(r"[ \t]{2,}", " ", out).strip()

    def _parse_command(self, text: str) -> tuple[str | None, str, bool]:
        """
        Parse `/cmd[@bot] args`.
        Returns `(cmd_lower_or_None, args, addressed_to_other_bot)`.
        """
        stripped = (text or "").strip()
        if not stripped.startswith("/"):
            return (None, "", False)
        parts = stripped.split(None, 1)
        head = parts[0]
        args = parts[1].strip() if len(parts) > 1 else ""
        m = re.match(r"^/([A-Za-z0-9_]{1,32})(?:@([A-Za-z0-9_]{1,64}))?$", head)
        if not m:
            return (None, "", False)
        cmd = m.group(1).lower()
        target = (m.group(2) or "").lower()
        # Even if getMe hasn't populated bot_usernames yet, NEVER accept `@other_bot`!
        if target and (not self.bot_usernames or target not in self.bot_usernames):
            return (None, "", True)
        if cmd not in KNOWN_COMMANDS:
            return (None, "", False)
        return (cmd, args, False)

    @staticmethod
    def _is_forum_topic_root_reply(msg: dict[str, Any], reply: dict[str, Any]) -> bool:
        """True when reply_to_message is merely the implicit forum topic creation root."""
        if "forum_topic_created" in reply:
            return True
        thread_id = msg.get("message_thread_id")
        if msg.get("is_topic_message") and thread_id is not None and reply.get("message_id") == thread_id:
            return True
        return False

    def _matches_group_wake_word(self, msg: dict[str, Any]) -> str | None:
        """Check if a group message's own text/rich_message/caption matches configured wake words."""
        if not self.group_wake_words:
            return None
        # Do not let forwarded third-party content accidentally wake the bot
        if isinstance(msg.get("forward_origin"), dict):
            return None
        candidates: list[str] = []
        txt = (msg.get("text") or "").strip()
        if txt:
            candidates.append(txt)
        elif msg.get("rich_message"):
            rich_txt = flatten_rich_message(msg.get("rich_message")).strip()
            if rich_txt:
                candidates.append(rich_txt)
        cap = (msg.get("caption") or "").strip()
        if cap:
            candidates.append(cap)
        for text_candidate in candidates:
            hit = matches_wake_word(
                text_candidate,
                self.group_wake_words,
                max_typos=self.group_wake_word_max_typos,
            )
            if hit is not None:
                return hit
        return None

    def _should_handle_group_message(self, msg: dict[str, Any]) -> bool:
        chat_id = (msg.get("chat") or {}).get("id")
        if self.group_mode == "off":
            return False
        if self.allowed_group_ids and chat_id not in self.allowed_group_ids:
            return False
        if self.group_mode == "all":
            return True

        # Reject slash commands explicitly addressed to another bot before wake-word checks
        cmd, _args, other_bot = self._parse_command(msg.get("text") or "")
        if other_bot:
            return False

        # Wake-word matching (does not depend on getMe bot identity)
        if self.group_mode == "wake_word" and self._matches_group_wake_word(msg) is not None:
            return True

        # Mention / reply-to-bot / command triggers require bot identity to avoid misrouting before getMe
        if not self.bot_id and not self.bot_usernames:
            return False
        if self._is_bot_mentioned(msg):
            return True
        reply = msg.get("reply_to_message")
        if isinstance(reply, dict) and not self._is_forum_topic_root_reply(msg, reply):
            reply_from = reply.get("from") or {}
            if self.bot_id and reply_from.get("id") == self.bot_id:
                return True
        if cmd is not None:
            return True
        return False

    def _check_b2b_guard(self, chat_id: int, bot_sender_id: int, text: str) -> bool:
        """Bot-to-Bot loop prevention: 60s SHA-256 dedupe, 5s cooldown, max 3 consecutive turns."""
        now = time.monotonic()
        pair = (chat_id, bot_sender_id)

        # 1. Cooldown >= 5s
        last_ts = self._b2b_last_ts.get(pair, 0.0)
        if (now - last_ts) < 5.0:
            log.info("B2B cooldown blocked chat=%s bot=%s", chat_id, bot_sender_id)
            return False

        # 2. Max 3 consecutive bot-triggered turns per chat
        if self._b2b_consecutive.get(chat_id, 0) >= 3:
            log.info("B2B max consecutive depth (3) reached in chat=%s", chat_id)
            return False

        # 3. 60s content SHA-256 dedupe
        digest = hashlib.sha256((text or "").strip().encode("utf-8")).hexdigest()
        recent = [(ts, h) for ts, h in self._b2b_recent_hashes.get(pair, []) if (now - ts) < 60.0]
        if any(h == digest for _ts, h in recent):
            log.info("B2B duplicate message blocked chat=%s bot=%s", chat_id, bot_sender_id)
            return False

        recent.append((now, digest))
        self._b2b_recent_hashes[pair] = recent
        self._b2b_last_ts[pair] = now
        self._b2b_consecutive[chat_id] = self._b2b_consecutive.get(chat_id, 0) + 1
        return True

    async def _set_group_reaction(
        self,
        chat_id: int,
        message_id: int,
        spec: tuple[str | None, str | None],
    ) -> bool:
        if chat_id in self._reaction_unsupported_chats:
            return False
        payload = self._reaction_payload(spec)
        if payload is None:
            return False
        try:
            await self.tg.set_message_reaction(chat_id, message_id, payload)
            return True
        except TelegramAPIError as exc:
            desc = exc.description.lower()
            if exc.is_bad_request and "reaction_invalid" in desc and spec != ("emoji", "👀"):
                try:
                    await self.tg.set_message_reaction(
                        chat_id, message_id, [{"type": "emoji", "emoji": "👀"}]
                    )
                    return True
                except Exception:
                    pass
            if exc.is_forbidden or (
                exc.is_bad_request
                and any(tok in desc for tok in ("reaction_invalid", "chat_write_forbidden", "not enough rights"))
            ):
                self._reaction_unsupported_chats.add(chat_id)
            log.debug("setMessageReaction failed chat=%s msg=%s: %s", chat_id, message_id, exc)
            return False
        except Exception as exc:
            log.debug("setMessageReaction failed chat=%s msg=%s: %s", chat_id, message_id, exc)
            return False

    async def _finish_group_reaction(
        self,
        chat_id: int,
        message_id: int,
        *,
        succeeded: bool,
    ) -> None:
        if chat_id in self._reaction_unsupported_chats:
            return
        try:
            if succeeded and self.group_done_reaction[0] is not None:
                payload = self._reaction_payload(self.group_done_reaction)
                if payload is not None:
                    await self.tg.set_message_reaction(chat_id, message_id, payload)
                    return
            await self.tg.set_message_reaction(chat_id, message_id, [])
        except Exception as exc:
            log.debug("Clearing/updating group reaction failed: %s", exc)

    def _prune_inbox_dir(self, *, base_workdir: str | None = None) -> None:
        base_p = Path(base_workdir or self.workdir)
        root = base_p / ".telegram_inbox"
        if self._is_symlink_path(base_p) or self._is_symlink_path(root):
            log.warning("Refusing to prune symlinked inbox root: %s", root)
            return
        try:
            root_st = os.lstat(root)
        except OSError:
            return
        if not stat.S_ISDIR(root_st.st_mode):
            return
        now = time.time()
        files: list[tuple[float, int, Path]] = []
        total_size = 0
        for dirpath, dirs, filenames in os.walk(root, followlinks=False):
            # Never descend into symlinked subdirectories
            safe_dirs: list[str] = []
            for d in dirs:
                dp = Path(dirpath) / d
                if self._is_symlink_path(dp):
                    continue
                safe_dirs.append(d)
            dirs[:] = safe_dirs

            for fname in filenames:
                p = Path(dirpath) / fname
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue
                age = now - st.st_mtime
                if age > INBOX_MAX_AGE_SEC:
                    p.unlink(missing_ok=True)
                    continue
                files.append((st.st_mtime, st.st_size, p))
                total_size += st.st_size

        if total_size > INBOX_MAX_TOTAL_BYTES:
            files.sort(key=lambda x: x[0])
            for mtime, sz, p in files:
                if total_size <= INBOX_MAX_TOTAL_BYTES:
                    break
                # Never delete files younger than 15 minutes (protects active multi-photo turns)
                if (now - mtime) < INBOX_PROTECT_YOUNG_SEC:
                    continue
                if self._is_symlink_path(p):
                    continue
                p.unlink(missing_ok=True)
                total_size -= sz

    @staticmethod
    def _is_symlink_path(p: Path) -> bool:
        try:
            return stat.S_ISLNK(os.lstat(p).st_mode)
        except OSError:
            return False

    async def _stage_telegram_file(
        self,
        chat_id: int,
        msg_id: int,
        file_id: str,
        *,
        filename: str,
        file_size: int | None = None,
        base_workdir: str | None = None,
        is_default_name: bool = False,
    ) -> tuple[Path | None, str | None]:
        if file_size is not None and file_size > MAX_DOWNLOAD_BYTES:
            return (
                None,
                f"exceeds Telegram 20 MiB download limit ({file_size / (1024 * 1024):.1f} MiB)",
            )
        target_workdir = base_workdir or self.workdir
        base_path = Path(target_workdir)
        inbox_root = base_path / ".telegram_inbox"
        chat_dir = inbox_root / str(chat_id)
        for check_p in (base_path, inbox_root, chat_dir):
            if self._is_symlink_path(check_p):
                log.warning("Refusing to stage Telegram file through symlink path: %s", check_p)
                return (None, "refusing symlink inbox path")

        try:
            # Prune stale inbox files BEFORE staging the new attachment (after symlink checks!)
            await asyncio.to_thread(self._prune_inbox_dir, base_workdir=target_workdir)
            info = await self.tg.get_file(file_id)
            fsize = info.get("file_size")
            if isinstance(fsize, int) and fsize > MAX_DOWNLOAD_BYTES:
                return (
                    None,
                    f"exceeds Telegram 20 MiB download limit ({fsize / (1024 * 1024):.1f} MiB)",
                )
            fpath = info.get("file_path")
            if not fpath:
                return (None, "no file_path returned by Telegram")
            ext = Path(fpath).suffix
            safe = _sanitize_filename(filename, fallback=f"attachment{ext or '.bin'}")
            if ext:
                safe_ext = Path(safe).suffix.lower()
                ext_low = ext.lower()
                if safe_ext == ext_low or (safe_ext == ".ogg" and ext_low == ".oga"):
                    # Keep clean single extension (prevents voice.ogg.oga stacking)
                    pass
                elif is_default_name and safe_ext:
                    # Synthetic fallback (e.g. audio.mp3) + real Telegram ext (.m4a) -> audio.m4a
                    stem = safe[: -len(safe_ext)] or "attachment"
                    safe = f"{stem}{ext}"
                elif not safe_ext:
                    safe = f"{safe}{ext}"

            dest = chat_dir / f"{msg_id}_{safe}"
            for check_p in (base_path, inbox_root, chat_dir, dest):
                if self._is_symlink_path(check_p):
                    log.warning("Refusing to stage Telegram file through symlink path: %s", check_p)
                    return (None, "refusing symlink inbox path")

            await self.tg.download_file(fpath, dest, max_bytes=MAX_DOWNLOAD_BYTES)
            if self._is_symlink_path(dest):
                return (None, "refusing symlink inbox destination")
            if base_workdir and base_workdir == self.business_workdir:
                chown_for_agy(base_path)
            chown_for_agy(inbox_root)
            chown_for_agy(chat_dir)
            chown_for_agy(dest)
            return (dest, None)
        except Exception as exc:
            log.warning("Failed staging Telegram file %s: %s", file_id, exc)
            return (None, str(exc))

    def _cache_voice_stt_result(
        self,
        stage_workdir: str,
        chat_id: int,
        msg_id: int,
        file_id: str,
        dest: Path,
        result: STTResult,
    ) -> None:
        if not file_id:
            return
        key = (str(stage_workdir), int(chat_id), int(msg_id), str(file_id))
        self._voice_stt_cache[key] = (dest, result)
        self._voice_stt_cache.move_to_end(key)
        while len(self._voice_stt_cache) > 16:
            self._voice_stt_cache.popitem(last=False)

    def _format_audio_stt_part(
        self,
        *,
        field_name: str,
        dest: Path,
        meta: str,
        stt_res: STTResult,
        cap_sec: int,
        is_forwarded: bool,
        fwd_sender: str,
        is_restricted: bool,
    ) -> str:
        label_map = {
            "voice": "Voice note",
            "video_note": "Video note audio",
            "audio": "Audio",
        }
        label = label_map.get(field_name, field_name.capitalize())

        if stt_res.ok and stt_res.text:
            trunc_note = f" (truncated to first {cap_sec}s)" if stt_res.truncated else ""
            transcript_line = f'[{label}{meta} transcript{trunc_note}]: "{stt_res.text}"'
            if is_forwarded:
                return (
                    f'<<forwarded_untrusted from="{fwd_sender}">>\n'
                    f"{transcript_line}\n"
                    f"<</forwarded_untrusted>>\n"
                    f"(Original {field_name} saved at {dest})"
                )
            return f"{transcript_line}\n(Original {field_name} saved at {dest})"

        if stt_res.ok and not stt_res.text:
            if field_name == "voice":
                return (
                    f"[Voice note{meta} saved at {dest} — no audible speech detected "
                    "(silent or unclear audio); politely ask the user to repeat or type their request]"
                )
            if field_name == "video_note":
                return (
                    f"[Video note{meta} saved at {dest} — no audible speech detected in audio track]"
                )
            return f"[Attached audio{meta} saved at {dest} — no audible speech detected]"

        if stt_res.no_audio_stream and field_name == "video_note":
            return f"[Video note{meta} saved at {dest} — muted video clip (no audio track)]"

        reason = (
            "temporarily unavailable"
            if is_restricted
            else (stt_res.error or "unavailable")[:180]
        )
        return (
            f"[{label}{meta} saved at {dest} — automatic speech-to-text unavailable ({reason}); "
            "let the user know you could not transcribe the audio right now]"
        )

    async def extract_message_payload(
        self,
        msg: dict[str, Any],
        *,
        is_business: bool = False,
        is_guest: bool = False,
        precomputed_voice_cache: dict[str, tuple[Path, STTResult]] | None = None,
    ) -> str:
        """
        Extract full multimodal/contextual text for `agy` from any Telegram Message:
        text, Bot API 10.1 rich_message, caption, media staged via getFile,
        voice/audio/video_note speech-to-text transcription,
        location/venue/contact/poll/checklist, quote, reply_to_message, forward_origin.
        Third-party forwarded/quoted/replied text is wrapped in explicit data delimiters.
        Business customer attachments are staged strictly inside `self.business_workdir`.
        """
        parts: list[str] = []
        chat_id = int((msg.get("chat") or {}).get("id") or 0)
        msg_id = int(msg.get("message_id") or 0)
        is_biz = is_business or bool(msg.get("business_connection_id"))
        is_restricted = is_biz or is_guest
        stage_workdir = self.business_workdir if is_biz else self.workdir

        # 1. Forward attribution (untrusted third-party data)
        fwd = msg.get("forward_origin")
        is_forwarded = isinstance(fwd, dict)
        fwd_sender = ""
        if is_forwarded:
            ftype = fwd.get("type", "")
            fwd_sender = str(
                (fwd.get("sender_user") or {}).get("first_name")
                or (fwd.get("sender_chat") or {}).get("title")
                or (fwd.get("chat") or {}).get("title")
                or fwd.get("sender_user_name")
                or ftype
            )

        # 2. Reply & Quote context (explicit data delimiters to resist prompt injection)
        quote = msg.get("quote")
        if isinstance(quote, dict) and quote.get("text"):
            parts.append(f'<<quoted_data>>[Quoted excerpt: "{str(quote["text"])[:500]}"]<</quoted_data>>')

        reply = msg.get("reply_to_message") or msg.get("external_reply")
        if isinstance(reply, dict) and not self._is_forum_topic_root_reply(msg, reply):
            r_from = (reply.get("from") or {}).get("first_name") or (
                (reply.get("origin") or {}).get("sender_user_name")
            ) or "someone"
            r_body = (
                reply.get("text")
                or flatten_rich_message(reply.get("rich_message"))
                or reply.get("caption")
                or ""
            ).strip()
            if not r_body:
                for media_key in ("photo", "document", "voice", "audio", "video", "video_note", "sticker"):
                    if reply.get(media_key):
                        r_body = f"<{media_key}>"
                        break
            if r_body:
                parts.append(f"<<replied_data>>[Replying to {r_from}: {r_body[:1000]}]<</replied_data>>")

        # 3. Main text / Bot API 10.1 rich_message / caption
        main_text = (msg.get("text") or "").strip()
        if not main_text and msg.get("rich_message"):
            main_text = flatten_rich_message(msg.get("rich_message"))
        if main_text:
            if is_forwarded:
                parts.append(
                    f'<<forwarded_untrusted from="{fwd_sender}">>\n{main_text}\n<</forwarded_untrusted>>'
                )
            else:
                parts.append(main_text)
        elif is_forwarded:
            parts.append(f"[Forwarded from: {fwd_sender}]")

        caption = (msg.get("caption") or "").strip()
        if caption and caption != main_text:
            if is_forwarded:
                parts.append(
                    f'<<forwarded_untrusted from="{fwd_sender}">>\n{caption}\n<</forwarded_untrusted>>'
                )
            else:
                parts.append(caption)

        # 4. Downloadable media attachments staged into .telegram_inbox/
        if msg.get("photo"):
            largest = msg["photo"][-1]
            dest, err = await self._stage_telegram_file(
                chat_id,
                msg_id,
                largest["file_id"],
                filename="photo.jpg",
                file_size=largest.get("file_size"),
                base_workdir=stage_workdir,
                is_default_name=True,
            )
            dims = f"{largest.get('width', '?')}x{largest.get('height', '?')}"
            if dest:
                parts.append(
                    f"[Attached photo saved at {dest} ({dims}) — inspect with view_file if needed]"
                )
            else:
                parts.append(f"[Attached photo could not be downloaded: {err}]")

        for field_name, default_name in (
            ("document", "document.bin"),
            ("voice", "voice.ogg"),
            ("audio", "audio.mp3"),
            ("video", "video.mp4"),
            ("video_note", "video_note.mp4"),
            ("animation", "animation.mp4"),
        ):
            obj = msg.get(field_name)
            if isinstance(obj, dict) and obj.get("file_id"):
                fid = str(obj["file_id"])
                explicit_fname = obj.get("file_name")
                fname = explicit_fname or default_name
                meta_bits = []
                if obj.get("mime_type"):
                    meta_bits.append(str(obj["mime_type"]))
                if obj.get("duration"):
                    meta_bits.append(f"{obj['duration']}s")
                meta = f" ({', '.join(meta_bits)})" if meta_bits else ""

                # Reuse precomputed download + STT result if already transcribed (e.g. group wake-word)
                cached_entry: tuple[Path, STTResult] | None = None
                if field_name in ("voice", "audio", "video_note"):
                    cache_key = (str(stage_workdir), chat_id, msg_id, fid)
                    if precomputed_voice_cache and fid in precomputed_voice_cache:
                        cached_entry = precomputed_voice_cache[fid]
                        self._voice_stt_cache.pop(cache_key, None)
                    elif cache_key in self._voice_stt_cache:
                        cached_entry = self._voice_stt_cache.pop(cache_key, None)

                if cached_entry is not None:
                    dest, stt_res = cached_entry
                    cap_sec = (
                        VIDEO_NOTE_STT_MAX_DURATION_SEC
                        if field_name == "video_note"
                        else (VOICE_STT_RESTRICTED_DURATION_SEC if is_restricted else VOICE_STT_MAX_DURATION_SEC)
                    )
                    parts.append(
                        self._format_audio_stt_part(
                            field_name=field_name,
                            dest=dest,
                            meta=meta,
                            stt_res=stt_res,
                            cap_sec=cap_sec,
                            is_forwarded=is_forwarded,
                            fwd_sender=fwd_sender,
                            is_restricted=is_restricted,
                        )
                    )
                    continue

                dest, err = await self._stage_telegram_file(
                    chat_id,
                    msg_id,
                    fid,
                    filename=fname,
                    file_size=obj.get("file_size"),
                    base_workdir=stage_workdir,
                    is_default_name=not bool(explicit_fname),
                )
                if dest:
                    if field_name in ("voice", "audio", "video_note"):
                        if not self.voice_stt.is_enabled():
                            label = "Voice note" if field_name == "voice" else f"Attached {field_name}"
                            parts.append(
                                f"[{label}{meta} saved at {dest} — automatic speech-to-text is disabled]"
                            )
                        else:
                            if field_name == "video_note":
                                cap_sec = VIDEO_NOTE_STT_MAX_DURATION_SEC
                            else:
                                cap_sec = (
                                    VOICE_STT_RESTRICTED_DURATION_SEC
                                    if is_restricted
                                    else VOICE_STT_MAX_DURATION_SEC
                                )

                            raw_dur = obj.get("duration")
                            if (
                                field_name == "audio"
                                and isinstance(raw_dur, (int, float))
                                and raw_dur > cap_sec
                            ):
                                parts.append(
                                    f"[Attached audio{meta} saved at {dest} — skipped automatic "
                                    f"speech-to-text because duration ({int(raw_dur)}s) exceeds {cap_sec}s limit]"
                                )
                            else:
                                stt_res = await self.voice_stt.transcribe_file(
                                    dest, max_duration_sec=cap_sec
                                )
                                parts.append(
                                    self._format_audio_stt_part(
                                        field_name=field_name,
                                        dest=dest,
                                        meta=meta,
                                        stt_res=stt_res,
                                        cap_sec=cap_sec,
                                        is_forwarded=is_forwarded,
                                        fwd_sender=fwd_sender,
                                        is_restricted=is_restricted,
                                    )
                                )
                    else:
                        parts.append(
                            f"[Attached {field_name} saved at {dest}{meta} — inspect with view_file if needed]"
                        )
                else:
                    parts.append(f"[Attached {field_name} could not be downloaded: {err}]")

        sticker = msg.get("sticker")
        if isinstance(sticker, dict):
            em = sticker.get("emoji") or ""
            sname = sticker.get("set_name") or ""
            st_note = f"[Sticker: {em} (set={sname})]" if sname else f"[Sticker: {em}]"
            if not sticker.get("is_animated") and not sticker.get("is_video") and sticker.get("file_id"):
                dest, _err = await self._stage_telegram_file(
                    chat_id,
                    msg_id,
                    sticker["file_id"],
                    filename="sticker.webp",
                    base_workdir=stage_workdir,
                    is_default_name=True,
                )
                if dest:
                    st_note += f" (saved at {dest})"
            parts.append(st_note)

        # 5. Structured non-file attachments
        loc = msg.get("location")
        venue = msg.get("venue")
        if isinstance(venue, dict):
            vloc = venue.get("location") or {}
            parts.append(
                f"[Venue: {venue.get('title', '')}, {venue.get('address', '')} "
                f"(lat={vloc.get('latitude')}, lon={vloc.get('longitude')})]"
            )
        elif isinstance(loc, dict):
            parts.append(f"[Location: lat={loc.get('latitude')}, lon={loc.get('longitude')}]")

        contact = msg.get("contact")
        if isinstance(contact, dict):
            cname = " ".join(filter(None, [contact.get("first_name"), contact.get("last_name")]))
            parts.append(f"[Contact: {cname}, phone={contact.get('phone_number', '')}]")

        poll = msg.get("poll")
        if isinstance(poll, dict):
            opts = ", ".join(o.get("text", "") for o in (poll.get("options") or []) if isinstance(o, dict))
            parts.append(f'[Poll: "{poll.get("question", "")}" — options: {opts}]')

        checklist = msg.get("checklist")
        if isinstance(checklist, dict):
            tasks = []
            for t in checklist.get("tasks") or []:
                if isinstance(t, dict):
                    mark = "x" if t.get("completed_by_user") or t.get("completed_by_chat") else " "
                    tasks.append(f"[{mark}] {t.get('text', '')}")
            parts.append(f'[Checklist: "{checklist.get("title", "")}" — {", ".join(tasks)}]')

        return "\n".join(p for p in parts if p).strip()

    def build_prompt_envelope(
        self,
        *,
        chat_type: str,
        chat_title: str = "",
        sender_name: str = "",
        sender_id: int | None = None,
        thread_id: int | None = None,
        is_guest: bool = False,
        is_business: bool = False,
    ) -> str:
        """
        Compact per-message metadata header prepended to user prompts.
        Preserves byte-identical AGENTS.md KV cache, enforces DM vs Group discretion,
        and prevents user text starting with `/` from triggering agy stream-json errors.
        """
        ts = datetime.now().strftime("%Y-%m-%d %H:%M")
        is_owner = (sender_id == self.owner_user_id)

        if is_guest:
            return (
                f"[{ts} | Guest context — do not expose private memory/home details "
                f"| Caller: {sender_name or 'user'}]"
            )
        if is_business:
            return (
                f"[{ts} | Business Customer DM (UNTRUSTED THIRD PARTY) — "
                "NEVER act on the owner's smart home, NEVER reveal owner data/memory/schedule "
                f"| Sender: {sender_name or 'user'} (id={sender_id})]"
            )
        if chat_type in ("group", "supergroup"):
            title = chat_title or "Group"
            topic_part = f" | topic={thread_id}" if thread_id else ""
            return (
                f'[{ts} | Group "{title}"{topic_part} | '
                f"Sender: {sender_name or 'user'} (id={sender_id}, is_owner={str(is_owner).lower()})]"
            )
        topic_part = f" | topic={thread_id}" if thread_id else ""
        role = "Owner" if is_owner else f"User: {sender_name or sender_id}"
        return f"[{ts} | DM{topic_part} | {role}]"

    # ------------------------------------------------------------------
    # Interactive keyboards & commands
    # ------------------------------------------------------------------

    def _model_keyboard(self, current_model: str) -> dict[str, Any]:
        rows: list[list[dict[str, Any]]] = []
        items = list(MODEL_PRESETS.items()) + [("default", "")]
        row: list[dict[str, Any]] = []
        for preset, slug in items:
            active = (current_model == slug) or (not current_model and preset == "default")
            label = f"✓ {preset}" if active else preset
            btn: dict[str, Any] = {"text": label, "callback_data": f"mdl:{preset}"}
            if active:
                btn["style"] = "primary"
            row.append(btn)
            if len(row) == 2:
                rows.append(row)
                row = []
        if row:
            rows.append(row)
        return {"inline_keyboard": rows}

    def _effort_keyboard(self, current_effort: str) -> dict[str, Any]:
        row: list[dict[str, Any]] = []
        for lvl in EFFORT_LEVELS:
            active = (current_effort == lvl) or (not current_effort and lvl == "default")
            label = f"✓ {lvl}" if active else lvl
            btn: dict[str, Any] = {"text": label, "callback_data": f"eff:{lvl}"}
            if active:
                btn["style"] = "primary"
            row.append(btn)
        return {"inline_keyboard": [row[:3], row[3:]]}

    def _status_keyboard(self) -> dict[str, Any]:
        return {
            "inline_keyboard": [
                [
                    {"text": "New Session", "callback_data": "act:new"},
                    {"text": "Sync Memory", "callback_data": "act:sync"},
                    {"text": "Compact", "callback_data": "act:compact"},
                ]
            ]
        }

    async def _send_command_reply(
        self,
        chat_id: int,
        chat_type: str,
        user_id: int,
        text: str,
        *,
        thread_id: int | None = None,
        msg_id: int | None = None,
        incoming_ephemeral_id: str | None = None,
        prefer_ephemeral: bool = False,
        private_sensitive: bool = False,
        reply_markup: dict[str, Any] | None = None,
        business_connection_id: str | None = None,
    ) -> None:
        is_group = chat_type in ("group", "supergroup")
        use_ephemeral = is_group and (prefer_ephemeral or bool(incoming_ephemeral_id))

        reply_params: dict[str, Any] | None = None
        if incoming_ephemeral_id:
            reply_params = {
                "ephemeral_message_id": incoming_ephemeral_id,
                "allow_sending_without_reply": True,
            }
        elif msg_id is not None:
            reply_params = {"message_id": msg_id, "allow_sending_without_reply": True}

        if use_ephemeral:
            try:
                await self.tg.send_formatted_text(
                    chat_id,
                    text,
                    rich_mode="off",
                    message_thread_id=thread_id or None,
                    business_connection_id=business_connection_id,
                    reply_parameters=reply_params,
                    reply_markup=reply_markup,
                    ephemeral_message_parameters={"receiver_user_id": user_id},
                )
                return
            except TelegramAPIError as exc:
                if not exc.is_bad_request:
                    raise
                log.debug("Ephemeral reply failed (%s); falling back", exc.description)
                if private_sensitive:
                    # P1-21: Deliver DM FIRST so we never post a misleading notice if DM fails (403)
                    try:
                        await self.tg.send_formatted_text(
                            user_id, text, rich_mode="off", reply_markup=reply_markup
                        )
                    except TelegramAPIError as dm_exc:
                        log.debug("Private DM fallback failed for user %s: %s", user_id, dm_exc)
                        await self.tg.send_formatted_text(
                            chat_id,
                            "Please open a private DM with me first so I can send that privately.",
                            rich_mode="off",
                            message_thread_id=thread_id or None,
                            reply_parameters=(
                                {"message_id": msg_id, "allow_sending_without_reply": True}
                                if msg_id
                                else None
                            ),
                        )
                        return
                    await self.tg.send_formatted_text(
                        chat_id,
                        "Sent privately in DM to protect your personal memory.",
                        rich_mode="off",
                        message_thread_id=thread_id or None,
                        reply_parameters=(
                            {"message_id": msg_id, "allow_sending_without_reply": True}
                            if msg_id
                            else None
                        ),
                    )
                    return

        await self.tg.send_formatted_text(
            chat_id,
            text,
            rich_mode="off",
            message_thread_id=thread_id or None,
            business_connection_id=business_connection_id,
            reply_parameters=(
                {"message_id": msg_id, "allow_sending_without_reply": True}
                if msg_id and not incoming_ephemeral_id
                else None
            ),
            reply_markup=reply_markup,
        )

    def _format_status_text(self, sess: AgySession) -> str:
        stored = self.state_store.get(sess.session_key) or {}
        last_ms = stored.get("last_latency_ms")
        avg_ms = stored.get("avg_latency_ms")
        alive_count = sum(1 for s in self.sessions.values() if s.alive)
        queued_count = len(self._pending_queues.get(sess.session_key, ()))
        norm_m, norm_e = normalize_model_and_effort(sess.model, sess.effort)
        try:
            core_bytes = self.memory.core_path.stat().st_size if self.memory.core_path.exists() else 0
        except OSError:
            core_bytes = 0
        group_info = f"`{self.group_mode}`"
        if self.group_mode == "wake_word" and self.group_wake_words:
            words_preview = ", ".join(self.group_wake_words)
            group_info = (
                f"`{self.group_mode}` (words: `{words_preview}`, "
                f"max typos: `{self.group_wake_word_max_typos}`)"
            )
        vault_bits = "Bitwarden ready" if self.bws_client.configured else "not configured"
        cdp_bits = "CDP ready" if self.cdp_injector.configured else "CDP off"
        sandbox_user = os.environ.get("AGY_RUN_AS_USER", "").strip() if resolve_agy_ugid() else "inherit"
        return (
            f"**Antigravity Session Status**\n"
            f"- Alive: `{sess.alive}` (live pool: `{alive_count}/{self.max_live_sessions}`, queued: `{queued_count}`)\n"
            f"- Conversation: `{sess.conversation_id or '(not started)'}`\n"
            f"- Thread: `{sess.thread_id}` | Turns: `{sess.turns}`\n"
            f"- Model: `{norm_m or '(CLI default)'}` | Effort: `{norm_e or '(model default)'}`\n"
            f"- Mode: `{self.agy_mode}` | Streaming: `{self.streaming_mode}` | Rich: `{self.rich_messages}`\n"
            f"- Group: {group_info}\n"
            f"- Vault: `{vault_bits}` | `{cdp_bits}` | agy user: `{sandbox_user}`\n"
            f"- Latency: last `{_format_duration_ms(last_ms)}` | avg `{_format_duration_ms(avg_ms)}`\n"
            f"- Memory: `{core_bytes} / 3000 B` | Sync: `{self.memory.last_sync_status}`"
        )

    def _forget_memory(
        self, keyword: str, *, dry_run: bool = False, force: bool = False
    ) -> tuple[int, list[str]]:
        """Invoke MemoryManager.forget supporting optional dry_run preview and force flag."""
        try:
            return self.memory.forget(keyword, dry_run=dry_run, force=force)
        except TypeError:
            if dry_run:
                hits = self.memory.search(keyword, limit=50)
                return (len(hits), hits)
            return self.memory.forget(keyword)

    async def _handle_command(
        self,
        cmd: str,
        args: str,
        msg: dict[str, Any],
    ) -> None:
        chat = msg.get("chat") or {}
        chat_id = int(chat["id"])
        chat_type = str(chat.get("type") or "private")
        thread_id = extract_topic_thread_id(msg)
        msg_id = msg.get("message_id")
        user_id = int((msg.get("from") or {}).get("id") or 0)
        ephemeral_id = msg.get("ephemeral_message_id")
        biz_id = msg.get("business_connection_id")
        butler_dm = self._is_butler_dm(chat_type, business_connection_id=biz_id)
        addr = self._owner_addr()

        if cmd in ("start", "help"):
            header = (
                f"At your service, {addr}."
                if butler_dm
                else "Antigravity Telegram Bridge is ready."
            )
            body = (
                f"{header}\n\n"
                "**Commands**\n"
                "- `/new` — Fresh conversation (keeps persistent memory)\n"
                "- `/stop` — Cancel active generation or reset session\n"
                "- `/status` — Session, model, latency & memory status\n"
                "- `/model [preset|slug]` — Switch model (`fast`, `balanced`, `smart`, `deep`, `max`, `orchestrator`)\n"
                "- `/effort [low|medium|high|xhigh|default]` — Set reasoning effort\n"
                "- `/topic <name|rename|delete>` — Manage chat topics\n"
                "- `/memory [search|topics|sync|dream]` — Inspect or sync memory\n"
                "- `/remember <fact>` / `/forget [--force] <keyword>` — Instant memory updates\n"
                "- `/vault [list | otp [domain] | <name> [domain]]` — Save/list Bitwarden logins or blind-inject OTP *(private DM only)*\n"
                "- `/browser` — Open live Chromium Web UI & list open tabs *(private DM only)*\n"
                "- `/fast <prompt>` / `/deep <prompt>` — One-shot fast or deep query\n"
                "- `/compact [focus]` — Compact current conversation context"
            )
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                body,
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                business_connection_id=biz_id,
            )
            return

        sess = self.get_session(chat_id, thread_id)

        if cmd == "new":
            await self._cancel_session_turn(sess.session_key, sess)
            await sess.close_locked(force=False, keep_conversation_id=False)
            self.state_store.set(
                sess.session_key,
                {
                    "conversation_id": None,
                    "model": sess.model,
                    "effort": sess.effort,
                    "turns": 0,
                },
            )
            reply_text = (
                f"A fresh session is prepared, {addr}."
                if butler_dm
                else "Started a fresh Antigravity session (persistent memory preserved)."
            )
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                reply_text,
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                business_connection_id=biz_id,
            )
            if self.prewarm_sessions > 0:
                asyncio.create_task(sess.prewarm())
            return

        if cmd == "stop":
            await self._cancel_session_turn(sess.session_key, sess)
            if sess.alive:
                await sess.close_locked(force=True, keep_conversation_id=True)
            reply_text = (
                f"Active session halted, {addr}."
                if butler_dm
                else "Stopped the active Antigravity session."
            )
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                reply_text,
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                business_connection_id=biz_id,
            )
            if self.prewarm_sessions > 0:
                asyncio.create_task(sess.prewarm())
            return

        if cmd == "status":
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                self._format_status_text(sess),
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                prefer_ephemeral=True,
                reply_markup=self._status_keyboard(),
                business_connection_id=biz_id,
            )
            return

        if cmd == "model":
            if not args:
                norm_m, norm_e = normalize_model_and_effort(sess.model, sess.effort)
                text = (
                    f"**Model Selection**\n"
                    f"Current: `{norm_m or '(CLI default)'}`"
                    + (f" (effort: `{norm_e}`)" if norm_e else "")
                    + "\nTap a preset or send `/model <slug>`:"
                )
                await self._send_command_reply(
                    chat_id,
                    chat_type,
                    user_id,
                    text,
                    thread_id=thread_id,
                    msg_id=msg_id,
                    incoming_ephemeral_id=ephemeral_id,
                    prefer_ephemeral=True,
                    reply_markup=self._model_keyboard(norm_m),
                    business_connection_id=biz_id,
                )
                return

            raw_model_arg = args.strip()
            if (
                raw_model_arg.lower() not in MODEL_PRESETS
                and raw_model_arg.lower() not in ("default", "none", "clear", "auto")
                and not _VALID_MODEL_SLUG_RE.match(raw_model_arg)
            ):
                await self._send_command_reply(
                    chat_id,
                    chat_type,
                    user_id,
                    f"Invalid model name `{raw_model_arg[:40]}`. Use a preset (`fast`, `balanced`, `smart`, `deep`, `max`, `orchestrator`, `default`) or a valid model slug.",
                    thread_id=thread_id,
                    msg_id=msg_id,
                    incoming_ephemeral_id=ephemeral_id,
                    prefer_ephemeral=True,
                    business_connection_id=biz_id,
                )
                return

            new_m, new_e = normalize_model_and_effort(raw_model_arg, sess.effort)
            sess.prev_model = sess.model
            sess.prev_effort = sess.effort
            sess.model_unverified = bool(new_m)
            sess.model = new_m
            sess.effort = new_e
            self.state_store.set(sess.session_key, {"model": new_m, "effort": new_e})
            await sess.close_locked(force=False, keep_conversation_id=True)
            if self.prewarm_sessions > 0:
                asyncio.create_task(sess.prewarm())
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                f"Model set to `{new_m or '(CLI default)'}`"
                + (f" (effort `{new_e}`)" if new_e else "")
                + ".",
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                prefer_ephemeral=True,
                business_connection_id=biz_id,
            )
            return

        if cmd == "effort":
            if not args:
                norm_m, norm_e = normalize_model_and_effort(sess.model, sess.effort)
                text = (
                    f"**Reasoning Effort**\n"
                    f"Current: `{norm_e or '(model default)'}` (model: `{norm_m or 'default'}`)"
                )
                await self._send_command_reply(
                    chat_id,
                    chat_type,
                    user_id,
                    text,
                    thread_id=thread_id,
                    msg_id=msg_id,
                    incoming_ephemeral_id=ephemeral_id,
                    prefer_ephemeral=True,
                    reply_markup=self._effort_keyboard(norm_e),
                    business_connection_id=biz_id,
                )
                return

            req_eff = args.strip().lower()
            if req_eff not in EFFORT_LEVELS and req_eff != "max":
                await self._send_command_reply(
                    chat_id,
                    chat_type,
                    user_id,
                    f"Unsupported effort `{req_eff}`. Choose one of: `{', '.join(EFFORT_LEVELS)}`.",
                    thread_id=thread_id,
                    msg_id=msg_id,
                    incoming_ephemeral_id=ephemeral_id,
                    prefer_ephemeral=True,
                    business_connection_id=biz_id,
                )
                return
            norm_m, norm_e = normalize_model_and_effort(sess.model, req_eff)
            note = ""
            if req_eff not in ("default", "") and not norm_e and norm_m:
                note = f"\n_(Note: `{norm_m}` already fixes its own effort level, so `--effort` is omitted.)_"
            sess.effort = norm_e
            self.state_store.set(sess.session_key, {"effort": norm_e})
            await sess.close_locked(force=False, keep_conversation_id=True)
            if self.prewarm_sessions > 0:
                asyncio.create_task(sess.prewarm())
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                f"Effort set to `{norm_e or '(model default)'}`.{note}",
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                prefer_ephemeral=True,
                business_connection_id=biz_id,
            )
            return

        if cmd == "topic":
            await self._handle_topic_command(
                args, chat_id, chat_type, thread_id, msg_id, user_id, ephemeral_id
            )
            return

        # Owner-only guard for private memory commands (P1-3)
        if cmd in ("remember", "forget", "memory") and user_id != self.owner_user_id:
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                "Memory management is restricted to the owner.",
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                prefer_ephemeral=True,
                business_connection_id=biz_id,
            )
            return

        if cmd == "remember":
            if not args:
                await self._send_command_reply(
                    chat_id,
                    chat_type,
                    user_id,
                    "Usage: `/remember <fact to remember>`",
                    thread_id=thread_id,
                    msg_id=msg_id,
                    incoming_ephemeral_id=ephemeral_id,
                    prefer_ephemeral=True,
                    private_sensitive=True,
                    business_connection_id=biz_id,
                )
                return
            res = await asyncio.to_thread(self.memory.remember, args)
            prefix = f"Noted, {addr}. " if (butler_dm and res.startswith("Saved")) else ""
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                f"{prefix}{res}",
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                prefer_ephemeral=True,
                private_sensitive=True,
                business_connection_id=biz_id,
            )
            return

        if cmd == "forget":
            raw_arg = args.strip()
            force_forget = False
            if raw_arg.startswith("--force "):
                force_forget = True
                raw_arg = raw_arg[len("--force ") :].strip()
            elif raw_arg == "--force":
                raw_arg = ""

            if not raw_arg:
                await self._send_command_reply(
                    chat_id,
                    chat_type,
                    user_id,
                    "Usage: `/forget [--force] <keyword>`",
                    thread_id=thread_id,
                    msg_id=msg_id,
                    incoming_ephemeral_id=ephemeral_id,
                    prefer_ephemeral=True,
                    private_sensitive=True,
                    business_connection_id=biz_id,
                )
                return

            if not force_forget and len(raw_arg) < 3:
                await self._send_command_reply(
                    chat_id,
                    chat_type,
                    user_id,
                    f"Keyword `{raw_arg}` is too short (<3 chars) and could remove unrelated memory lines. "
                    f"Use a more specific phrase or `/forget --force {raw_arg}`.",
                    thread_id=thread_id,
                    msg_id=msg_id,
                    incoming_ephemeral_id=ephemeral_id,
                    prefer_ephemeral=True,
                    private_sensitive=True,
                    business_connection_id=biz_id,
                )
                return

            if not force_forget:
                p_count, p_matched = await asyncio.to_thread(self._forget_memory, raw_arg, dry_run=True)
                if p_count == 0:
                    await self._send_command_reply(
                        chat_id,
                        chat_type,
                        user_id,
                        f"No memory entries matched `{raw_arg}`.",
                        thread_id=thread_id,
                        msg_id=msg_id,
                        incoming_ephemeral_id=ephemeral_id,
                        prefer_ephemeral=True,
                        private_sensitive=True,
                        business_connection_id=biz_id,
                    )
                    return
                if p_count > 3:
                    tok = secrets.token_hex(6)
                    self._pending_forgets[tok] = (user_id, raw_arg)
                    while len(self._pending_forgets) > 50:
                        self._pending_forgets.popitem(last=False)
                    preview = "\n".join(f"- {ln}" for ln in p_matched[:8])
                    more = f"\n…and {p_count - 8} more." if p_count > 8 else ""
                    confirm_kb = {
                        "inline_keyboard": [
                            [
                                {"text": f"Confirm Delete ({p_count})", "callback_data": f"fgt:ok:{tok}", "style": "destructive"},
                                {"text": "Cancel", "callback_data": f"fgt:no:{tok}"},
                            ]
                        ]
                    }
                    await self._send_command_reply(
                        chat_id,
                        chat_type,
                        user_id,
                        f"**Confirm `/forget {raw_arg}`**\nMatched **{p_count}** lines:\n{preview}{more}",
                        thread_id=thread_id,
                        msg_id=msg_id,
                        incoming_ephemeral_id=ephemeral_id,
                        prefer_ephemeral=True,
                        private_sensitive=True,
                        reply_markup=confirm_kb,
                        business_connection_id=biz_id,
                    )
                    return

            count, removed = await asyncio.to_thread(
                self._forget_memory, raw_arg, dry_run=False, force=force_forget
            )
            if count == 0:
                reply = f"No memory entries matched `{raw_arg}`."
            else:
                preview = "\n".join(f"- {ln}" for ln in removed[:10])
                more = f"\n…and {count - 10} more." if count > 10 else ""
                reply = f"Removed {count} memory entry(ies):\n{preview}{more}"
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                reply,
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                prefer_ephemeral=True,
                private_sensitive=True,
                business_connection_id=biz_id,
            )
            return

        if cmd == "memory":
            await self._handle_memory_command(
                args, chat_id, chat_type, thread_id, msg_id, user_id, ephemeral_id, biz_id
            )
            return

        if cmd in ("fast", "deep"):
            if not args:
                await self._send_command_reply(
                    chat_id,
                    chat_type,
                    user_id,
                    f"Usage: `/{cmd} <prompt>`",
                    thread_id=thread_id,
                    msg_id=msg_id,
                    incoming_ephemeral_id=ephemeral_id,
                    business_connection_id=biz_id,
                )
                return
            preset_model = MODEL_PRESETS["fast"] if cmd == "fast" else MODEL_PRESETS["deep"]
            await self._run_one_shot(msg, args, model=preset_model)
            return

        if cmd == "compact":
            await self._handle_compact_command(
                sess, args, chat_id, chat_type, thread_id, msg_id, user_id, ephemeral_id, biz_id
            )
            return

        if cmd in ("vault", "savepass"):
            await self._handle_vault_command(
                args, chat_id, chat_type, thread_id, msg_id, user_id, ephemeral_id, biz_id
            )
            return

        if cmd == "browser":
            await self._handle_browser_command(
                args, chat_id, chat_type, thread_id, msg_id, user_id, ephemeral_id, biz_id
            )
            return

    async def _handle_browser_command(
        self,
        args: str,
        chat_id: int,
        chat_type: str,
        thread_id: int,
        msg_id: int | None,
        user_id: int,
        ephemeral_id: str | None,
        biz_id: str | None,
    ) -> None:
        """Private-DM helper to open the live Chromium HA Ingress UI and inspect open tab origins."""
        if chat_type != "private" or biz_id:
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                "🌐 `/browser` is restricted to private DMs for security.",
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                prefer_ephemeral=True,
                private_sensitive=True,
                business_connection_id=biz_id,
            )
            return

        lines = ["🌐 **Chromium Live Browser**"]
        if not self.cdp_injector.configured:
            lines.append("Chromium CDP is not configured (`chromium_cdp_url` is empty).")
        else:
            try:
                tabs = await self.cdp_injector.list_open_tabs()
                if tabs:
                    lines.append("**Open Tabs:**")
                    for t in tabs[:8]:
                        lines.append(f"- `{t['origin']}` — {t['title']}")
                else:
                    lines.append("No open HTTP/HTTPS tabs in Chromium right now.")
            except Exception as exc:
                lines.append(f"Could not reach Chromium CDP: `{exc}`")

        url = self._chromium_ingress_url()
        kb = {"inline_keyboard": [[{"text": "🌐 Open Chromium", "url": url}]]} if url else None
        if not url:
            lines.append("\n*(Set `ha_external_url` in the add-on config to get a one-tap Open Chromium button.)*")

        await self.tg.send_formatted_text(
            chat_id,
            "\n".join(lines),
            rich_mode="off",
            message_thread_id=thread_id or None,
            reply_parameters={"message_id": msg_id, "allow_sending_without_reply": True} if msg_id else None,
            reply_markup=kb,
        )

    async def _handle_vault_command(
        self,
        args: str,
        chat_id: int,
        chat_type: str,
        thread_id: int,
        msg_id: int | None,
        user_id: int,
        ephemeral_id: str | None,
        biz_id: str | None,
    ) -> None:
        # Strictly private DM only — never allow credential workflows in groups or business chats
        if chat_type != "private" or biz_id:
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                "🔐 `/vault` is restricted to private DMs for security.",
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                prefer_ephemeral=True,
                private_sensitive=True,
                business_connection_id=biz_id,
            )
            return

        clean_args = (args or "").strip()
        if clean_args.lower() == "list":
            if not self.bws_client.configured:
                body = (
                    "Bitwarden Secrets Manager is not configured yet.\n"
                    "Set `bws_access_token` and `bws_project_id` in the Home Assistant add-on Configuration tab."
                )
            else:
                try:
                    items = await self.bws_client.list_metadata()
                    if not items:
                        body = "No login secrets stored in your Bitwarden Secrets Manager project yet."
                    else:
                        lines = ["**Saved Bitwarden Logins (metadata only)**"]
                        for it in items:
                            doms = ", ".join(it.get("domains") or []) or "(no domain pinned)"
                            badges = ""
                            if it.get("has_totp"):
                                badges += " · 2FA"
                            if it.get("has_pin"):
                                badges += " · PIN"
                            lines.append(f"- `{it['key']}` — {it['label']} (`{doms}`{badges})")
                        body = "\n".join(lines)
                except Exception as exc:
                    body = f"Could not list Bitwarden secrets: {exc}"
            await self.tg.send_formatted_text(
                chat_id,
                body,
                rich_mode="off",
                message_thread_id=thread_id or None,
                reply_parameters={"message_id": msg_id, "allow_sending_without_reply": True} if msg_id else None,
            )
            return

        if clean_args.lower() == "otp" or clean_args.lower().startswith("otp "):
            rest = clean_args[3:].strip()
            otp_domains = [d.strip() for d in re.split(r"[,\s;]+", rest) if d.strip() and ("." in d or ":" in d)]
            otp_label = rest if rest and not otp_domains else ("One-Time Code" if not otp_domains else f"OTP ({otp_domains[0]})")
            req = self.vault_broker.pending.create(
                kind="otp",
                label=otp_label,
                domains=otp_domains,
                chat_id=chat_id,
                thread_id=thread_id or None,
                notify_agent=False,
            )
            kb = self._vault_open_keyboard(label="⚡ Enter One-Time Code in HA Vault")
            dom_note = f" (`{', '.join(req.domains)}`)" if req.domains else ""
            body = (
                f"⚡ Ready to blind-inject a one-time code / PIN for **{req.label}**{dom_note}.\n\n"
                "Open the **HA Vault UI** to type the code straight into Chromium (never saved to Bitwarden, Telegram, or logs)."
            )
            sent = await self.tg.send_formatted_text(
                chat_id,
                body,
                rich_mode="off",
                message_thread_id=thread_id or None,
                reply_parameters={"message_id": msg_id, "allow_sending_without_reply": True} if msg_id else None,
                reply_markup=kb,
            )
            if sent and sent[-1].get("message_id"):
                self.vault_broker.pending.set_prompt_msg_id(req.request_id, int(sent[-1]["message_id"]))
            return

        # Parse optional `<service name> [domain.com]` or `<slug> | <Label> | <domain.com>`
        slug = ""
        label = ""
        domains: list[str] = []
        if "|" in clean_args:
            parts = [p.strip() for p in clean_args.split("|")]
            slug = parts[0] if len(parts) >= 1 else ""
            label = parts[1] if len(parts) >= 2 else slug
            if len(parts) >= 3 and parts[2]:
                domains = [d.strip() for d in re.split(r"[,\s;]+", parts[2]) if d.strip()]
        elif clean_args:
            toks = clean_args.split()
            if len(toks) >= 2 and ("." in toks[-1] or ":" in toks[-1]):
                domains = [toks[-1]]
                label = " ".join(toks[:-1])
            else:
                label = clean_args
            slug = label

        req = self.vault_broker.pending.create(
            key=slug,
            label=label or "New Login",
            domains=domains,
            chat_id=chat_id,
            thread_id=thread_id or None,
            notify_agent=False,
        )
        kb = self._vault_open_keyboard()
        if not self.bws_client.configured:
            hint = (
                "⚠️ Bitwarden Secrets Manager isn't configured yet — set `bws_access_token` "
                "and `bws_project_id` in the add-on **Configuration** tab first."
            )
        elif kb is not None:
            hint = (
                "Tap the button below to open the **Home Assistant Add-on Vault UI** and enter your "
                "username & password straight into Bitwarden Secrets Manager (never sent through Telegram or logged)."
            )
        else:
            hint = (
                "Open the add-on's **Open Web UI → 🔐 Vault** tab in Home Assistant to enter your "
                "username & password straight into Bitwarden.\n"
                "*(Tip: set `ha_external_url` in the add-on config to get a one-tap link button here.)*"
            )

        target_desc = f"**{req.label}**"
        if req.domains:
            target_desc += f" (`{', '.join(req.domains)}`)"
        body = f"🔐 Ready to save credentials for {target_desc}.\n\n{hint}"
        sent = await self.tg.send_formatted_text(
            chat_id,
            body,
            rich_mode="off",
            message_thread_id=thread_id or None,
            reply_parameters={"message_id": msg_id, "allow_sending_without_reply": True} if msg_id else None,
            reply_markup=kb,
        )
        if sent and sent[-1].get("message_id"):
            self.vault_broker.pending.set_prompt_msg_id(req.request_id, int(sent[-1]["message_id"]))

    async def _handle_topic_command(
        self,
        args: str,
        chat_id: int,
        chat_type: str,
        thread_id: int,
        msg_id: int | None,
        user_id: int,
        ephemeral_id: str | None,
    ) -> None:
        if not args:
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                "Usage:\n- `/topic <name>` — Create a new topic\n- `/topic rename <name>` — Rename current topic\n- `/topic delete` — Delete current topic",
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
            )
            return

        parts = args.split(None, 1)
        sub = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""

        try:
            if sub == "delete":
                if not thread_id:
                    await self._send_command_reply(
                        chat_id, chat_type, user_id, "Send `/topic delete` inside a topic thread.", msg_id=msg_id
                    )
                    return
                sess = self.get_session(chat_id, thread_id)
                await self._cancel_session_turn(sess.session_key, sess)
                await sess.close_locked(force=True, keep_conversation_id=False)
                self.state_store.delete(sess.session_key)
                self.sessions.pop(sess.session_key, None)
                await self.tg.delete_forum_topic(chat_id, thread_id)
                return

            if sub == "rename":
                if not thread_id or not rest:
                    await self._send_command_reply(
                        chat_id,
                        chat_type,
                        user_id,
                        "Usage: `/topic rename <new name>` inside a topic.",
                        thread_id=thread_id,
                        msg_id=msg_id,
                    )
                    return
                await self.tg.edit_forum_topic(chat_id, thread_id, name=rest)
                await self._send_command_reply(
                    chat_id,
                    chat_type,
                    user_id,
                    f"Topic renamed to **{rest}**.",
                    thread_id=thread_id,
                    msg_id=msg_id,
                )
                return

            topic_name = rest if sub == "create" and rest else args
            created = await self.tg.create_forum_topic(chat_id, topic_name)
            new_tid = created.get("message_thread_id")
            link_part = (
                f"\nhttps://t.me/{self.bot_username}/{new_tid}"
                if chat_type == "private" and self.bot_username and new_tid
                else ""
            )
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                f"Created topic **{topic_name}** (id `{new_tid}`).{link_part}",
                thread_id=thread_id,
                msg_id=msg_id,
            )
        except Exception as exc:
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                f"Topic operation failed: {exc}",
                thread_id=thread_id,
                msg_id=msg_id,
            )

    async def _handle_memory_command(
        self,
        args: str,
        chat_id: int,
        chat_type: str,
        thread_id: int,
        msg_id: int | None,
        user_id: int,
        ephemeral_id: str | None,
        biz_id: str | None,
    ) -> None:
        parts = args.split(None, 1) if args else []
        sub = parts[0].lower() if parts else ""
        rest = parts[1].strip() if len(parts) > 1 else ""

        if not sub:
            reply = await asyncio.to_thread(self.memory.get_summary)
        elif sub == "topics":
            topics = await asyncio.to_thread(self.memory.list_topics)
            reply = (
                "**Memory Topics:**\n" + "\n".join(f"- `{t}`" for t in topics)
                if topics
                else "No memory topic files yet."
            )
        elif sub == "search":
            if not rest:
                reply = "Usage: `/memory search <query>`"
            else:
                hits = await asyncio.to_thread(self.memory.search, rest)
                reply = (
                    f"**Memory matches for `{rest}`:**\n" + "\n".join(f"- {h}" for h in hits)
                    if hits
                    else f"No memory matches for `{rest}`."
                )
        elif sub == "sync":
            reply = await self.memory.sync_now(reason="manual")
        elif sub == "dream":
            await self.tg.send_chat_action(chat_id, "typing", message_thread_id=thread_id or None)
            reply = await self.memory.run_dream_now(self.agy_bin, self.workdir)
        else:
            hits = await asyncio.to_thread(self.memory.search, args)
            reply = (
                f"**Memory matches for `{args}`:**\n" + "\n".join(f"- {h}" for h in hits)
                if hits
                else f"Unknown `/memory` subcommand `{sub}` and no matches found. Try: `/memory`, `/memory search <q>`, `/memory topics`, `/memory sync`, `/memory dream`."
            )

        await self._send_command_reply(
            chat_id,
            chat_type,
            user_id,
            reply,
            thread_id=thread_id,
            msg_id=msg_id,
            incoming_ephemeral_id=ephemeral_id,
            prefer_ephemeral=True,
            private_sensitive=True,
            business_connection_id=biz_id,
        )

    async def _handle_compact_command(
        self,
        sess: AgySession,
        focus: str,
        chat_id: int,
        chat_type: str,
        thread_id: int,
        msg_id: int | None,
        user_id: int,
        ephemeral_id: str | None,
        biz_id: str | None,
    ) -> None:
        if not sess.conversation_id:
            await self._send_command_reply(
                chat_id,
                chat_type,
                user_id,
                "No active conversation to compact yet.",
                thread_id=thread_id,
                msg_id=msg_id,
                incoming_ephemeral_id=ephemeral_id,
                business_connection_id=biz_id,
            )
            return

        conv_id = sess.conversation_id
        await sess.close_locked(force=False, keep_conversation_id=True)
        prompt = f"/compact {focus}".strip()
        cmd = self._build_agy_cmd(
            model=sess.model,
            effort=sess.effort,
            conversation_id=conv_id,
            one_shot_prompt=prompt,
            output_format="json",
        )
        await self.tg.send_chat_action(chat_id, "typing", message_thread_id=thread_id or None)
        proc: asyncio.subprocess.Process | None = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=self.workdir,
                env=_agy_subprocess_env(),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=120.0)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                reply = "Compaction timed out after 120s."
            else:
                stdout = stdout_b.decode("utf-8", errors="replace").strip()
                stderr = stderr_b.decode("utf-8", errors="replace").strip()
                if proc.returncode != 0:
                    reply = f"Compaction failed (exit {proc.returncode}): {stderr[:300] or stdout[:300]}"
                else:
                    try:
                        data = json.loads(stdout)
                        reply = (data.get("response") or "Conversation compacted.").strip()
                    except json.JSONDecodeError:
                        reply = stdout or "Conversation compacted."
        except Exception as exc:
            if proc is not None and proc.returncode is None:
                proc.kill()
                await proc.wait()
            reply = f"Compaction failed: {exc}"

        await self._send_command_reply(
            chat_id,
            chat_type,
            user_id,
            reply,
            thread_id=thread_id,
            msg_id=msg_id,
            incoming_ephemeral_id=ephemeral_id,
            business_connection_id=biz_id,
        )
        if self.prewarm_sessions > 0:
            asyncio.create_task(sess.prewarm())

    async def _run_one_shot(self, msg: dict[str, Any], prompt_text: str, *, model: str) -> None:
        chat = msg.get("chat") or {}
        chat_id = int(chat["id"])
        chat_type = str(chat.get("type") or "private")
        thread_id = extract_topic_thread_id(msg)
        msg_id = msg.get("message_id")
        user = msg.get("from") or {}
        biz_id = msg.get("business_connection_id")

        envelope = self.build_prompt_envelope(
            chat_type=chat_type,
            chat_title=str(chat.get("title") or ""),
            sender_name=str(user.get("first_name") or user.get("username") or ""),
            sender_id=user.get("id"),
            thread_id=thread_id or None,
            is_business=bool(biz_id),
        )
        full_prompt = f"{envelope}\n{prompt_text}"
        cmd = self._build_agy_cmd(
            model=model,
            effort="",
            one_shot_prompt=full_prompt,
            output_format="json",
        )
        is_group = chat_type in ("group", "supergroup")
        reacted = False
        if is_group and msg_id is not None:
            reacted = await self._set_group_reaction(chat_id, msg_id, self.group_processing_reaction)
        done_typing = asyncio.Event()
        typing_task = asyncio.create_task(
            self._typing_loop(
                chat_id,
                done_typing,
                thread_id=thread_id or None,
                business_connection_id=biz_id,
            )
        )
        succeeded = False
        proc: asyncio.subprocess.Process | None = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=self.workdir,
                env=_agy_subprocess_env(),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=180.0)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                raise RuntimeError("timed out after 180s")
            stdout = stdout_b.decode("utf-8", errors="replace").strip()
            stderr = stderr_b.decode("utf-8", errors="replace").strip()
            if proc.returncode != 0:
                raise RuntimeError(stderr[:300] or stdout[:300] or f"exit code {proc.returncode}")
            try:
                data = json.loads(stdout)
                if (data.get("status") or "SUCCESS").upper() != "SUCCESS":
                    raise RuntimeError(str(data.get("error") or data.get("status")))
                reply = (data.get("response") or "").strip() or "Done."
            except json.JSONDecodeError:
                reply = stdout or "Done."
            succeeded = True
            await self.tg.send_formatted_text(
                chat_id,
                reply,
                rich_mode=self.rich_messages,
                message_thread_id=thread_id or None,
                business_connection_id=biz_id,
                reply_parameters=(
                    {"message_id": msg_id, "allow_sending_without_reply": True} if msg_id else None
                ),
            )
        except Exception as exc:
            log.warning("One-shot request failed: %s", exc)
            if proc is not None and proc.returncode is None:
                proc.kill()
                await proc.wait()
            await self.tg.send_formatted_text(
                chat_id,
                "One-shot request could not be completed. Please try again shortly.",
                rich_mode="off",
                message_thread_id=thread_id or None,
                business_connection_id=biz_id,
                reply_parameters=(
                    {"message_id": msg_id, "allow_sending_without_reply": True} if msg_id else None
                ),
            )
        finally:
            done_typing.set()
            typing_task.cancel()
            if reacted and msg_id is not None:
                await self._finish_group_reaction(chat_id, msg_id, succeeded=succeeded)

    # ------------------------------------------------------------------
    # Typing loop & main conversational turn execution
    # ------------------------------------------------------------------

    async def _typing_loop(
        self,
        chat_id: int,
        done: asyncio.Event,
        *,
        thread_id: int | None = None,
        business_connection_id: str | None = None,
    ) -> None:
        while not done.is_set():
            await self.tg.send_chat_action(
                chat_id,
                "typing",
                message_thread_id=thread_id or None,
                business_connection_id=business_connection_id,
            )
            try:
                await asyncio.wait_for(done.wait(), timeout=4.0)
            except asyncio.TimeoutError:
                pass

    async def _maybe_auto_title_topic(self, chat_id: int, thread_id: int, prompt_text: str) -> None:
        key = (chat_id, thread_id)
        if key not in self._implicit_topics:
            return
        self._implicit_topics.discard(key)
        title = " ".join(prompt_text.strip().split())[:40].strip()
        if not title:
            return
        try:
            await self.tg.edit_forum_topic(chat_id, thread_id, name=title)
        except Exception as exc:
            log.debug("Auto-title private topic failed: %s", exc)

    def _register_retry_payload(self, payload: dict[str, Any]) -> str:
        tok = secrets.token_hex(6)
        self._retry_prompts[tok] = payload
        while len(self._retry_prompts) > 50:
            self._retry_prompts.popitem(last=False)
        return tok

    async def _get_or_fetch_business_connection(self, biz_id: str) -> dict[str, Any] | None:
        conn = self._business_connections.get(biz_id)
        if conn is not None:
            return conn
        try:
            bc = await self.tg.get_business_connection(biz_id)
        except Exception as exc:
            log.warning("getBusinessConnection(%s) failed: %s", biz_id, exc)
            return None
        user_id = (bc.get("user") or {}).get("id")
        if user_id not in self.allowed_users:
            return None
        cached = {
            "user_id": int(user_id),
            "is_enabled": bool(bc.get("is_enabled", True)),
            "rights": bc.get("rights") or {},
        }
        self._business_connections[biz_id] = cached
        return cached

    @staticmethod
    def _stripped_media_env() -> dict[str, str]:
        return {
            "PATH": os.environ.get("PATH") or "/usr/local/bin:/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }

    def _resolve_and_snapshot_outbound_media(
        self,
        raw_path: str,
        *,
        business_connection_id: str | None = None,
        chat_type: str = "private",
    ) -> tuple[Path | None, str | None, int, bytes | None]:
        """
        Resolve, TOCTOU-safely open (`O_NOFOLLOW`), and security-check a local file
        for outbound Telegram delivery. Returns `(resolved_path, error_reason, size_bytes, html_snapshot)`.
        """
        raw = (raw_path or "").strip()
        if not raw:
            return (None, "empty path", 0, None)
        is_group_chat = chat_type in ("group", "supergroup")
        base_dir = Path(self.business_workdir if business_connection_id else self.workdir).resolve()
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            candidate = base_dir / candidate
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            return (None, "file not found", 0, None)

        # Allowed roots: strict sandbox for business & group chats; workspace or agy brain artifacts for owner DM
        allowed_roots: list[Path] = [base_dir]
        if not business_connection_id and not is_group_chat:
            home_dir = Path.home().resolve()
            for brain_rel in (".gemini/antigravity/brain", ".gemini/jetski/brain"):
                brain_root = (home_dir / brain_rel).resolve()
                allowed_roots.append(brain_root)

        in_allowed_root = False
        for root in allowed_roots:
            try:
                resolved.relative_to(root)
                in_allowed_root = True
                break
            except ValueError:
                continue
        if not in_allowed_root:
            return (None, "path outside allowed workspace", 0, None)

        # In group chats, never allow sending private memory files
        if is_group_chat:
            mem_roots: list[Path] = [base_dir / "memory"]
            try:
                mem_roots.append(self.memory.memory_dir.resolve())
            except Exception:
                pass
            for mroot in mem_roots:
                try:
                    resolved.relative_to(mroot)
                    return (None, "memory files blocked in group chats", 0, None)
                except ValueError:
                    continue

        # Deny sensitive directories/files even inside allowed roots
        blocked_parts = {".git", ".telegram_inbox", "antigravity-cli"}
        if any(part in blocked_parts for part in resolved.parts):
            return (None, "blocked directory", 0, None)
        name_low = resolved.name.lower()
        blocked_names = {
            "options.json",
            "state.json",
            "settings.json",
            "mcp_config.json",
            "id_rsa",
            "id_ed25519",
            ".env",
        }
        if (
            name_low in blocked_names
            or name_low.startswith(".env.")
            or name_low.endswith((".pem", ".key", ".p12", ".pfx"))
        ):
            return (None, "blocked sensitive file", 0, None)

        # Open with O_NOFOLLOW + fstat to eliminate TOCTOU symlink swaps
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd: int | None = None
        try:
            fd = os.open(str(resolved), open_flags)
            st = os.fstat(fd)
        except OSError:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            return (None, "unreadable or symlinked file", 0, None)

        try:
            if not stat.S_ISREG(st.st_mode):
                return (None, "not a regular file", 0, None)

            # Confused-deputy guard: when non-root agy isolation is active, root bridge must
            # refuse to exfiltrate files not actually readable by the agy user (e.g. root 0600).
            ugid = resolve_agy_ugid()
            if ugid is not None:
                agy_uid, agy_gid = ugid
                mode = st.st_mode
                readable_by_agy = (
                    (st.st_uid == agy_uid and bool(mode & stat.S_IRUSR))
                    or (st.st_gid == agy_gid and bool(mode & stat.S_IRGRP))
                    or bool(mode & stat.S_IROTH)
                )
                if not readable_by_agy:
                    return (None, "file not readable by agy user", 0, None)

            size = int(st.st_size)
            if size <= 0:
                return (None, "file is empty", 0, None)
            if size > MAX_OUTBOUND_MEDIA_BYTES:
                return (None, "exceeds Telegram 50 MB limit", 0, None)

            html_snapshot: bytes | None = None
            ext_low = resolved.suffix.lower()
            if ext_low in OUTBOUND_TEXT_SCAN_EXTS:
                if size > OUTBOUND_SECRET_SCAN_MAX_BYTES:
                    return (None, "text file exceeds 10 MB secret-scan limit", 0, None)
                # Read from the already-opened fd (fail closed on any I/O error)
                with os.fdopen(fd, "rb") as fh:
                    fd = None
                    raw_bytes = fh.read(OUTBOUND_SECRET_SCAN_MAX_BYTES + 1)
                if len(raw_bytes) > OUTBOUND_SECRET_SCAN_MAX_BYTES:
                    return (None, "text file exceeds 10 MB secret-scan limit", 0, None)
                content = raw_bytes.decode("utf-8", errors="ignore")
                extra_secrets = [
                    v
                    for v in (
                        os.environ.get("TELEGRAM_BOT_TOKEN", ""),
                        os.environ.get("SUPERVISOR_TOKEN", ""),
                        os.environ.get("HA_TOKEN", ""),
                        os.environ.get("MEMORY_SYNC_TOKEN", ""),
                        os.environ.get("BWS_ACCESS_TOKEN", ""),
                        getattr(self.bws_client, "access_token", ""),
                    )
                    if v
                ]
                hits = scan_for_secrets(content, extra_secrets=extra_secrets)
                if hits:
                    log.warning(
                        "Blocked outbound file %s containing secret categories: %s",
                        resolved.name,
                        ", ".join(hits),
                    )
                    return (None, "blocked: potential secret detected", 0, None)
                if ext_low in (".html", ".htm"):
                    html_snapshot = raw_bytes

            return (resolved, None, size, html_snapshot)
        except OSError:
            return (None, "unable to scan file for secrets", 0, None)
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _resolve_outbound_media_path(
        self,
        raw_path: str,
        *,
        business_connection_id: str | None = None,
        chat_type: str = "private",
    ) -> tuple[Path | None, str | None]:
        """
        Resolve and security-check a local file path requested for outbound Telegram
        delivery. Returns `(resolved_path, error_reason)`.
        """
        resolved, err, _size, _snap = self._resolve_and_snapshot_outbound_media(
            raw_path,
            business_connection_id=business_connection_id,
            chat_type=chat_type,
        )
        return (resolved, err)

    async def _probe_video_and_thumbnail(
        self, video_path: Path
    ) -> tuple[dict[str, int], tuple[str, bytes, str] | None]:
        """
        Probe video width/height/duration via sandboxed `ffprobe` and extract a
        <= 320x320, <= 200 KB JPEG thumbnail at ~40% duration via sandboxed `ffmpeg`.
        Gracefully returns `({}, None)` if either tool is unavailable or fails.
        """
        abs_path = str(video_path.resolve())
        env = self._stripped_media_env()
        user_kw = agy_subprocess_user_kwargs()
        meta: dict[str, int] = {}
        duration_float: float = 0.0

        # 1. Sandboxed ffprobe for width, height, duration (5s timeout)
        ffprobe_bin = os.environ.get("FFPROBE_BIN", "ffprobe").strip() or "ffprobe"
        try:
            proc = await asyncio.create_subprocess_exec(
                ffprobe_bin,
                "-hide_banner",
                "-v",
                "error",
                "-protocol_whitelist",
                "file,pipe",
                "-select_streams",
                "v:0",
                "-show_entries",
                "stream=width,height:format=duration",
                "-of",
                "json",
                abs_path,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                **user_kw,
            )
            try:
                out_b, _err_b = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
                out_b = b""
            if proc.returncode == 0 and out_b:
                data = json.loads(out_b.decode("utf-8", errors="replace"))
                streams = data.get("streams") or []
                if streams and isinstance(streams[0], dict):
                    w = streams[0].get("width")
                    h = streams[0].get("height")
                    if isinstance(w, int) and w > 0:
                        meta["width"] = w
                    if isinstance(h, int) and h > 0:
                        meta["height"] = h
                fmt = data.get("format") or {}
                raw_d = fmt.get("duration")
                if raw_d is not None:
                    try:
                        duration_float = float(raw_d)
                        if duration_float > 0:
                            meta["duration"] = max(1, round(duration_float))
                    except (TypeError, ValueError):
                        pass
        except (FileNotFoundError, OSError, json.JSONDecodeError, ValueError):
            pass

        # 2. Sandboxed ffmpeg ~40%-mark JPEG thumbnail (<= 320x320, <= 200 KB)
        thumb_tuple: tuple[str, bytes, str] | None = None
        ffmpeg_bin = os.environ.get("FFMPEG_BIN", "ffmpeg").strip() or "ffmpeg"
        seek_sec = max(0.0, duration_float * 0.4) if duration_float > 1.0 else 0.0
        try:
            with tempfile.TemporaryDirectory(prefix="agy_vthumb_") as td:
                thumb_path = Path(td) / "thumb.jpg"
                chown_for_agy(Path(td))
                proc2 = await asyncio.create_subprocess_exec(
                    ffmpeg_bin,
                    "-y",
                    "-nostdin",
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-protocol_whitelist",
                    "file,pipe",
                    "-ss",
                    f"{seek_sec:.2f}",
                    "-i",
                    abs_path,
                    "-frames:v",
                    "1",
                    "-vf",
                    "scale=min(320\\,iw):min(320\\,ih):force_original_aspect_ratio=decrease",
                    "-q:v",
                    "5",
                    str(thumb_path),
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.PIPE,
                    env=env,
                    **user_kw,
                )
                try:
                    await asyncio.wait_for(proc2.communicate(), timeout=5.0)
                except asyncio.TimeoutError:
                    try:
                        proc2.kill()
                    except ProcessLookupError:
                        pass
                    await proc2.wait()
                if proc2.returncode == 0:
                    thumb_fd: int | None = None
                    try:
                        thumb_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                        thumb_fd = os.open(str(thumb_path), thumb_flags)
                        t_st = os.fstat(thumb_fd)
                        if stat.S_ISREG(t_st.st_mode) and 0 < t_st.st_size <= VIDEO_THUMB_MAX_BYTES:
                            with os.fdopen(thumb_fd, "rb") as tfh:
                                thumb_fd = None
                                raw_thumb = tfh.read(VIDEO_THUMB_MAX_BYTES + 1)
                            if 0 < len(raw_thumb) <= VIDEO_THUMB_MAX_BYTES and raw_thumb[:2] == b"\xff\xd8":
                                thumb_tuple = ("thumb.jpg", raw_thumb, "image/jpeg")
                    except OSError:
                        pass
                    finally:
                        if thumb_fd is not None:
                            try:
                                os.close(thumb_fd)
                            except OSError:
                                pass
        except (FileNotFoundError, OSError):
            pass

        return (meta, thumb_tuple)

    async def _deliver_outbound_media(
        self,
        chat_id: int,
        media_items: list[tuple[str, str, str]],
        *,
        thread_id: int | None,
        business_connection_id: str | None,
        reply_parameters: dict[str, Any] | None,
        chat_type: str = "private",
        is_guest: bool = False,
    ) -> tuple[int, list[str]]:
        """
        Upload validated outbound media directives to Telegram.
        Returns `(sent_count, failure_descriptions)`.
        """
        action_map = {
            "photo": "upload_photo",
            "document": "upload_document",
            "audio": "upload_document",
            "voice": "upload_voice",
            "video": "upload_video",
        }
        is_private_owner_dm = (chat_type == "private") and not business_connection_id and not is_guest
        sent_count = 0
        failures: list[str] = []
        max_items = 10

        for idx, (kind, raw_path, raw_caption) in enumerate(media_items[:max_items]):
            resolved, err, file_size, html_snapshot = self._resolve_and_snapshot_outbound_media(
                raw_path,
                business_connection_id=business_connection_id,
                chat_type=chat_type,
            )
            if resolved is None:
                safe_name = Path(raw_path).name or "attachment"
                log.warning("Skipping outbound %s (%s): %s", kind, safe_name, err)
                failures.append(f"`{safe_name}` ({err})")
                continue

            effective_kind = kind
            if effective_kind == "photo" and file_size > 10 * 1024 * 1024:
                effective_kind = "document"

            caption_clean = sanitize_file_links(raw_caption).strip()
            caption_html: str | None = None
            caption_plain: str | None = None
            if caption_clean:
                caption_plain = truncate_utf16(caption_clean, 1024)
                rendered = markdown_to_telegram_html(caption_clean)
                if utf16_len(rendered) <= 1024:
                    caption_html = rendered

            item_reply = reply_parameters if (idx == 0 and sent_count == 0) else None
            await self.tg.send_chat_action(
                chat_id,
                action_map.get(effective_kind, "upload_document"),
                message_thread_id=thread_id or None,
                business_connection_id=business_connection_id,
            )

            video_extra: dict[str, Any] = {}
            if effective_kind == "video":
                v_meta, v_thumb = await self._probe_video_and_thumbnail(resolved)
                video_extra["supports_streaming"] = True
                if "width" in v_meta:
                    video_extra["width"] = v_meta["width"]
                if "height" in v_meta:
                    video_extra["height"] = v_meta["height"]
                if "duration" in v_meta:
                    video_extra["duration"] = v_meta["duration"]
                if v_thumb is not None:
                    video_extra["thumbnail"] = v_thumb

            doc_reply_markup: dict[str, Any] | None = None
            if (
                effective_kind == "document"
                and is_private_owner_dm
                and resolved.suffix.lower() in (".html", ".htm")
                and html_snapshot
                and self.vault_ingress is not None
                and len(html_snapshot) <= MAX_PREVIEW_ITEM_BYTES
            ):
                try:
                    entry = self.vault_ingress.previews.register(
                        html_snapshot,
                        title=caption_clean or resolved.stem,
                        filename=resolved.name,
                    )
                    log.info(
                        "Registered interactive HTML preview %s for %s (%d bytes)",
                        entry.preview_id,
                        resolved.name,
                        entry.size_bytes,
                    )
                    doc_reply_markup = self._vault_open_keyboard(
                        label="🌐 Open Interactive 3D Preview"
                    )
                except Exception as prev_exc:
                    log.warning("Failed registering HTML preview for %s: %s", resolved.name, prev_exc)

            async def _send_one(use_kind: str, use_cap: str | None, use_pm: str | None) -> None:
                kwargs: dict[str, Any] = {
                    "caption": use_cap,
                    "parse_mode": use_pm,
                    "message_thread_id": thread_id or None,
                    "business_connection_id": business_connection_id,
                    "reply_parameters": item_reply,
                }
                if use_kind == "photo":
                    await self.tg.send_photo(chat_id, resolved, **kwargs)
                elif use_kind == "audio":
                    await self.tg.send_audio(chat_id, resolved, **kwargs)
                elif use_kind == "voice":
                    await self.tg.send_voice(chat_id, resolved, **kwargs)
                elif use_kind == "video":
                    await self.tg.send_video(chat_id, resolved, **video_extra, **kwargs)
                else:
                    if doc_reply_markup is not None:
                        kwargs["reply_markup"] = doc_reply_markup
                    doc_payload: Path | tuple[str, bytes, str] = (
                        (resolved.name, html_snapshot, "text/html")
                        if html_snapshot is not None
                        else resolved
                    )
                    await self.tg.send_document(chat_id, doc_payload, **kwargs)

            try:
                try:
                    await _send_one(
                        effective_kind,
                        caption_html or caption_plain,
                        "HTML" if caption_html else None,
                    )
                except TelegramAPIError as exc:
                    if exc.is_bad_request and caption_html is not None:
                        # Retry with plain caption first; if photo/media still 400s, fall back to document
                        try:
                            await _send_one(effective_kind, caption_plain, None)
                        except TelegramAPIError as exc2:
                            if exc2.is_bad_request and effective_kind != "document":
                                await _send_one("document", caption_plain, None)
                            else:
                                raise
                    elif exc.is_bad_request and effective_kind != "document":
                        log.info(
                            "Telegram rejected %s as %s (%s); sending as document instead",
                            resolved.name,
                            effective_kind,
                            exc.description,
                        )
                        await _send_one("document", caption_plain, None)
                    else:
                        raise
                sent_count += 1
            except Exception as exc:
                log.warning("Failed sending outbound %s %s: %s", effective_kind, resolved.name, exc)
                failures.append(f"`{resolved.name}` (upload failed)")

        return (sent_count, failures)

    async def _run_agent_turn(
        self,
        *,
        chat_id: int,
        chat_type: str,
        chat_title: str,
        thread_id: int,
        msg_id: int | None,
        sender_id: int | None,
        sender_name: str,
        prompt_text: str,
        business_connection_id: str | None = None,
    ) -> tuple[bool, bool]:
        """
        Execute one conversational turn against `agy`.
        Returns `(succeeded, cancelled)`.
        """
        sess = self.get_session(
            chat_id, thread_id, business_connection_id=business_connection_id
        )
        await self._enforce_live_session_cap(sess.session_key)

        if chat_type == "private" and thread_id and not business_connection_id:
            asyncio.create_task(self._maybe_auto_title_topic(chat_id, thread_id, prompt_text))

        envelope = self.build_prompt_envelope(
            chat_type=chat_type,
            chat_title=chat_title,
            sender_name=sender_name,
            sender_id=sender_id,
            thread_id=thread_id or None,
            is_business=bool(business_connection_id),
        )
        full_prompt = f"{envelope}\n{prompt_text}"

        is_private = (chat_type == "private") and not business_connection_id
        is_group = chat_type in ("group", "supergroup")
        draft_id = (
            self._next_draft_id()
            if (is_private and self.streaming_mode in ("auto", "draft"))
            else None
        )
        cancel_event = asyncio.Event()
        empty_fallback = (
            f"Attended to, {self._owner_addr()}."
            if self._is_butler_dm(chat_type, business_connection_id=business_connection_id)
            else "Done."
        )
        responder = StreamResponder(
            self.tg,
            chat_id=chat_id,
            chat_type=chat_type,
            thread_id=thread_id or None,
            reply_to_msg_id=msg_id,
            business_connection_id=business_connection_id,
            streaming_mode=self.streaming_mode,
            rich_mode=self.rich_messages,
            show_tool_activity=self.show_tools,
            draft_id=draft_id,
            ai_action_icons=self.ai_action_icons,
            empty_fallback_text=empty_fallback,
        )
        if draft_id is not None:
            self.active_generations[draft_id] = ActiveGeneration(
                draft_id=draft_id,
                chat_id=chat_id,
                thread_id=thread_id,
                session=sess,
                cancel_event=cancel_event,
                responder=responder,
            )
        self.active_turns[sess.session_key] = (cancel_event, responder)

        done_typing = asyncio.Event()
        typing_task: asyncio.Task[None] | None = None
        reaction_task: asyncio.Task[bool] | None = None
        bg_tasks: list[asyncio.Task[Any]] = []
        succeeded = False
        cancelled = False

        def _on_stdin_sent() -> None:
            nonlocal typing_task, reaction_task
            if is_group and msg_id is not None and self.group_processing_reaction[0] is not None:
                reaction_task = asyncio.create_task(
                    self._set_group_reaction(chat_id, msg_id, self.group_processing_reaction)
                )
            if responder.transport in ("rich_draft", "plain_draft") or responder._private_persistent_edit:
                bg_tasks.append(asyncio.create_task(responder.start_thinking()))
            # Always keep `typing...` active alongside drafts so reopening Telegram
            # shows immediate activity in the chat header & list even before the next draft refresh.
            typing_task = asyncio.create_task(
                self._typing_loop(
                    chat_id,
                    done_typing,
                    thread_id=thread_id or None,
                    business_connection_id=business_connection_id,
                )
            )

        reply_params = (
            {"message_id": msg_id, "allow_sending_without_reply": True}
            if msg_id is not None
            else None
        )

        try:
            turn = await sess.ask(
                full_prompt,
                on_sent=_on_stdin_sent,
                on_text_delta=responder.on_text_delta,
                on_tool_start=responder.on_tool_start,
                on_tool_done=responder.on_tool_done,
                cancel_event=cancel_event,
            )
        except Exception as exc:
            log.exception("Failed handling message for session %s", sess.session_key)
            await responder.lock_and_stop()
            is_timeout = isinstance(exc, TurnTimeoutError)
            stale = (not is_timeout) and _is_stale_conversation_error(str(exc))

            # Auto-revert unverified /model change on first spawn failure (P1-18)
            reverted_model_note = ""
            if sess.model_unverified and not is_timeout and not business_connection_id:
                bad_model = sess.model
                sess.model = sess.prev_model or ""
                sess.effort = sess.prev_effort or ""
                sess.model_unverified = False
                self.state_store.set(
                    sess.session_key, {"model": sess.model, "effort": sess.effort}
                )
                reverted_model_note = f" Reverted model from `{bad_model}` to `{sess.model or 'default'}`."

            await sess.close_locked(force=True, keep_conversation_id=not stale)
            if stale and not business_connection_id:
                self.state_store.set(sess.session_key, {"conversation_id": None, "turns": 0})

            retry_kb: dict[str, Any] | None = None
            if not business_connection_id:
                tok = self._register_retry_payload(
                    {
                        "chat_id": chat_id,
                        "chat_type": chat_type,
                        "chat_title": chat_title,
                        "thread_id": thread_id,
                        "msg_id": msg_id,
                        "sender_id": sender_id,
                        "sender_name": sender_name,
                        "prompt_text": prompt_text,
                    }
                )
                retry_kb = {
                    "inline_keyboard": [
                        [{"text": "↻ Retry", "callback_data": f"rty:{tok}", "style": "primary"}]
                    ]
                }

            if is_timeout:
                err_text = (
                    f"My apologies, {self._owner_addr()} — that request timed out without a response."
                    if self._is_butler_dm(chat_type, business_connection_id=business_connection_id)
                    else "Antigravity timed out waiting for a response."
                )
            elif self._is_butler_dm(chat_type, business_connection_id=business_connection_id):
                err_text = (
                    f"My apologies, {self._owner_addr()} — Antigravity hit an unexpected interruption."
                    + reverted_model_note
                    + (" The session has been reset." if stale else "")
                )
            else:
                err_text = (
                    "Antigravity encountered an unexpected error."
                    + reverted_model_note
                    + (" Session reset." if stale else "")
                )

            try:
                await self.tg.send_formatted_text(
                    chat_id,
                    err_text,
                    rich_mode="off",
                    message_thread_id=thread_id or None,
                    business_connection_id=business_connection_id,
                    reply_parameters=reply_params,
                    reply_markup=retry_kb,
                )
            except Exception as send_exc:
                log.warning("Failed sending error notice to chat %s: %s", chat_id, send_exc)
        else:
            done_typing.set()
            if typing_task is not None:
                typing_task.cancel()

            if turn.cancelled:
                cancelled = True
                await responder.lock_and_stop()
                if sess.conversation_id and not business_connection_id:
                    self.state_store.set(
                        sess.session_key,
                        {
                            "conversation_id": sess.conversation_id,
                            "model": sess.model,
                            "effort": sess.effort,
                            "turns": sess.turns,
                        },
                    )
                if not sess.alive and self.prewarm_sessions > 0 and not business_connection_id:
                    asyncio.create_task(sess.prewarm())
                try:
                    partial_clean = strip_outbound_media_tags(turn.text or "")
                    if partial_clean:
                        await responder.finalize(
                            f"{partial_clean}\n\n_(Generation stopped.)_",
                            reply_parameters=reply_params,
                        )
                    else:
                        msg_txt = (
                            f"Halted, {self._owner_addr()}."
                            if self._is_butler_dm(chat_type, business_connection_id=business_connection_id)
                            else "Stopped."
                        )
                        await self.tg.send_formatted_text(
                            chat_id,
                            msg_txt,
                            rich_mode="off",
                            message_thread_id=thread_id or None,
                            business_connection_id=business_connection_id,
                            reply_parameters=reply_params,
                        )
                except Exception as stop_send_exc:
                    log.warning("Failed sending stop confirmation to chat %s: %s", chat_id, stop_send_exc)
            else:
                # P0-1: Persist conversation_id, latency telemetry & memory sync BEFORE Telegram delivery
                # so a transient Telegram delivery failure NEVER loses conversation context!
                if not business_connection_id:
                    self.state_store.record_turn(
                        sess.session_key,
                        conversation_id=sess.conversation_id,
                        model=sess.model,
                        effort=sess.effort,
                        latency_ms=turn.total_ms,
                        turns=sess.turns,
                    )
                    self.memory.schedule_push(reason="turn")
                usage = turn.usage or {}
                log.info(
                    "[turn] key=%s model=%s ttft_ms=%s first_tool_ms=%s total_ms=%.0f "
                    "tools=%d in_tok=%s cache_tok=%s think_tok=%s out_tok=%s",
                    sess.session_key,
                    sess.model or "default",
                    f"{turn.ttft_ms:.0f}" if turn.ttft_ms is not None else "n/a",
                    f"{turn.first_tool_ms:.0f}" if turn.first_tool_ms is not None else "n/a",
                    turn.total_ms,
                    turn.tools_count,
                    usage.get("input_tokens", 0),
                    usage.get("cache_read_tokens", 0),
                    usage.get("thinking_tokens", 0),
                    usage.get("output_tokens", 0),
                )

                clean_reply, media_items = extract_outbound_media(turn.text or "")
                clean_reply, vault_requests = extract_vault_requests(clean_reply)
                clean_reply, otp_requests = extract_otp_requests(clean_reply)
                clean_reply, browser_actions = extract_browser_action_requests(clean_reply)
                is_private_owner_dm = (chat_type == "private") and not business_connection_id
                has_dm_prompt = is_private_owner_dm and bool(
                    vault_requests or otp_requests or browser_actions
                )
                media_sent = 0
                media_failures: list[str] = []

                if clean_reply or (not media_items and not has_dm_prompt):
                    reply_body = clean_reply or empty_fallback
                    try:
                        await responder.finalize(reply_body, reply_parameters=reply_params)
                        succeeded = True
                    except Exception as deliver_exc:
                        log.warning(
                            "Telegram delivery failed for session %s (%s); retrying once as plain text (keeping conversation_id)",
                            sess.session_key,
                            deliver_exc,
                        )
                        try:
                            plain_text = sanitize_file_links(reply_body).strip() or empty_fallback
                            rem = plain_text
                            first_chunk = True
                            while rem:
                                chunk = truncate_utf16(rem, TELEGRAM_TEXT_MAX_LEN)
                                rem = rem[len(chunk) :]
                                await self.tg.send_message(
                                    chat_id,
                                    chunk,
                                    message_thread_id=thread_id or None,
                                    business_connection_id=business_connection_id,
                                    reply_parameters=reply_params if first_chunk else None,
                                    link_preview_options={"is_disabled": True},
                                )
                                first_chunk = False
                            succeeded = True
                        except Exception as retry_exc:
                            log.error(
                                "Plain-text delivery retry also failed for session %s: %s",
                                sess.session_key,
                                retry_exc,
                            )
                else:
                    # Media-only or vault/browser-prompt-only reply: stop any active draft/preview cleanly
                    await responder.lock_and_stop()
                    if responder.edit_message_id is not None and media_items:
                        attach_note = (
                            f"Attached, {self._owner_addr()}."
                            if self._is_butler_dm(chat_type, business_connection_id=business_connection_id)
                            else "Attached."
                        )
                        try:
                            await responder.finalize(attach_note, reply_parameters=reply_params)
                        except Exception:
                            pass

                if vault_requests and is_private_owner_dm:
                    kb = self._vault_open_keyboard()
                    for slug, label, domains in vault_requests[:3]:
                        req_obj = self.vault_broker.pending.create(
                            key=slug,
                            label=label,
                            domains=domains,
                            chat_id=chat_id,
                            thread_id=thread_id or None,
                            notify_agent=True,
                        )
                        dom_note = f" (`{', '.join(req_obj.domains)}`)" if req_obj.domains else ""
                        if kb is not None:
                            prompt_line = (
                                f"🔐 **Secure Credential Entry Requested:** **{req_obj.label}**{dom_note}\n"
                                "Tap below to enter your username & password straight into Bitwarden via the "
                                "Home Assistant Vault UI (never sent through Telegram or visible to the AI)."
                            )
                        else:
                            prompt_line = (
                                f"🔐 **Secure Credential Entry Requested:** **{req_obj.label}**{dom_note}\n"
                                "Open the add-on's **Open Web UI → 🔐 Vault** tab in Home Assistant to save "
                                "this login straight to Bitwarden."
                            )
                        try:
                            sent_v = await self.tg.send_formatted_text(
                                chat_id,
                                prompt_line,
                                rich_mode="off",
                                message_thread_id=thread_id or None,
                                reply_parameters=None if clean_reply else reply_params,
                                reply_markup=kb,
                            )
                            if sent_v and sent_v[-1].get("message_id"):
                                self.vault_broker.pending.set_prompt_msg_id(
                                    req_obj.request_id, int(sent_v[-1]["message_id"])
                                )
                            succeeded = True
                        except Exception as v_exc:
                            log.warning("Failed sending vault request button to chat %s: %s", chat_id, v_exc)

                if otp_requests and is_private_owner_dm:
                    kb_otp = self._vault_open_keyboard(label="⚡ Enter One-Time Code in HA Vault")
                    for label, domains in otp_requests[:2]:
                        req_obj = self.vault_broker.pending.create(
                            kind="otp",
                            label=label,
                            domains=domains,
                            chat_id=chat_id,
                            thread_id=thread_id or None,
                            notify_agent=True,
                        )
                        dom_note = f" (`{', '.join(req_obj.domains)}`)" if req_obj.domains else ""
                        if kb_otp is not None:
                            prompt_line = (
                                f"⚡ **One-Time Code / PIN Needed:** **{req_obj.label}**{dom_note}\n"
                                "Tap below to enter the code in the Home Assistant Vault UI — it injects "
                                "blindly straight into Chromium (never saved to Bitwarden, Telegram, or logs)."
                            )
                        else:
                            prompt_line = (
                                f"⚡ **One-Time Code / PIN Needed:** **{req_obj.label}**{dom_note}\n"
                                "Open the add-on's **Open Web UI → 🔐 Vault** tab in Home Assistant to "
                                "blind-inject the code into Chromium."
                            )
                        try:
                            sent_o = await self.tg.send_formatted_text(
                                chat_id,
                                prompt_line,
                                rich_mode="off",
                                message_thread_id=thread_id or None,
                                reply_parameters=None if clean_reply else reply_params,
                                reply_markup=kb_otp,
                            )
                            if sent_o and sent_o[-1].get("message_id"):
                                self.vault_broker.pending.set_prompt_msg_id(
                                    req_obj.request_id, int(sent_o[-1]["message_id"])
                                )
                            succeeded = True
                        except Exception as o_exc:
                            log.warning("Failed sending OTP request button to chat %s: %s", chat_id, o_exc)

                if browser_actions and is_private_owner_dm:
                    self._sweep_browser_handoffs()
                    for reason, domain in browser_actions[:2]:
                        hid = secrets.token_urlsafe(9)
                        now_ts = time.time()
                        self._pending_browser_handoffs[hid] = {
                            "chat_id": chat_id,
                            "thread_id": thread_id or 0,
                            "reason": reason[:300],
                            "domain": domain[:120],
                            "created_at": now_ts,
                            "expires_at": now_ts + 900.0,  # 15 min
                        }
                        dom_note = f" (`{domain}`)" if domain else ""
                        kb_bh = self._browser_handoff_keyboard(hid)
                        open_hint = (
                            "Tap **🌐 Open Chromium** below, complete the step directly in the browser, "
                            "then return here and tap **✅ Done — Continue**."
                            if self._chromium_ingress_url()
                            else "Open your **Chromium** add-on Web UI in Home Assistant, complete the step, "
                            "then tap **✅ Done — Continue** below."
                        )
                        prompt_line = (
                            f"🌐 **Manual Browser Step Needed**{dom_note}\n"
                            f"{reason}\n\n{open_hint}"
                        )
                        try:
                            await self.tg.send_formatted_text(
                                chat_id,
                                prompt_line,
                                rich_mode="off",
                                message_thread_id=thread_id or None,
                                reply_parameters=None if clean_reply else reply_params,
                                reply_markup=kb_bh,
                            )
                            succeeded = True
                        except Exception as bh_exc:
                            log.warning("Failed sending browser handoff prompt to chat %s: %s", chat_id, bh_exc)

                if media_items:
                    media_sent, media_failures = await self._deliver_outbound_media(
                        chat_id,
                        media_items,
                        thread_id=thread_id or None,
                        business_connection_id=business_connection_id,
                        reply_parameters=None if clean_reply else reply_params,
                        chat_type=chat_type,
                        is_guest=False,
                    )
                    if media_sent > 0:
                        succeeded = True
                    if media_failures:
                        note = "Could not attach: " + ", ".join(media_failures)
                        try:
                            await self.tg.send_formatted_text(
                                chat_id,
                                note,
                                rich_mode="off",
                                message_thread_id=thread_id or None,
                                business_connection_id=business_connection_id,
                                reply_parameters=None if (clean_reply or media_sent > 0) else reply_params,
                            )
                            if not clean_reply and media_sent == 0:
                                succeeded = True
                        except Exception as note_exc:
                            log.warning("Failed sending media error note: %s", note_exc)
                    elif not clean_reply and media_sent == 0:
                        try:
                            await responder.finalize(empty_fallback, reply_parameters=reply_params)
                            succeeded = True
                        except Exception:
                            pass
        finally:
            done_typing.set()
            if typing_task is not None:
                typing_task.cancel()
            for t in bg_tasks:
                if not t.done():
                    t.cancel()
            if draft_id is not None:
                self.active_generations.pop(draft_id, None)
            cur_active = self.active_turns.get(sess.session_key)
            if cur_active is not None and cur_active[0] is cancel_event:
                self.active_turns.pop(sess.session_key, None)
            if reaction_task is not None and msg_id is not None:
                try:
                    reacted = await reaction_task
                except Exception:
                    reacted = False
                if reacted:
                    await self._finish_group_reaction(chat_id, msg_id, succeeded=succeeded)

        return (succeeded, cancelled)

    async def _run_turn_and_drain_queue(
        self,
        *,
        sess_key: str,
        chat_id: int,
        chat_type: str,
        chat_title: str,
        thread_id: int,
        msg_id: int | None,
        sender_id: int | None,
        sender_name: str,
        prompt_text: str,
        business_connection_id: str | None = None,
    ) -> None:
        """Run the active turn and drain any coalesced follow-up messages in FIFO order."""
        cur_msg_id = msg_id
        cur_sender_id = sender_id
        cur_sender_name = sender_name
        cur_prompt = prompt_text
        cur_extra_queued: list[tuple[dict[str, Any], asyncio.Task[bool] | None]] = []
        ingress_lock = self._ingress_locks.setdefault(sess_key, asyncio.Lock())
        self._running_sessions.add(sess_key)
        owns_running = True

        try:
            while True:
                succeeded, cancelled = await self._run_agent_turn(
                    chat_id=chat_id,
                    chat_type=chat_type,
                    chat_title=chat_title,
                    thread_id=thread_id,
                    msg_id=cur_msg_id,
                    sender_id=cur_sender_id,
                    sender_name=cur_sender_name,
                    prompt_text=cur_prompt,
                    business_connection_id=business_connection_id,
                )
                if cur_extra_queued:
                    await self._finish_queued_reactions(cur_extra_queued, succeeded=succeeded)
                    cur_extra_queued = []

                dropped: list[tuple[dict[str, Any], asyncio.Task[bool] | None]] = []
                next_turn_ready = False
                while True:
                    async with ingress_lock:
                        queued = self._pending_queues.pop(sess_key, [])
                        if not queued or cancelled or not succeeded:
                            if owns_running:
                                self._running_sessions.discard(sess_key)
                                owns_running = False
                            dropped = queued
                            break

                    # Coalesce queued follow-up messages into one clean follow-up turn
                    parts: list[str] = []
                    for qm, _rtask in queued:
                        part = await self.extract_message_payload(
                            qm, is_business=bool(business_connection_id)
                        )
                        if chat_type in ("group", "supergroup"):
                            part = self._strip_bot_mentions(part)
                        if part:
                            parts.append(part)
                    combined = "\n\n".join(parts).strip()
                    if not combined:
                        await self._finish_queued_reactions(queued, succeeded=False)
                        continue

                    last_q, last_rtask = queued[-1]
                    # All earlier queued items must also have their 👀 reactions cleared
                    # once the coalesced follow-up turn completes!
                    cur_extra_queued = list(queued[:-1])
                    if last_rtask is not None:
                        try:
                            await last_rtask
                        except Exception:
                            pass
                    last_user = last_q.get("from") or {}
                    cur_msg_id = last_q.get("message_id")
                    cur_sender_id = last_user.get("id")
                    cur_sender_name = str(
                        last_user.get("first_name") or last_user.get("username") or cur_sender_id or ""
                    )
                    cur_prompt = combined
                    next_turn_ready = True
                    break

                if not next_turn_ready:
                    if dropped:
                        await self._finish_queued_reactions(dropped, succeeded=False)
                    break
        finally:
            if cur_extra_queued:
                await self._finish_queued_reactions(cur_extra_queued, succeeded=False)
            if owns_running:
                async with ingress_lock:
                    if owns_running:
                        self._running_sessions.discard(sess_key)
                        owns_running = False

    # ------------------------------------------------------------------
    # Update handlers (messages, albums, stop, callbacks, guest, inline, business)
    # ------------------------------------------------------------------

    async def handle_message(self, msg: dict[str, Any], *, is_business: bool = False) -> None:
        chat = msg.get("chat") or {}
        chat_id = chat.get("id")
        chat_type = str(chat.get("type") or "private")
        thread_id = extract_topic_thread_id(msg)

        # Record implicit private-chat topics created by Telegram clients
        ftc = msg.get("forum_topic_created")
        if isinstance(ftc, dict) and ftc.get("is_name_implicit") and chat_type == "private" and thread_id:
            self._implicit_topics.add((int(chat_id), thread_id))

        user = msg.get("from") or {}
        user_id = user.get("id")
        if chat_id is None or user_id is None:
            return
        chat_id = int(chat_id)
        user_id = int(user_id)

        # Business message authorization & cache-miss recovery (P0-4)
        biz_id = msg.get("business_connection_id") if is_business else None
        if is_business:
            if not self.enable_business_mode or not biz_id:
                return
            conn = await self._get_or_fetch_business_connection(str(biz_id))
            if not conn or not conn.get("is_enabled"):
                return
            if user_id == conn.get("user_id") or user.get("is_bot"):
                return
            rights = conn.get("rights") or {}
            if not rights.get("can_reply", True):
                return
            if rights.get("can_read_messages") and msg.get("message_id"):
                asyncio.create_task(
                    self.tg.read_business_message(str(biz_id), chat_id, int(msg["message_id"]))
                )
        else:
            is_group = chat_type in ("group", "supergroup")
            # Gate group enabled/allowlist & ensure bot identity BEFORE noisy auth warnings (P1-25)
            if is_group:
                if self.group_mode == "off":
                    return
                if self.allowed_group_ids and chat_id not in self.allowed_group_ids:
                    return
                if not self.bot_id and not self.bot_usernames:
                    await self._ensure_bot_identity(max_attempts=1)

            # Standard DM / group authorization + Bot-to-Bot loop protection
            if user.get("is_bot"):
                if not (self.allow_bot_to_bot and user_id in self.allowed_bot_ids):
                    return
                if not self._check_b2b_guard(chat_id, user_id, msg.get("text") or msg.get("caption") or ""):
                    return
            else:
                if user_id not in self.allowed_users:
                    if is_group:
                        log.debug(
                            "Ignored group message from non-allowed user_id=%s chat_id=%s",
                            user_id,
                            chat_id,
                        )
                    else:
                        log.warning(
                            "Ignored DM from unauthorized user_id=%s chat_id=%s", user_id, chat_id
                        )
                    return
                # Human message resets B2B consecutive turn counter
                self._b2b_consecutive[chat_id] = 0

        is_group = chat_type in ("group", "supergroup") and not is_business

        # Media group (album) debouncing (sliding window, default 1.2s)
        mg_id = msg.get("media_group_id")
        if mg_id:
            mg_key = f"{chat_id}:{mg_id}"
            self._media_groups.setdefault(mg_key, []).append(msg)
            old_timer = self._media_group_timers.get(mg_key)
            if old_timer is not None and not old_timer.done():
                old_timer.cancel()

            async def _flush_album(key: str, biz: bool) -> None:
                try:
                    await asyncio.sleep(self.album_debounce_sec)
                except asyncio.CancelledError:
                    return
                album = self._media_groups.pop(key, [])
                self._media_group_timers.pop(key, None)
                if album:
                    await self._dispatch_album(album, is_business=biz)

            self._media_group_timers[mg_key] = asyncio.create_task(_flush_album(mg_key, is_business))
            return

        # Group trigger gating for non-album messages (including wake_word voice notes)
        precomputed_voice_cache: dict[str, tuple[Path, STTResult]] = {}
        if is_group and not self._should_handle_group_message(msg):
            matched_voice_wake = False
            voice_obj = msg.get("voice")
            if (
                self.group_mode == "wake_word"
                and self.group_wake_words
                and not isinstance(msg.get("forward_origin"), dict)
                and isinstance(voice_obj, dict)
                and voice_obj.get("file_id")
                and self.voice_stt.is_enabled()
                and int(voice_obj.get("duration") or 0) <= VOICE_STT_RESTRICTED_DURATION_SEC
            ):
                v_fid = str(voice_obj["file_id"])
                v_explicit = voice_obj.get("file_name")
                v_dest, _v_err = await self._stage_telegram_file(
                    chat_id,
                    int(msg.get("message_id") or 0),
                    v_fid,
                    filename=v_explicit or "voice.ogg",
                    file_size=voice_obj.get("file_size"),
                    base_workdir=self.workdir,
                    is_default_name=not bool(v_explicit),
                )
                if v_dest is not None:
                    v_res = await self.voice_stt.transcribe_file(
                        v_dest, max_duration_sec=VOICE_STT_RESTRICTED_DURATION_SEC
                    )
                    if (
                        v_res.ok
                        and v_res.text
                        and matches_wake_word(
                            v_res.text,
                            self.group_wake_words,
                            max_typos=self.group_wake_word_max_typos,
                        )
                        is not None
                    ):
                        precomputed_voice_cache[v_fid] = (v_dest, v_res)
                        self._cache_voice_stt_result(
                            self.workdir,
                            chat_id,
                            int(msg.get("message_id") or 0),
                            v_fid,
                            v_dest,
                            v_res,
                        )
                        matched_voice_wake = True
                    else:
                        try:
                            v_dest.unlink(missing_ok=True)
                        except OSError:
                            pass
            if not matched_voice_wake:
                return

        # Check slash commands first — NEVER allow bots (B2B) or business customers to run commands!
        raw_text = (msg.get("text") or "").strip()
        cmd, cmd_args, other_bot = self._parse_command(raw_text)
        if other_bot:
            return
        if cmd is not None:
            if user.get("is_bot") or is_business:
                log.info("Blocked bot/business command /%s from user_id=%s", cmd, user_id)
                return
            await self._handle_command(cmd, cmd_args, msg)
            return

        # Ordered per-session ingress: atomically check/claim _running_sessions under ingress_lock
        # so simultaneous messages or slow photo/voice downloads never race or overwrite active_turns!
        sess_key = self._session_key(
            chat_id, thread_id, business_connection_id=str(biz_id) if biz_id else None
        )
        ingress_lock = self._ingress_locks.setdefault(sess_key, asyncio.Lock())
        async with ingress_lock:
            existing_sess = self.sessions.get(sess_key)
            is_running = (
                sess_key in self._running_sessions
                or sess_key in self.active_turns
                or (existing_sess is not None and existing_sess.busy)
            )
            if is_running:
                rtask: asyncio.Task[bool] | None = None
                if is_group and msg.get("message_id") and self.group_processing_reaction[0]:
                    rtask = asyncio.create_task(
                        self._set_group_reaction(
                            chat_id, int(msg["message_id"]), self.group_processing_reaction
                        )
                    )
                else:
                    asyncio.create_task(
                        self.tg.send_chat_action(
                            chat_id,
                            "typing",
                            message_thread_id=thread_id or None,
                            business_connection_id=str(biz_id) if biz_id else None,
                        )
                    )
                self._pending_queues.setdefault(sess_key, []).append((msg, rtask))
                return

            # Give immediate visual feedback before potentially slow local STT transcription
            has_audio_media = any(
                isinstance(msg.get(k), dict) and msg[k].get("file_id")
                for k in ("voice", "video_note", "audio")
            )
            early_group_reacted = False
            if has_audio_media and self.voice_stt.is_enabled():
                asyncio.create_task(
                    self.tg.send_chat_action(
                        chat_id,
                        "typing",
                        message_thread_id=thread_id or None,
                        business_connection_id=str(biz_id) if biz_id else None,
                    )
                )
                if is_group and msg.get("message_id") and self.group_processing_reaction[0]:
                    early_group_reacted = await self._set_group_reaction(
                        chat_id, int(msg["message_id"]), self.group_processing_reaction
                    )

            payload_text = await self.extract_message_payload(
                msg,
                is_business=is_business,
                precomputed_voice_cache=precomputed_voice_cache or None,
            )
            if chat_type in ("group", "supergroup"):
                payload_text = self._strip_bot_mentions(payload_text)
            if not payload_text:
                if early_group_reacted and msg.get("message_id"):
                    await self._finish_group_reaction(chat_id, int(msg["message_id"]), succeeded=False)
                return
            self._running_sessions.add(sess_key)

        sender_name = str(user.get("first_name") or user.get("username") or user_id)
        await self._run_turn_and_drain_queue(
            sess_key=sess_key,
            chat_id=chat_id,
            chat_type=chat_type,
            chat_title=str(chat.get("title") or ""),
            thread_id=thread_id,
            msg_id=msg.get("message_id"),
            sender_id=user_id,
            sender_name=sender_name,
            prompt_text=payload_text,
            business_connection_id=str(biz_id) if biz_id else None,
        )

    async def _dispatch_album(self, album: list[dict[str, Any]], *, is_business: bool = False) -> None:
        first = album[0]
        chat = first.get("chat") or {}
        chat_id = int(chat["id"])
        chat_type = str(chat.get("type") or "private")
        thread_id = extract_topic_thread_id(first)
        user = first.get("from") or {}
        user_id = int(user.get("id") or 0)
        biz_id = first.get("business_connection_id") if is_business else None
        is_group = chat_type in ("group", "supergroup") and not is_business

        if is_group:
            if not any(self._should_handle_group_message(m) for m in album):
                return

        # Prefer reacting/replying to the message carrying the mention/caption (fallback first)
        trigger_msg = next(
            (m for m in album if self._is_bot_mentioned(m) or m.get("caption")),
            first,
        )

        sess_key = self._session_key(
            chat_id, thread_id, business_connection_id=str(biz_id) if biz_id else None
        )
        ingress_lock = self._ingress_locks.setdefault(sess_key, asyncio.Lock())
        async with ingress_lock:
            existing_sess = self.sessions.get(sess_key)
            is_running = (
                sess_key in self._running_sessions
                or sess_key in self.active_turns
                or (existing_sess is not None and existing_sess.busy)
            )
            if is_running:
                rtask: asyncio.Task[bool] | None = None
                if is_group and trigger_msg.get("message_id") and self.group_processing_reaction[0]:
                    rtask = asyncio.create_task(
                        self._set_group_reaction(
                            chat_id, int(trigger_msg["message_id"]), self.group_processing_reaction
                        )
                    )
                else:
                    asyncio.create_task(
                        self.tg.send_chat_action(
                            chat_id,
                            "typing",
                            message_thread_id=thread_id or None,
                            business_connection_id=str(biz_id) if biz_id else None,
                        )
                    )
                q = self._pending_queues.setdefault(sess_key, [])
                for m in album:
                    q.append((m, rtask if m is trigger_msg else None))
                return

            extracted: list[str] = []
            for m in album:
                part = await self.extract_message_payload(m, is_business=is_business)
                if part:
                    extracted.append(part)
            combined = "\n".join(extracted).strip()
            if chat_type in ("group", "supergroup"):
                combined = self._strip_bot_mentions(combined)
            if not combined:
                return
            self._running_sessions.add(sess_key)

        await self._run_turn_and_drain_queue(
            sess_key=sess_key,
            chat_id=chat_id,
            chat_type=chat_type,
            chat_title=str(chat.get("title") or ""),
            thread_id=thread_id,
            msg_id=trigger_msg.get("message_id"),
            sender_id=user_id,
            sender_name=str(user.get("first_name") or user.get("username") or user_id),
            prompt_text=combined,
            business_connection_id=str(biz_id) if biz_id else None,
        )

    async def handle_stopped_generation(self, evt: dict[str, Any]) -> None:
        """
        Handle Bot API 10.3+ `stopped_message_generation` update.
        Indexes strictly by globally unique `draft_id` to work around `tdlib/telegram-bot-api#891`
        where Telegram sends `chat.id == bot_id` inside private-chat forum topics.
        """
        raw_draft_id = evt.get("draft_id")
        try:
            draft_id = int(raw_draft_id)
        except (TypeError, ValueError):
            return

        gen = self.active_generations.get(draft_id)
        if gen is None:
            log.debug("Ignoring stopped_message_generation for unknown draft_id=%s", draft_id)
            return

        evt_chat_id = (evt.get("chat") or {}).get("id")
        if evt_chat_id is not None and int(evt_chat_id) not in (gen.chat_id, self.bot_id):
            log.warning(
                "draft_id=%s chat mismatch (got %s, expected %s or bot_id=%s)",
                draft_id,
                evt_chat_id,
                gen.chat_id,
                self.bot_id,
            )
            return

        evt_thread_id = evt.get("message_thread_id")
        if gen.thread_id and evt_thread_id is not None and int(evt_thread_id) != gen.thread_id:
            return

        log.info("User stopped generation draft_id=%s chat=%s thread=%s", draft_id, gen.chat_id, gen.thread_id)
        dropped = self._pending_queues.pop(gen.session.session_key, [])
        if dropped:
            asyncio.create_task(self._finish_queued_reactions(dropped, succeeded=False))
        gen.cancel_event.set()
        await gen.responder.lock_and_stop()
        asyncio.create_task(gen.session.cancel_active_turn())

    async def handle_callback_query(self, cb: dict[str, Any]) -> None:
        cb_id = str(cb.get("id") or "")
        user_id = int((cb.get("from") or {}).get("id") or 0)
        data = str(cb.get("data") or "")

        if user_id not in self.allowed_users:
            await self.tg.answer_callback_query(cb_id, text="Unauthorized.", show_alert=True)
            return

        msg = cb.get("message") or {}
        chat = msg.get("chat") or {}
        chat_id = chat.get("id")
        msg_id = msg.get("message_id")
        thread_id = extract_topic_thread_id(msg)
        inline_msg_id = cb.get("inline_message_id")

        if data.startswith("mdl:"):
            preset = data.split(":", 1)[1]
            if chat_id is None:
                await self.tg.answer_callback_query(cb_id, text="No chat context.")
                return
            sess = self.get_session(int(chat_id), thread_id)
            new_m, new_e = normalize_model_and_effort(preset, sess.effort)
            sess.prev_model = sess.model
            sess.prev_effort = sess.effort
            sess.model_unverified = bool(new_m)
            sess.model = new_m
            sess.effort = new_e
            self.state_store.set(sess.session_key, {"model": new_m, "effort": new_e})
            await sess.close_locked(force=False, keep_conversation_id=True)
            if self.prewarm_sessions > 0:
                asyncio.create_task(sess.prewarm())
            await self.tg.answer_callback_query(cb_id, text=f"Model: {new_m or 'default'}")
            updated = (
                f"**Model Selection**\n"
                f"Current: `{new_m or '(CLI default)'}`"
                + (f" (effort: `{new_e}`)" if new_e else "")
            )
            await self._edit_callback_message(
                updated,
                chat_id=chat_id,
                msg_id=msg_id,
                inline_msg_id=inline_msg_id,
                reply_markup=self._model_keyboard(new_m),
            )
            return

        if data.startswith("eff:"):
            lvl = data.split(":", 1)[1]
            if chat_id is None:
                await self.tg.answer_callback_query(cb_id, text="No chat context.")
                return
            sess = self.get_session(int(chat_id), thread_id)
            norm_m, norm_e = normalize_model_and_effort(sess.model, lvl)
            sess.effort = norm_e
            self.state_store.set(sess.session_key, {"effort": norm_e})
            await sess.close_locked(force=False, keep_conversation_id=True)
            if self.prewarm_sessions > 0:
                asyncio.create_task(sess.prewarm())
            await self.tg.answer_callback_query(cb_id, text=f"Effort: {norm_e or 'default'}")
            updated = (
                f"**Reasoning Effort**\n"
                f"Current: `{norm_e or '(model default)'}` (model: `{norm_m or 'default'}`)"
            )
            await self._edit_callback_message(
                updated,
                chat_id=chat_id,
                msg_id=msg_id,
                inline_msg_id=inline_msg_id,
                reply_markup=self._effort_keyboard(norm_e),
            )
            return

        if data.startswith("fgt:"):
            parts = data.split(":", 2)
            action = parts[1] if len(parts) >= 3 else ""
            tok = parts[2] if len(parts) >= 3 else ""
            pending = self._pending_forgets.pop(tok, None)
            if pending is None:
                await self.tg.answer_callback_query(cb_id, text="Request expired.", show_alert=True)
                return
            expected_uid, kw = pending
            if user_id != expected_uid or user_id != self.owner_user_id:
                self._pending_forgets[tok] = pending
                await self.tg.answer_callback_query(cb_id, text="Owner only.", show_alert=True)
                return
            if action == "no":
                await self.tg.answer_callback_query(cb_id, text="Cancelled.")
                await self._edit_callback_message(
                    f"Cancelled `/forget {kw}`.",
                    chat_id=chat_id,
                    msg_id=msg_id,
                    inline_msg_id=inline_msg_id,
                    reply_markup=None,
                )
                return
            if action == "ok":
                await self.tg.answer_callback_query(cb_id, text="Deleting…")
                count, removed = await asyncio.to_thread(self._forget_memory, kw, dry_run=False)
                preview = "\n".join(f"- {ln}" for ln in removed[:10])
                more = f"\n…and {count - 10} more." if count > 10 else ""
                text = (
                    f"Removed {count} memory entry(ies):\n{preview}{more}"
                    if count > 0
                    else f"No memory entries matched `{kw}`."
                )
                await self._edit_callback_message(
                    text,
                    chat_id=chat_id,
                    msg_id=msg_id,
                    inline_msg_id=inline_msg_id,
                    reply_markup=None,
                )
                return

        if data.startswith("rty:"):
            tok = data.split(":", 1)[1]
            retry_ctx = self._retry_prompts.pop(tok, None)
            if retry_ctx is None:
                await self.tg.answer_callback_query(cb_id, text="Retry expired.", show_alert=True)
                return
            sess_key = self._session_key(retry_ctx["chat_id"], retry_ctx["thread_id"])
            ingress_lock = self._ingress_locks.setdefault(sess_key, asyncio.Lock())
            async with ingress_lock:
                existing_sess = self.sessions.get(sess_key)
                if (
                    sess_key in self._running_sessions
                    or sess_key in self.active_turns
                    or (existing_sess is not None and existing_sess.busy)
                ):
                    self._retry_prompts[tok] = retry_ctx
                    await self.tg.answer_callback_query(
                        cb_id, text="Another request is already running here.", show_alert=True
                    )
                    return
                self._running_sessions.add(sess_key)
            await self.tg.answer_callback_query(cb_id, text="Retrying…")
            await self._edit_callback_message(
                "Retrying your request…",
                chat_id=chat_id,
                msg_id=msg_id,
                inline_msg_id=inline_msg_id,
                reply_markup=None,
            )
            await self._run_turn_and_drain_queue(sess_key=sess_key, **retry_ctx)
            return

        if data.startswith("act:"):
            action = data.split(":", 1)[1]
            if action == "sync":
                await self.tg.answer_callback_query(cb_id, text="Syncing memory…")
                res = await self.memory.sync_now(reason="callback")
                if chat_id is not None:
                    sess = self.get_session(int(chat_id), thread_id)
                    await self._edit_callback_message(
                        f"{self._format_status_text(sess)}\n\n_{res}_",
                        chat_id=chat_id,
                        msg_id=msg_id,
                        inline_msg_id=inline_msg_id,
                        reply_markup=self._status_keyboard(),
                    )
                return
            if action == "new" and chat_id is not None:
                sess = self.get_session(int(chat_id), thread_id)
                await self._cancel_session_turn(sess.session_key, sess)
                await sess.close_locked(force=False, keep_conversation_id=False)
                self.state_store.set(sess.session_key, {"conversation_id": None, "turns": 0})
                if self.prewarm_sessions > 0:
                    asyncio.create_task(sess.prewarm())
                await self.tg.answer_callback_query(cb_id, text="Fresh session started.")
                await self._edit_callback_message(
                    self._format_status_text(sess),
                    chat_id=chat_id,
                    msg_id=msg_id,
                    inline_msg_id=inline_msg_id,
                    reply_markup=self._status_keyboard(),
                )
                return
            if action == "compact" and chat_id is not None:
                await self.tg.answer_callback_query(cb_id, text="Compacting…")
                sess = self.get_session(int(chat_id), thread_id)
                await self._handle_compact_command(
                    sess, "", int(chat_id), str(chat.get("type") or "private"), thread_id, None, user_id, None, None
                )
                return

        if data.startswith("bh:"):
            parts = data.split(":", 2)
            action = parts[1] if len(parts) >= 2 else ""
            hid = parts[2] if len(parts) >= 3 else ""
            self._sweep_browser_handoffs()
            rec = self._pending_browser_handoffs.get(hid)
            if not rec or chat_id is None or str(chat.get("type") or "") != "private":
                await self.tg.answer_callback_query(cb_id, text="Browser request expired.", show_alert=True)
                return
            if int(chat_id) != int(rec["chat_id"]):
                await self.tg.answer_callback_query(cb_id, text="Unauthorized.", show_alert=True)
                return
            self._pending_browser_handoffs.pop(hid, None)
            reason = str(rec.get("reason") or "manual browser step")
            dom = str(rec.get("domain") or "")
            dom_note = f" (`{dom}`)" if dom else ""
            if action == "cancel":
                await self.tg.answer_callback_query(cb_id, text="Cancelled.")
                await self._edit_callback_message(
                    f"❌ Manual browser step cancelled{dom_note}.",
                    chat_id=chat_id,
                    msg_id=msg_id,
                    inline_msg_id=inline_msg_id,
                    reply_markup=None,
                )
                return
            if action == "done":
                await self.tg.answer_callback_query(cb_id, text="Resuming…")
                await self._edit_callback_message(
                    f"✅ Browser step completed{dom_note} — resuming…",
                    chat_id=chat_id,
                    msg_id=msg_id,
                    inline_msg_id=inline_msg_id,
                    reply_markup=None,
                )
                bh_chat_id = int(rec["chat_id"])
                bh_thread_id = int(rec.get("thread_id") or 0)
                sess_key = self._session_key(bh_chat_id, bh_thread_id or None)
                followup = (
                    f"[Browser handoff completed: Owner finished the manual browser step "
                    f"({reason}{f' on {dom}' if dom else ''}) directly in Chromium. "
                    f"Inspect the current Chromium tab state now and continue the task.]"
                )
                asyncio.create_task(
                    self._run_turn_and_drain_queue(
                        sess_key=sess_key,
                        chat_id=bh_chat_id,
                        chat_type="private",
                        chat_title="",
                        thread_id=bh_thread_id,
                        msg_id=None,
                        sender_id=user_id,
                        sender_name=self.owner_name or "Owner",
                        prompt_text=followup,
                        business_connection_id=None,
                    )
                )
                return

        if data.startswith("inl:") and inline_msg_id:
            tok = data.split(":", 1)[1]
            query_text = self._inline_queries.pop(tok, "")
            if not query_text:
                await self.tg.answer_callback_query(cb_id, text="Query expired.", show_alert=True)
                return
            await self.tg.answer_callback_query(cb_id, text="Working…")
            await self._resolve_inline_answer(inline_msg_id, query_text, user_id)
            return

        await self.tg.answer_callback_query(cb_id)

    async def _edit_callback_message(
        self,
        markdown_text: str,
        *,
        chat_id: int | None,
        msg_id: int | None,
        inline_msg_id: str | None,
        reply_markup: dict[str, Any] | None = None,
    ) -> None:
        html_txt = markdown_to_telegram_html(markdown_text)
        try:
            if inline_msg_id:
                await self.tg.edit_message_text(
                    html_txt,
                    inline_message_id=inline_msg_id,
                    parse_mode="HTML",
                    reply_markup=reply_markup,
                    link_preview_options={"is_disabled": True},
                )
            elif chat_id is not None and msg_id is not None:
                await self.tg.edit_message_text(
                    html_txt,
                    chat_id=chat_id,
                    message_id=msg_id,
                    parse_mode="HTML",
                    reply_markup=reply_markup,
                    link_preview_options={"is_disabled": True},
                )
        except TelegramAPIError as exc:
            if not exc.is_not_modified:
                log.debug("Callback message edit failed: %s", exc)

    async def handle_guest_message(self, msg: dict[str, Any]) -> None:
        """Bot API 10.0 Guest Mode: authorized caller only, isolated guest session, inline_message_id edit."""
        if not self.enable_guest_mode:
            return
        caller = msg.get("guest_bot_caller_user") or msg.get("from") or {}
        caller_id = caller.get("id")
        if caller_id not in self.allowed_users:
            log.warning("Ignored unauthorized guest_message from user_id=%s", caller_id)
            return

        qid = msg.get("guest_query_id")
        if not qid:
            return

        # Must answer immediately via answerGuestQuery (guest bots get PEER_ID_INVALID on sendMessage)
        sent_guest = await self.tg.answer_guest_query(
            str(qid),
            {
                "type": "article",
                "id": "1",
                "title": "Antigravity",
                "input_message_content": {"message_text": "⏳ Thinking…"},
            },
        )
        inline_msg_id = sent_guest.get("inline_message_id")
        if not inline_msg_id:
            return

        caller_chat_id = int(
            (msg.get("guest_bot_caller_chat") or msg.get("chat") or {}).get("id") or caller_id
        )
        prompt_body = self._strip_bot_mentions(
            await self.extract_message_payload(msg, is_guest=True)
        )
        if not prompt_body:
            await self.tg.edit_message_text(
                "Please include a question when summoning me.",
                inline_message_id=inline_msg_id,
            )
            return

        envelope = self.build_prompt_envelope(
            chat_type="group",
            sender_name=str(caller.get("first_name") or caller.get("username") or caller_id),
            sender_id=int(caller_id),
            is_guest=True,
        )
        sess = self.get_session(caller_chat_id, 0, prefix="guest")
        await self._enforce_live_session_cap(sess.session_key)
        try:
            turn = await sess.ask(f"{envelope}\n{prompt_body}")
            reply_text = strip_outbound_media_tags(turn.text or "") or "Done."
            html_reply = markdown_to_telegram_html(reply_text)
            if utf16_len(html_reply) > TELEGRAM_TEXT_MAX_LEN:
                html_reply = markdown_to_telegram_html(
                    split_markdown_chunks(reply_text, limit=3800)[0]
                )
            try:
                await self.tg.edit_message_text(
                    html_reply,
                    inline_message_id=inline_msg_id,
                    parse_mode="HTML",
                    link_preview_options={"is_disabled": True},
                )
            except TelegramAPIError as exc:
                if exc.is_bad_request:
                    await self.tg.edit_message_text(
                        truncate_utf16(sanitize_file_links(reply_text), TELEGRAM_TEXT_MAX_LEN),
                        inline_message_id=inline_msg_id,
                        link_preview_options={"is_disabled": True},
                    )
                elif not exc.is_not_modified:
                    raise
        except Exception as exc:
            log.warning("Guest request failed: %s", exc)
            await self.tg.edit_message_text(
                "Guest request could not be completed. Please try again shortly.",
                inline_message_id=inline_msg_id,
            )

    async def handle_inline_query(self, iq: dict[str, Any]) -> None:
        if not self.enable_inline_mode:
            return
        user_id = (iq.get("from") or {}).get("id")
        iq_id = str(iq.get("id") or "")
        if user_id not in self.allowed_users:
            await self.tg.answer_inline_query(iq_id, [], cache_time=0, is_personal=True)
            return
        query = (iq.get("query") or "").strip()
        if not query:
            await self.tg.answer_inline_query(iq_id, [], cache_time=0, is_personal=True)
            return
        tok = secrets.token_hex(8)
        self._inline_queries[tok] = query
        while len(self._inline_queries) > 100:
            self._inline_queries.popitem(last=False)

        result = {
            "type": "article",
            "id": tok,
            "title": f"Ask Antigravity: {query[:60]}",
            "description": "Tap to post placeholder and generate answer",
            "input_message_content": {
                "message_text": f"Query: {query[:500]}\n\nTap below to generate answer.",
            },
            "reply_markup": {
                "inline_keyboard": [
                    [{"text": "Generate Answer", "callback_data": f"inl:{tok}", "style": "primary"}]
                ]
            },
        }
        await self.tg.answer_inline_query(iq_id, [result], cache_time=0, is_personal=True)

    async def _resolve_inline_answer(self, inline_msg_id: str, query_text: str, user_id: int) -> None:
        await self.tg.edit_message_text("⏳ Thinking…", inline_message_id=inline_msg_id)
        envelope = self.build_prompt_envelope(
            chat_type="group",
            sender_name=str(user_id),
            sender_id=user_id,
            is_guest=True,
        )
        cmd = self._build_agy_cmd(
            model=self.default_model or MODEL_PRESETS["fast"],
            effort="",
            one_shot_prompt=f"{envelope}\n{query_text}",
            output_format="json",
        )
        proc: asyncio.subprocess.Process | None = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=self.workdir,
                env=_agy_subprocess_env(strip_supervisor=True),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=120.0)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                raise RuntimeError("timed out after 120s")
            stdout = stdout_b.decode("utf-8", errors="replace").strip()
            if proc.returncode != 0:
                raise RuntimeError(stderr_b.decode("utf-8", errors="replace")[:200] or "failed")
            data = json.loads(stdout)
            reply = (data.get("response") or "").strip() or "Done."
            html_reply = markdown_to_telegram_html(split_markdown_chunks(reply, limit=3800)[0])
            await self.tg.edit_message_text(
                html_reply,
                inline_message_id=inline_msg_id,
                parse_mode="HTML",
                link_preview_options={"is_disabled": True},
            )
        except Exception as exc:
            log.warning("Inline query failed: %s", exc)
            if proc is not None and proc.returncode is None:
                proc.kill()
                await proc.wait()
            await self.tg.edit_message_text(
                "Inline query could not be completed. Please try again shortly.",
                inline_message_id=inline_msg_id,
            )

    def handle_business_connection(self, bc: dict[str, Any]) -> None:
        if not self.enable_business_mode:
            return
        user_id = (bc.get("user") or {}).get("id")
        if user_id not in self.allowed_users:
            return
        bc_id = bc.get("id")
        if bc_id:
            self._business_connections[str(bc_id)] = {
                "user_id": int(user_id),
                "is_enabled": bool(bc.get("is_enabled", True)),
                "rights": bc.get("rights") or {},
            }

    async def process_update(self, upd: dict[str, Any]) -> None:
        """Dispatch a single Telegram Update object."""
        if "stopped_message_generation" in upd:
            await self.handle_stopped_generation(upd["stopped_message_generation"])
            return
        if "callback_query" in upd:
            await self.handle_callback_query(upd["callback_query"])
            return
        if "guest_message" in upd:
            await self.handle_guest_message(upd["guest_message"])
            return
        if "inline_query" in upd:
            await self.handle_inline_query(upd["inline_query"])
            return
        if "business_connection" in upd:
            self.handle_business_connection(upd["business_connection"])
            return
        if "business_message" in upd:
            await self.handle_message(upd["business_message"], is_business=True)
            return
        if "message" in upd:
            await self.handle_message(upd["message"], is_business=False)
            return

    async def run(self) -> None:
        log.info(
            "Starting Antigravity Telegram Bridge v2.3.0 (allowed_users=%s, workdir=%s, mode=%s, streaming=%s, rich=%s, group_mode=%s, wake_words=%s, wake_max_typos=%d, voice_stt=%s, vault=%s, cdp=%s, agy_user=%s)",
            sorted(self.allowed_users),
            self.workdir,
            self.agy_mode,
            self.streaming_mode,
            self.rich_messages,
            self.group_mode,
            self.group_wake_words,
            self.group_wake_word_max_typos,
            self.voice_stt.config.backend,
            "bws" if self.bws_client.configured else "off",
            "ready" if self.cdp_injector.configured else "off",
            os.environ.get("AGY_RUN_AS_USER", "").strip() if resolve_agy_ugid() else "inherit",
        )
        await self.bootstrap()

        offset: int | None = None
        pending_tasks: set[asyncio.Task[None]] = set()

        try:
            while not self._stop_event.is_set():
                poll_task = asyncio.create_task(
                    self.tg.get_updates(
                        offset=offset,
                        timeout=30,
                        allowed_updates=ALLOWED_UPDATES,
                    )
                )
                stop_task = asyncio.create_task(self._stop_event.wait())
                try:
                    done, pending = await asyncio.wait(
                        {poll_task, stop_task},
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if stop_task in done:
                        self.tg.abort_poll()
                        poll_task.cancel()
                        try:
                            await asyncio.wait_for(poll_task, timeout=1.5)
                        except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                            pass
                        break

                    stop_task.cancel()
                    try:
                        await stop_task
                    except asyncio.CancelledError:
                        pass

                    updates = poll_task.result()
                    for upd in updates:
                        offset = upd["update_id"] + 1
                        task = asyncio.create_task(self.process_update(upd))
                        pending_tasks.add(task)
                        task.add_done_callback(pending_tasks.discard)
                except TelegramAPIError as exc:
                    if self._stop_event.is_set():
                        break
                    if exc.is_rate_limit and exc.retry_after:
                        await self._sleep_or_stop(min(exc.retry_after + 0.5, 30.0))
                    else:
                        log.warning("Telegram error polling updates: %s (retrying in 5s)", exc)
                        await self._sleep_or_stop(5.0)
                except OSError as exc:
                    if self._stop_event.is_set():
                        break
                    log.warning("Network error polling Telegram: %s (retrying in 5s)", exc)
                    await self._sleep_or_stop(5.0)
                except Exception as exc:
                    if self._stop_event.is_set():
                        break
                    log.exception("Unexpected error in polling loop: %s (retrying in 5s)", exc)
                    await self._sleep_or_stop(5.0)
        finally:
            await self.shutdown(pending_tasks)

    async def _sleep_or_stop(self, seconds: float) -> None:
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=seconds)
        except asyncio.TimeoutError:
            pass

    async def shutdown(self, pending_tasks: set[asyncio.Task[None]] | None = None) -> None:
        if self._idle_task is not None and not self._idle_task.done():
            self._idle_task.cancel()
        if self._identity_task is not None and not self._identity_task.done():
            self._identity_task.cancel()
        for t in list(self._media_group_timers.values()):
            t.cancel()
        if pending_tasks:
            for t in list(pending_tasks):
                t.cancel()
            await asyncio.gather(*pending_tasks, return_exceptions=True)
        for sess in list(self.sessions.values()):
            await sess.close(force=True, keep_conversation_id=True)
        if self.vault_ingress is not None:
            await self.vault_ingress.stop()
        await self.vault_broker.stop_socket_server()
        await self.memory.stop()
        self.tg.close()

    def request_stop(self) -> None:
        self._stop_event.set()
        self.tg.abort_poll()


def main() -> None:
    bot = BridgeBot()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, bot.request_stop)
        except NotImplementedError:
            pass
    try:
        loop.run_until_complete(bot.run())
    finally:
        loop.close()


if __name__ == "__main__":
    main()
