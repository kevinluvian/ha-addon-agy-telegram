"""
Telegram Bot API 10.5 async HTTP client using Python 3.11+ stdlib ONLY.

Features:
- Persistent HTTP/1.1 keep-alive connection pool with TCP_NODELAY=1
  (dedicated long-poll connection for getUpdates + reusable pool for API calls)
- Transparent single reconnect on stale keep-alive socket disconnects
- Structured TelegramAPIError parsing error_code, description, and retry_after
- Automatic async 429 Too Many Requests backoff
- Stdlib multipart/form-data upload helper (sendPhoto / sendDocument)
- Full Bot API 10.5 AI-Agent method coverage + universal formatted fallback chain
"""

from __future__ import annotations

import asyncio
import http.client
import json
import logging
import mimetypes
import os
import queue
import socket
import ssl
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any

try:
    from .tg_format import (
        TELEGRAM_RICH_MAX_LEN,
        TELEGRAM_TEXT_MAX_LEN,
        markdown_to_telegram_html,
        needs_rich_message,
        sanitize_file_links,
        sanitize_rich_markdown,
        split_markdown_chunks,
        truncate_utf16,
        utf16_len,
    )
except ImportError:
    from tg_format import (  # type: ignore[no-redef]
        TELEGRAM_RICH_MAX_LEN,
        TELEGRAM_TEXT_MAX_LEN,
        markdown_to_telegram_html,
        needs_rich_message,
        sanitize_file_links,
        sanitize_rich_markdown,
        split_markdown_chunks,
        truncate_utf16,
        utf16_len,
    )

log = logging.getLogger("agy-telegram-bridge")

_RECONNECTABLE_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    http.client.CannotSendRequest,
    http.client.ResponseNotReady,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
)


class TelegramAPIError(RuntimeError):
    """Structured error returned by the Telegram Bot API."""

    def __init__(
        self,
        method: str,
        error_code: int | None,
        description: str,
        retry_after: float | None = None,
    ) -> None:
        self.method = method
        self.error_code = error_code
        self.description = description
        self.retry_after = retry_after
        msg = f"Telegram API error on {method} (code={error_code}): {description}"
        if retry_after is not None:
            msg += f" [retry_after={retry_after}s]"
        super().__init__(msg)

    @property
    def is_rate_limit(self) -> bool:
        return self.error_code == 429

    @property
    def is_bad_request(self) -> bool:
        return self.error_code == 400

    @property
    def is_forbidden(self) -> bool:
        return self.error_code == 403

    @property
    def is_not_modified(self) -> bool:
        return self.error_code == 400 and "message is not modified" in self.description.lower()


class _NoDelayHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that enables TCP_NODELAY immediately on connect."""

    def connect(self) -> None:
        super().connect()
        if self.sock is not None:
            try:
                self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass


def _strip_none(payload: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in payload.items() if v is not None}


_FALLBACK_MIME_TYPES: dict[str, str] = {
    ".html": "text/html",
    ".htm": "text/html",
    ".mp4": "video/mp4",
    ".m4v": "video/mp4",
    ".webm": "video/webm",
    ".ogg": "audio/ogg",
    ".oga": "audio/ogg",
    ".opus": "audio/ogg",
    ".webp": "image/webp",
    ".m4a": "audio/mp4",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".svg": "image/svg+xml",
    ".pdf": "application/pdf",
}

_MULTIPART_CHUNK_BYTES = 65536


def _guess_mime_type(filename: str) -> str:
    """Guess MIME type with explicit fallbacks for minimal Linux containers."""
    ext = Path(filename or "").suffix.lower()
    if ext in _FALLBACK_MIME_TYPES:
        return _FALLBACK_MIME_TYPES[ext]
    ctype, _ = mimetypes.guess_type(filename or "")
    return ctype or "application/octet-stream"


def _sanitize_multipart_filename(filename: str) -> str:
    return (
        (filename or "file.bin")
        .replace("\\", "_")
        .replace('"', "_")
        .replace("\r", "")
        .replace("\n", "")
    )


class _MultipartStream:
    """
    File-like RFC 7578 multipart/form-data reader with exact precomputed Content-Length.
    Streams on-disk `Path` entries in 64 KiB chunks so large uploads never allocate
    2-3x file size in RAM.
    """

    def __init__(
        self,
        fields: dict[str, Any],
        files: dict[str, tuple[str, bytes | Path, str]],
        *,
        boundary: str | None = None,
    ) -> None:
        self.boundary = boundary or f"----AgyTelegramBridge{uuid.uuid4().hex}"
        self.content_type = f"multipart/form-data; boundary={self.boundary}"
        self._segments: list[bytes | tuple[Path, int]] = []
        total = 0

        for name, value in fields.items():
            if value is None:
                continue
            if isinstance(value, bool):
                str_val = "true" if value else "false"
            elif isinstance(value, (dict, list)):
                str_val = json.dumps(value, ensure_ascii=False)
            else:
                str_val = str(value)
            part = (
                f"--{self.boundary}\r\n"
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                f"{str_val}\r\n"
            ).encode("utf-8")
            self._segments.append(part)
            total += len(part)

        for field_name, (filename, data_or_path, content_type) in files.items():
            safe_name = _sanitize_multipart_filename(filename)
            head = (
                f"--{self.boundary}\r\n"
                f'Content-Disposition: form-data; name="{field_name}"; filename="{safe_name}"\r\n'
                f"Content-Type: {content_type}\r\n\r\n"
            ).encode("utf-8")
            self._segments.append(head)
            total += len(head)
            if isinstance(data_or_path, Path):
                fsize = data_or_path.stat().st_size
                self._segments.append((data_or_path, fsize))
                total += fsize
            else:
                self._segments.append(data_or_path)
                total += len(data_or_path)
            self._segments.append(b"\r\n")
            total += 2

        trailer = f"--{self.boundary}--\r\n".encode("utf-8")
        self._segments.append(trailer)
        total += len(trailer)

        self.content_length = total
        self._seg_idx = 0
        self._bytes_offset = 0
        self._fh: Any = None
        self._file_remaining = 0

    def reset(self) -> None:
        self.close()
        self._seg_idx = 0
        self._bytes_offset = 0
        self._file_remaining = 0

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None

    def read(self, amt: int = _MULTIPART_CHUNK_BYTES) -> bytes:
        if amt is None or amt < 0:
            chunks: list[bytes] = []
            while True:
                c = self.read(_MULTIPART_CHUNK_BYTES)
                if not c:
                    break
                chunks.append(c)
            return b"".join(chunks)
        if amt == 0:
            return b""

        while self._seg_idx < len(self._segments):
            seg = self._segments[self._seg_idx]
            if isinstance(seg, bytes):
                rem = len(seg) - self._bytes_offset
                if rem <= 0:
                    self._seg_idx += 1
                    self._bytes_offset = 0
                    continue
                take = min(amt, rem)
                chunk = seg[self._bytes_offset : self._bytes_offset + take]
                self._bytes_offset += take
                if self._bytes_offset >= len(seg):
                    self._seg_idx += 1
                    self._bytes_offset = 0
                return chunk
            path, expected_size = seg
            if self._fh is None:
                self._fh = path.open("rb")
                self._file_remaining = expected_size
            if self._file_remaining <= 0:
                self.close()
                self._seg_idx += 1
                continue
            chunk = self._fh.read(min(amt, self._file_remaining))
            if not chunk:
                self.close()
                raise OSError(f"File {path.name} truncated during multipart upload")
            self._file_remaining -= len(chunk)
            if self._file_remaining <= 0:
                self.close()
                self._seg_idx += 1
            return chunk
        return b""


def _build_multipart_body(
    fields: dict[str, Any],
    files: dict[str, tuple[str, bytes | Path, str]],
) -> tuple[bytes, str]:
    """Build an RFC 7578 multipart/form-data payload as bytes using stdlib only."""
    stream = _MultipartStream(fields, files)
    try:
        return stream.read(-1), stream.content_type
    finally:
        stream.close()


def _prepare_file_input(
    file_input: Path | str | tuple[str, bytes, str],
    default_name: str,
) -> tuple[str, bytes | Path, str]:
    """Prepare a file input for streaming multipart upload without reading disk files into RAM."""
    if isinstance(file_input, tuple):
        filename, data, content_type = file_input
        name = filename or default_name
        return (name, data, content_type or _guess_mime_type(name))
    p = Path(file_input)
    name = p.name or default_name
    return (name, p, _guess_mime_type(name))


def _load_file_input(
    file_input: Path | str | tuple[str, bytes, str],
    default_name: str,
) -> tuple[str, bytes, str]:
    if isinstance(file_input, tuple):
        filename, data, content_type = file_input
        name = filename or default_name
        return (name, data, content_type or _guess_mime_type(name))
    p = Path(file_input)
    name = p.name or default_name
    return (name, p.read_bytes(), _guess_mime_type(name))


def _compute_upload_timeout(
    files: dict[str, tuple[str, bytes | Path, str]],
    explicit_timeout: float | None = None,
) -> float:
    """Scale multipart upload timeout dynamically with total payload size (60s..300s)."""
    if explicit_timeout is not None:
        return max(10.0, float(explicit_timeout))
    total_bytes = 0
    for _fn, payload, _ct in files.values():
        if isinstance(payload, Path):
            try:
                total_bytes += payload.stat().st_size
            except OSError:
                pass
        else:
            total_bytes += len(payload)
    size_mb = total_bytes / (1024.0 * 1024.0)
    return max(60.0, min(300.0, 60.0 + size_mb * 4.0))


_NON_IDEMPOTENT_METHODS: frozenset[str] = frozenset(
    {
        "sendMessage",
        "sendRichMessage",
        "sendDocument",
        "sendPhoto",
        "sendAudio",
        "sendVoice",
        "sendVideo",
        "createForumTopic",
        "answerGuestQuery",
    }
)


def _split_plain_chunks(text: str, limit: int = TELEGRAM_TEXT_MAX_LEN) -> list[str]:
    text = text.strip()
    if not text:
        return ["(empty response)"]
    chunks: list[str] = []
    while utf16_len(text) > limit:
        prefix = truncate_utf16(text, limit)
        cut = prefix.rfind("\n")
        if cut < len(prefix) // 2:
            cut = prefix.rfind(" ")
        if cut < len(prefix) // 2:
            cut = len(prefix)
        if cut <= 0:
            cut = max(1, len(prefix))
        chunks.append(text[:cut].rstrip())
        text = text[cut:].lstrip()
    if text:
        chunks.append(text)
    return chunks


class TelegramAPI:
    """
    Stdlib-only async Telegram Bot API 10.5 client with HTTP/1.1 keep-alive pooling.
    """

    def __init__(
        self,
        token: str,
        *,
        host: str = "api.telegram.org",
        port: int = 443,
        pool_size: int = 4,
        max_retry_after: float = 30.0,
    ) -> None:
        self._token = token.strip()
        self.host = host
        self.port = port
        self.pool_size = max(1, pool_size)
        self.max_retry_after = max_retry_after
        self._ssl_context = ssl.create_default_context()

        # Reusable LIFO keep-alive pool for outbound API calls
        self._pool: queue.LifoQueue[http.client.HTTPSConnection] = queue.LifoQueue(
            maxsize=self.pool_size
        )
        # Dedicated connection + lock for long-polling getUpdates
        self._poll_lock = threading.Lock()
        self._poll_conn: http.client.HTTPSConnection | None = None
        self._active_poll_conn: http.client.HTTPSConnection | None = None
        self._poll_aborted = False
        self._closed = False

    def _redact(self, text: str) -> str:
        if self._token and self._token in text:
            return text.replace(self._token, "[REDACTED]")
        return text

    def _create_connection(self, timeout: float) -> http.client.HTTPSConnection:
        return _NoDelayHTTPSConnection(
            self.host,
            self.port,
            timeout=timeout,
            context=self._ssl_context,
            blocksize=_MULTIPART_CHUNK_BYTES,
        )

    def _acquire_conn_ex(self, timeout: float) -> tuple[http.client.HTTPSConnection, bool]:
        try:
            conn = self._pool.get_nowait()
            conn.timeout = timeout
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    self._safe_close(conn)
                    return self._create_connection(timeout), False
            return conn, True
        except queue.Empty:
            return self._create_connection(timeout), False

    def _acquire_conn(self, timeout: float) -> http.client.HTTPSConnection:
        conn, _ = self._acquire_conn_ex(timeout)
        return conn

    def _release_conn(self, conn: http.client.HTTPSConnection, *, keep: bool = True) -> None:
        if not keep or self._closed:
            self._safe_close(conn)
            return
        try:
            self._pool.put_nowait(conn)
        except queue.Full:
            self._safe_close(conn)

    @staticmethod
    def _safe_close(conn: http.client.HTTPSConnection | None) -> None:
        if conn is None:
            return
        try:
            conn.close()
        except Exception:
            pass

    def abort_poll(self) -> None:
        """
        Immediately interrupt an in-flight long-polling `getUpdates` call so
        SIGTERM shutdown completes in <1s instead of waiting up to 30s.
        Safe to call from signal handler or another thread without acquiring _poll_lock.
        """
        self._poll_aborted = True
        conn = self._active_poll_conn or self._poll_conn
        if conn is None:
            return
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        self._safe_close(conn)

    def close(self) -> None:
        """Close all pooled keep-alive HTTPS connections."""
        self._closed = True
        self.abort_poll()
        with self._poll_lock:
            self._safe_close(self._poll_conn)
            self._poll_conn = None
            self._active_poll_conn = None
        while True:
            try:
                conn = self._pool.get_nowait()
                self._safe_close(conn)
            except queue.Empty:
                break

    def _parse_api_response(
        self,
        method: str,
        status: int,
        raw_body: bytes,
    ) -> dict[str, Any]:
        text = raw_body.decode("utf-8", errors="replace")
        try:
            body = json.loads(text)
        except json.JSONDecodeError as exc:
            raise TelegramAPIError(
                method=method,
                error_code=status,
                description=f"Non-JSON response (HTTP {status}): {self._redact(text[:300])}",
            ) from exc

        if not isinstance(body, dict):
            raise TelegramAPIError(
                method=method,
                error_code=status,
                description=f"Unexpected response type: {type(body).__name__}",
            )

        if not body.get("ok"):
            err_code = body.get("error_code")
            if err_code is None:
                err_code = status
            desc = self._redact(str(body.get("description") or f"HTTP {status}"))
            params = body.get("parameters") or {}
            retry_after = params.get("retry_after")
            if retry_after is not None:
                try:
                    retry_after = float(retry_after)
                except (TypeError, ValueError):
                    retry_after = None
            raise TelegramAPIError(
                method=method,
                error_code=err_code,
                description=desc,
                retry_after=retry_after,
            )

        return body

    def _execute_on_conn(
        self,
        conn: http.client.HTTPSConnection,
        http_method: str,
        path: str,
        body: bytes | _MultipartStream | None,
        headers: dict[str, str],
    ) -> tuple[int, bytes, bool]:
        conn.request(http_method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn_hdr = (resp.getheader("Connection") or "").lower()
        keep_alive = resp.version == 11 and "close" not in conn_hdr
        return resp.status, raw, keep_alive

    def _request_sync(
        self,
        method: str,
        *,
        body: bytes | _MultipartStream | None,
        headers: dict[str, str],
        http_method: str = "POST",
        timeout: float = 40.0,
        use_poll_conn: bool = False,
    ) -> dict[str, Any]:
        path = f"/bot{self._token}/{method}"
        req_headers = {"Connection": "keep-alive", **headers}

        if use_poll_conn:
            status: int = 0
            raw: bytes = b""
            with self._poll_lock:
                for attempt in range(2):
                    if self._closed or self._poll_aborted:
                        raise ConnectionAbortedError("TelegramAPI poll aborted")
                    if attempt > 0 and hasattr(body, "reset"):
                        body.reset()  # type: ignore[union-attr]
                    if self._poll_conn is None:
                        self._poll_conn = self._create_connection(timeout)
                    else:
                        self._poll_conn.timeout = timeout
                        if self._poll_conn.sock is not None:
                            try:
                                self._poll_conn.sock.settimeout(timeout)
                            except OSError:
                                self._safe_close(self._poll_conn)
                                self._poll_conn = self._create_connection(timeout)
                    self._active_poll_conn = self._poll_conn
                    try:
                        status, raw, keep_alive = self._execute_on_conn(
                            self._poll_conn, http_method, path, body, req_headers
                        )
                        if not keep_alive:
                            self._safe_close(self._poll_conn)
                            self._poll_conn = None
                        break
                    except _RECONNECTABLE_ERRORS:
                        self._safe_close(self._poll_conn)
                        self._poll_conn = None
                        if attempt == 1 or self._closed or self._poll_aborted:
                            raise
                    except Exception:
                        self._safe_close(self._poll_conn)
                        self._poll_conn = None
                        raise
                    finally:
                        self._active_poll_conn = None
            return self._parse_api_response(method, status, raw)

        # Pooled connection path with single transparent reconnect on stale keep-alive socket.
        # For non-idempotent send methods, only retry stale pooled sockets (or pre-send
        # CannotSendRequest) to avoid duplicating messages after a fresh connection fails mid-flight.
        non_idempotent = method in _NON_IDEMPOTENT_METHODS
        for attempt in range(2):
            if attempt > 0 and hasattr(body, "reset"):
                body.reset()  # type: ignore[union-attr]
            conn, reused = self._acquire_conn_ex(timeout)
            released = False
            try:
                status, raw, keep_alive = self._execute_on_conn(
                    conn, http_method, path, body, req_headers
                )
                self._release_conn(conn, keep=keep_alive)
                released = True
            except _RECONNECTABLE_ERRORS as exc:
                if not released:
                    self._safe_close(conn)
                can_retry = (attempt == 0) and (
                    not non_idempotent
                    or reused
                    or isinstance(exc, http.client.CannotSendRequest)
                )
                if not can_retry:
                    raise
                continue
            except Exception:
                if not released:
                    self._safe_close(conn)
                raise
            return self._parse_api_response(method, status, raw)

        raise RuntimeError(f"Unreachable retry state on {method}")  # pragma: no cover

    def _call_sync(
        self,
        method: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 40.0,
        *,
        use_poll_conn: bool = False,
    ) -> dict[str, Any]:
        cleaned = _strip_none(payload or {})
        data = json.dumps(cleaned, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(data)),
        }
        return self._request_sync(
            method,
            body=data,
            headers=headers,
            http_method="POST",
            timeout=timeout,
            use_poll_conn=use_poll_conn,
        )

    def _call_multipart_sync(
        self,
        method: str,
        fields: dict[str, Any],
        files: dict[str, tuple[str, bytes | Path, str]],
        timeout: float | None = None,
    ) -> dict[str, Any]:
        eff_timeout = _compute_upload_timeout(files, timeout)
        stream = _MultipartStream(fields, files)
        headers = {
            "Content-Type": stream.content_type,
            "Content-Length": str(stream.content_length),
        }
        try:
            return self._request_sync(
                method,
                body=stream,
                headers=headers,
                http_method="POST",
                timeout=eff_timeout,
                use_poll_conn=False,
            )
        finally:
            stream.close()

    async def call(
        self,
        method: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 40.0,
        *,
        retry_on_429: bool = True,
        max_429_retries: int = 2,
        use_poll_conn: bool = False,
    ) -> dict[str, Any]:
        """Execute a Telegram Bot API JSON method with optional async 429 retry."""
        attempt = 0
        while True:
            try:
                return await asyncio.to_thread(
                    self._call_sync,
                    method,
                    payload,
                    timeout,
                    use_poll_conn=use_poll_conn,
                )
            except TelegramAPIError as exc:
                if (
                    retry_on_429
                    and exc.is_rate_limit
                    and exc.retry_after is not None
                    and attempt < max_429_retries
                ):
                    wait_s = min(max(exc.retry_after, 0.1) + 0.2, self.max_retry_after)
                    log.warning(
                        "Telegram 429 on %s (attempt %d/%d): sleeping %.2fs",
                        method,
                        attempt + 1,
                        max_429_retries,
                        wait_s,
                    )
                    attempt += 1
                    await asyncio.sleep(wait_s)
                    continue
                raise

    async def call_multipart(
        self,
        method: str,
        fields: dict[str, Any],
        files: dict[str, tuple[str, bytes | Path, str]],
        timeout: float | None = None,
        *,
        retry_on_429: bool = True,
        max_429_retries: int = 2,
    ) -> dict[str, Any]:
        """Execute a Telegram Bot API multipart/form-data method with 429 retry."""
        eff_timeout = _compute_upload_timeout(files, timeout)
        attempt = 0
        while True:
            try:
                return await asyncio.to_thread(
                    self._call_multipart_sync,
                    method,
                    fields,
                    files,
                    eff_timeout,
                )
            except TelegramAPIError as exc:
                if (
                    retry_on_429
                    and exc.is_rate_limit
                    and exc.retry_after is not None
                    and attempt < max_429_retries
                ):
                    wait_s = min(max(exc.retry_after, 0.1) + 0.2, self.max_retry_after)
                    log.warning("Telegram 429 on %s: sleeping %.2fs", method, wait_s)
                    attempt += 1
                    await asyncio.sleep(wait_s)
                    continue
                raise

    # ------------------------------------------------------------------
    # Bot identity, settings, commands & updates (Bot API 10.5)
    # ------------------------------------------------------------------

    async def get_me(self) -> dict[str, Any]:
        """Returns BotFullInfo (Bot API 10.5)."""
        res = await self.call("getMe", {}, timeout=15.0)
        return res["result"]

    async def set_my_settings(
        self,
        *,
        supports_inline_queries: bool | None = None,
        inline_query_placeholder: str | None = None,
        needs_inline_query_location: bool | None = None,
        inline_feedback_share_denominator: int | None = None,
        can_join_groups: bool | None = None,
        can_read_all_group_messages: bool | None = None,
        can_connect_to_business: bool | None = None,
        can_manage_bots: bool | None = None,
        supports_guest_queries: bool | None = None,
        supports_join_request_queries: bool | None = None,
        has_topics_enabled: bool | None = None,
        allows_users_to_create_topics: bool | None = None,
        has_topic_sidebar: bool | None = None,
        can_communicate_with_bots: bool | None = None,
        callback_query_mode: str | None = None,
    ) -> bool:
        """Bot API 10.5 setMySettings — omitted params remain unchanged."""
        payload = _strip_none(
            {
                "supports_inline_queries": supports_inline_queries,
                "inline_query_placeholder": inline_query_placeholder,
                "needs_inline_query_location": needs_inline_query_location,
                "inline_feedback_share_denominator": inline_feedback_share_denominator,
                "can_join_groups": can_join_groups,
                "can_read_all_group_messages": can_read_all_group_messages,
                "can_connect_to_business": can_connect_to_business,
                "can_manage_bots": can_manage_bots,
                "supports_guest_queries": supports_guest_queries,
                "supports_join_request_queries": supports_join_request_queries,
                "has_topics_enabled": has_topics_enabled,
                "allows_users_to_create_topics": allows_users_to_create_topics,
                "has_topic_sidebar": has_topic_sidebar,
                "can_communicate_with_bots": can_communicate_with_bots,
                "callback_query_mode": callback_query_mode,
            }
        )
        if not payload:
            return True
        res = await self.call("setMySettings", payload, timeout=15.0)
        return bool(res.get("result", True))

    async def set_my_commands(
        self,
        commands: list[dict[str, Any]],
        *,
        scope: dict[str, Any] | None = None,
        language_code: str | None = None,
    ) -> bool:
        payload = _strip_none(
            {
                "commands": commands,
                "scope": scope,
                "language_code": language_code,
            }
        )
        res = await self.call("setMyCommands", payload, timeout=15.0)
        return bool(res.get("result", True))

    async def set_chat_menu_button(
        self,
        menu_button: dict[str, Any],
        *,
        chat_id: int | None = None,
    ) -> bool:
        payload = _strip_none({"chat_id": chat_id, "menu_button": menu_button})
        res = await self.call("setChatMenuButton", payload, timeout=15.0)
        return bool(res.get("result", True))

    async def get_updates(
        self,
        offset: int | None = None,
        timeout: int = 30,
        *,
        allowed_updates: list[str] | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        payload = _strip_none(
            {
                "offset": offset,
                "timeout": timeout,
                "allowed_updates": allowed_updates,
                "limit": limit,
            }
        )
        res = await self.call(
            "getUpdates",
            payload,
            timeout=float(timeout) + 15.0,
            use_poll_conn=True,
        )
        return res.get("result", [])

    # ------------------------------------------------------------------
    # Presence & reactions
    # ------------------------------------------------------------------

    async def send_chat_action(
        self,
        chat_id: int | str,
        action: str = "typing",
        *,
        message_thread_id: int | None = None,
        business_connection_id: str | None = None,
    ) -> bool:
        payload = _strip_none(
            {
                "chat_id": chat_id,
                "action": action,
                "message_thread_id": message_thread_id,
                "business_connection_id": business_connection_id,
            }
        )
        try:
            res = await self.call(
                "sendChatAction", payload, timeout=10.0, retry_on_429=False
            )
            return bool(res.get("result", True))
        except Exception as exc:
            log.debug("sendChatAction failed: %s", exc)
            return False

    async def set_message_reaction(
        self,
        chat_id: int | str,
        message_id: int,
        reaction: list[dict[str, Any]] | None = None,
        *,
        is_big: bool = False,
    ) -> bool:
        """
        Set or clear (`reaction=[]`) the bot's reaction on a message.
        """
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "message_id": message_id,
            "reaction": [] if reaction is None else reaction,
        }
        if is_big:
            payload["is_big"] = True
        res = await self.call(
            "setMessageReaction", payload, timeout=10.0, retry_on_429=False
        )
        return bool(res.get("result", True))

    # ------------------------------------------------------------------
    # Messages, rich messages & streaming drafts
    # ------------------------------------------------------------------

    async def send_message(
        self,
        chat_id: int | str | None,
        text: str,
        *,
        parse_mode: str | None = None,
        entities: list[dict[str, Any]] | None = None,
        message_thread_id: int | None = None,
        business_connection_id: str | None = None,
        reply_parameters: dict[str, Any] | None = None,
        reply_markup: dict[str, Any] | None = None,
        link_preview_options: dict[str, Any] | None = None,
        ephemeral_message_parameters: dict[str, Any] | None = None,
        disable_notification: bool | None = None,
        retry_on_429: bool = True,
    ) -> dict[str, Any]:
        payload = _strip_none(
            {
                "chat_id": chat_id,
                "text": text,
                "parse_mode": parse_mode,
                "entities": entities,
                "message_thread_id": message_thread_id,
                "business_connection_id": business_connection_id,
                "reply_parameters": reply_parameters,
                "reply_markup": reply_markup,
                "link_preview_options": link_preview_options,
                "ephemeral_message_parameters": ephemeral_message_parameters,
                "disable_notification": disable_notification,
            }
        )
        res = await self.call(
            "sendMessage", payload, timeout=20.0, retry_on_429=retry_on_429
        )
        return res["result"]

    async def edit_message_text(
        self,
        text: str | None = None,
        *,
        chat_id: int | str | None = None,
        message_id: int | None = None,
        inline_message_id: str | None = None,
        parse_mode: str | None = None,
        entities: list[dict[str, Any]] | None = None,
        rich_message: dict[str, Any] | None = None,
        reply_markup: dict[str, Any] | None = None,
        link_preview_options: dict[str, Any] | None = None,
        business_connection_id: str | None = None,
        retry_on_429: bool = True,
    ) -> dict[str, Any] | bool:
        payload = _strip_none(
            {
                "chat_id": chat_id,
                "message_id": message_id,
                "inline_message_id": inline_message_id,
                "text": text,
                "parse_mode": parse_mode,
                "entities": entities,
                "rich_message": rich_message,
                "reply_markup": reply_markup,
                "link_preview_options": link_preview_options,
                "business_connection_id": business_connection_id,
            }
        )
        res = await self.call(
            "editMessageText", payload, timeout=20.0, retry_on_429=retry_on_429
        )
        return res["result"]

    async def send_rich_message(
        self,
        chat_id: int | str | None,
        rich_message: dict[str, Any],
        *,
        message_thread_id: int | None = None,
        business_connection_id: str | None = None,
        reply_parameters: dict[str, Any] | None = None,
        reply_markup: dict[str, Any] | None = None,
        ephemeral_message_parameters: dict[str, Any] | None = None,
        disable_notification: bool | None = None,
    ) -> dict[str, Any]:
        """Bot API 10.1+ sendRichMessage (up to 32,768 UTF-8 chars)."""
        payload = _strip_none(
            {
                "chat_id": chat_id,
                "rich_message": rich_message,
                "message_thread_id": message_thread_id,
                "business_connection_id": business_connection_id,
                "reply_parameters": reply_parameters,
                "reply_markup": reply_markup,
                "ephemeral_message_parameters": ephemeral_message_parameters,
                "disable_notification": disable_notification,
            }
        )
        res = await self.call("sendRichMessage", payload, timeout=25.0)
        return res["result"]

    async def send_message_draft(
        self,
        chat_id: int,
        draft_id: int,
        text: str = "",
        *,
        message_thread_id: int | None = None,
        parse_mode: str | None = None,
        entities: list[dict[str, Any]] | None = None,
        can_stop: bool | None = None,
        keep_on_stop: bool | None = None,
    ) -> bool:
        """Bot API 9.3–10.5 sendMessageDraft (private chats only; empty text -> Thinking...)."""
        payload = _strip_none(
            {
                "chat_id": chat_id,
                "message_thread_id": message_thread_id,
                "draft_id": draft_id,
                "text": text,
                "parse_mode": parse_mode if text else None,
                "entities": entities if text else None,
                "can_stop": can_stop,
                "keep_on_stop": keep_on_stop,
            }
        )
        res = await self.call(
            "sendMessageDraft", payload, timeout=15.0, retry_on_429=False
        )
        return bool(res.get("result", True))

    async def send_rich_message_draft(
        self,
        chat_id: int,
        draft_id: int,
        rich_message: dict[str, Any],
        *,
        message_thread_id: int | None = None,
        can_stop: bool | None = None,
        keep_on_stop: bool | None = None,
    ) -> bool:
        """Bot API 10.1–10.5 sendRichMessageDraft (private chats only; supports <tg-thinking>)."""
        payload = _strip_none(
            {
                "chat_id": chat_id,
                "message_thread_id": message_thread_id,
                "draft_id": draft_id,
                "rich_message": rich_message,
                "can_stop": can_stop,
                "keep_on_stop": keep_on_stop,
            }
        )
        res = await self.call(
            "sendRichMessageDraft", payload, timeout=15.0, retry_on_429=False
        )
        return bool(res.get("result", True))

    async def send_formatted_text(
        self,
        chat_id: int | str | None,
        markdown_text: str,
        *,
        rich_mode: str = "auto",
        message_thread_id: int | None = None,
        business_connection_id: str | None = None,
        reply_parameters: dict[str, Any] | None = None,
        reply_markup: dict[str, Any] | None = None,
        link_preview_options: dict[str, Any] | None = None,
        ephemeral_message_parameters: dict[str, Any] | None = None,
        disable_notification: bool | None = None,
    ) -> list[dict[str, Any]]:
        """
        Universal fallback delivery pipeline:
          1. `sendRichMessage` (when rich_mode == "on", or "auto" + needs_rich_message)
          2. On HTTP 400 -> `sendMessage(parse_mode="HTML")` with tag-safe splitting
          3. On HTTP 400 -> plain `sendMessage` (never drops a reply due to markup)

        429 / network errors propagate (or are handled by `call()`) without switching
        format to avoid sending duplicate replies.
        """
        text = (markdown_text or "").strip() or "(empty response)"
        sent: list[dict[str, Any]] = []
        preview_opts = (
            link_preview_options
            if link_preview_options is not None
            else {"is_disabled": True}
        )

        mode = (rich_mode or "auto").strip().lower()
        use_rich = (mode == "on") or (mode == "auto" and needs_rich_message(text))

        fallback_md: str | None = None
        if use_rich:
            rich_md = sanitize_rich_markdown(text)
            if utf16_len(rich_md) <= TELEGRAM_RICH_MAX_LEN - 768:
                rich_chunks = [rich_md]
            else:
                rich_chunks = _split_plain_chunks(rich_md, limit=30000)

            for idx, rchunk in enumerate(rich_chunks):
                is_first = len(sent) == 0
                is_last = idx == len(rich_chunks) - 1
                try:
                    msg = await self.send_rich_message(
                        chat_id,
                        {"markdown": rchunk},
                        message_thread_id=message_thread_id,
                        business_connection_id=business_connection_id,
                        reply_parameters=reply_parameters if is_first else None,
                        reply_markup=reply_markup if is_last else None,
                        ephemeral_message_parameters=ephemeral_message_parameters,
                        disable_notification=disable_notification,
                    )
                    sent.append(msg)
                except TelegramAPIError as exc:
                    if exc.is_bad_request:
                        log.warning(
                            "sendRichMessage returned 400 (%s); falling back to HTML sendMessage",
                            exc.description,
                        )
                        # Fall back for this chunk and any remaining unsent chunks
                        fallback_md = "\n\n".join(rich_chunks[idx:]) if idx > 0 else text
                        break
                    raise
            else:
                return sent
        else:
            fallback_md = text

        assert fallback_md is not None
        md_chunks = split_markdown_chunks(fallback_md, limit=3800) or ["(empty response)"]

        for idx, chunk in enumerate(md_chunks):
            is_first = len(sent) == 0
            is_last = idx == len(md_chunks) - 1
            html_chunk = markdown_to_telegram_html(chunk)
            try:
                msg = await self.send_message(
                    chat_id,
                    html_chunk,
                    parse_mode="HTML",
                    message_thread_id=message_thread_id,
                    business_connection_id=business_connection_id,
                    reply_parameters=reply_parameters if is_first else None,
                    reply_markup=reply_markup if is_last else None,
                    link_preview_options=preview_opts,
                    ephemeral_message_parameters=ephemeral_message_parameters,
                    disable_notification=disable_notification,
                )
                sent.append(msg)
            except TelegramAPIError as exc:
                if exc.is_bad_request:
                    log.warning(
                        "sendMessage(HTML) returned 400 (%s); falling back to plain text",
                        exc.description,
                    )
                    plain_parts = _split_plain_chunks(
                        sanitize_file_links(chunk), limit=TELEGRAM_TEXT_MAX_LEN
                    )
                    for pidx, ptext in enumerate(plain_parts):
                        p_first = len(sent) == 0
                        p_last = is_last and (pidx == len(plain_parts) - 1)
                        msg = await self.send_message(
                            chat_id,
                            ptext,
                            message_thread_id=message_thread_id,
                            business_connection_id=business_connection_id,
                            reply_parameters=reply_parameters if p_first else None,
                            reply_markup=reply_markup if p_last else None,
                            link_preview_options=preview_opts,
                            ephemeral_message_parameters=ephemeral_message_parameters,
                            disable_notification=disable_notification,
                        )
                        sent.append(msg)
                else:
                    raise

        return sent

    # ------------------------------------------------------------------
    # Files & media
    # ------------------------------------------------------------------

    async def get_file(self, file_id: str) -> dict[str, Any]:
        res = await self.call("getFile", {"file_id": file_id}, timeout=20.0)
        return res["result"]

    def _download_file_sync(
        self,
        file_path: str,
        dest_path: Path,
        max_bytes: int,
        timeout: float,
    ) -> Path:
        clean_fp = file_path.lstrip("/")
        if not clean_fp or ".." in Path(clean_fp).parts:
            raise ValueError(f"Invalid Telegram file_path: {file_path!r}")

        dest_path.parent.mkdir(parents=True, exist_ok=True)
        url_path = f"/file/bot{self._token}/{clean_fp}"

        for attempt in range(2):
            conn = self._acquire_conn(timeout)
            released = False
            tmp_path: Path | None = None
            try:
                conn.request("GET", url_path, headers={"Connection": "keep-alive"})
                resp = conn.getresponse()
                if resp.status != 200:
                    err_body = resp.read(512).decode("utf-8", errors="replace")
                    # Close instead of pooling a partially-read error response
                    self._safe_close(conn)
                    released = True
                    raise TelegramAPIError(
                        method="downloadFile",
                        error_code=resp.status,
                        description=self._redact(err_body or f"HTTP {resp.status}"),
                    )

                content_len = resp.getheader("Content-Length")
                if content_len is not None:
                    try:
                        if int(content_len) > max_bytes:
                            self._safe_close(conn)
                            released = True
                            raise ValueError(
                                f"File size {content_len} exceeds limit ({max_bytes} bytes)"
                            )
                    except ValueError as exc:
                        if "exceeds limit" in str(exc):
                            raise

                fd, tmp_name = tempfile.mkstemp(dir=str(dest_path.parent), prefix=".tgdl_")
                tmp_path = Path(tmp_name)
                total = 0
                with os.fdopen(fd, "wb") as f:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            self._safe_close(conn)
                            released = True
                            raise ValueError(
                                f"Downloaded file exceeds limit ({max_bytes} bytes)"
                            )
                        f.write(chunk)

                conn_hdr = (resp.getheader("Connection") or "").lower()
                self._release_conn(conn, keep=(resp.version == 11 and "close" not in conn_hdr))
                released = True
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, dest_path)
                return dest_path
            except _RECONNECTABLE_ERRORS:
                if not released:
                    self._safe_close(conn)
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)
                if attempt == 1:
                    raise
            except Exception:
                if not released:
                    self._safe_close(conn)
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)
                raise

        raise RuntimeError("Unreachable download retry state")  # pragma: no cover

    async def download_file(
        self,
        file_path: str,
        dest_path: Path | str,
        *,
        max_bytes: int = 20 * 1024 * 1024,
        timeout: float = 60.0,
    ) -> Path:
        """Download a file from Telegram file storage atomically with size cap."""
        return await asyncio.to_thread(
            self._download_file_sync, file_path, Path(dest_path), max_bytes, timeout
        )

    async def send_document(
        self,
        chat_id: int | str | None,
        document: Path | str | tuple[str, bytes, str],
        *,
        caption: str | None = None,
        parse_mode: str | None = None,
        message_thread_id: int | None = None,
        business_connection_id: str | None = None,
        reply_parameters: dict[str, Any] | None = None,
        reply_markup: dict[str, Any] | None = None,
        ephemeral_message_parameters: dict[str, Any] | None = None,
        disable_notification: bool | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        fields = _strip_none(
            {
                "chat_id": chat_id,
                "caption": caption,
                "parse_mode": parse_mode,
                "message_thread_id": message_thread_id,
                "business_connection_id": business_connection_id,
                "reply_parameters": reply_parameters,
                "reply_markup": reply_markup,
                "ephemeral_message_parameters": ephemeral_message_parameters,
                "disable_notification": disable_notification,
            }
        )
        file_part = _prepare_file_input(document, "document.bin")
        files = {"document": file_part}
        res = await self.call_multipart(
            "sendDocument", fields, files, timeout=_compute_upload_timeout(files, timeout)
        )
        return res["result"]

    async def send_photo(
        self,
        chat_id: int | str | None,
        photo: Path | str | tuple[str, bytes, str],
        *,
        caption: str | None = None,
        parse_mode: str | None = None,
        message_thread_id: int | None = None,
        business_connection_id: str | None = None,
        reply_parameters: dict[str, Any] | None = None,
        reply_markup: dict[str, Any] | None = None,
        ephemeral_message_parameters: dict[str, Any] | None = None,
        disable_notification: bool | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        fields = _strip_none(
            {
                "chat_id": chat_id,
                "caption": caption,
                "parse_mode": parse_mode,
                "message_thread_id": message_thread_id,
                "business_connection_id": business_connection_id,
                "reply_parameters": reply_parameters,
                "reply_markup": reply_markup,
                "ephemeral_message_parameters": ephemeral_message_parameters,
                "disable_notification": disable_notification,
            }
        )
        file_part = _prepare_file_input(photo, "photo.jpg")
        files = {"photo": file_part}
        res = await self.call_multipart(
            "sendPhoto", fields, files, timeout=_compute_upload_timeout(files, timeout)
        )
        return res["result"]

    async def send_audio(
        self,
        chat_id: int | str | None,
        audio: Path | str | tuple[str, bytes, str],
        *,
        caption: str | None = None,
        parse_mode: str | None = None,
        message_thread_id: int | None = None,
        business_connection_id: str | None = None,
        reply_parameters: dict[str, Any] | None = None,
        reply_markup: dict[str, Any] | None = None,
        ephemeral_message_parameters: dict[str, Any] | None = None,
        disable_notification: bool | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        fields = _strip_none(
            {
                "chat_id": chat_id,
                "caption": caption,
                "parse_mode": parse_mode,
                "message_thread_id": message_thread_id,
                "business_connection_id": business_connection_id,
                "reply_parameters": reply_parameters,
                "reply_markup": reply_markup,
                "ephemeral_message_parameters": ephemeral_message_parameters,
                "disable_notification": disable_notification,
            }
        )
        file_part = _prepare_file_input(audio, "audio.mp3")
        files = {"audio": file_part}
        res = await self.call_multipart(
            "sendAudio", fields, files, timeout=_compute_upload_timeout(files, timeout)
        )
        return res["result"]

    async def send_voice(
        self,
        chat_id: int | str | None,
        voice: Path | str | tuple[str, bytes, str],
        *,
        caption: str | None = None,
        parse_mode: str | None = None,
        message_thread_id: int | None = None,
        business_connection_id: str | None = None,
        reply_parameters: dict[str, Any] | None = None,
        reply_markup: dict[str, Any] | None = None,
        ephemeral_message_parameters: dict[str, Any] | None = None,
        disable_notification: bool | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        fields = _strip_none(
            {
                "chat_id": chat_id,
                "caption": caption,
                "parse_mode": parse_mode,
                "message_thread_id": message_thread_id,
                "business_connection_id": business_connection_id,
                "reply_parameters": reply_parameters,
                "reply_markup": reply_markup,
                "ephemeral_message_parameters": ephemeral_message_parameters,
                "disable_notification": disable_notification,
            }
        )
        file_part = _prepare_file_input(voice, "voice.ogg")
        files = {"voice": file_part}
        res = await self.call_multipart(
            "sendVoice", fields, files, timeout=_compute_upload_timeout(files, timeout)
        )
        return res["result"]

    async def send_video(
        self,
        chat_id: int | str | None,
        video: Path | str | tuple[str, bytes, str],
        *,
        caption: str | None = None,
        parse_mode: str | None = None,
        duration: int | None = None,
        width: int | None = None,
        height: int | None = None,
        supports_streaming: bool | None = None,
        thumbnail: Path | str | tuple[str, bytes, str] | None = None,
        message_thread_id: int | None = None,
        business_connection_id: str | None = None,
        reply_parameters: dict[str, Any] | None = None,
        reply_markup: dict[str, Any] | None = None,
        ephemeral_message_parameters: dict[str, Any] | None = None,
        disable_notification: bool | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        file_part = _prepare_file_input(video, "video.mp4")
        eff_streaming = supports_streaming
        if eff_streaming is None and (
            file_part[0].lower().endswith(".mp4") or file_part[2] == "video/mp4"
        ):
            eff_streaming = True

        fields = _strip_none(
            {
                "chat_id": chat_id,
                "caption": caption,
                "parse_mode": parse_mode,
                "duration": duration,
                "width": width,
                "height": height,
                "supports_streaming": eff_streaming,
                "message_thread_id": message_thread_id,
                "business_connection_id": business_connection_id,
                "reply_parameters": reply_parameters,
                "reply_markup": reply_markup,
                "ephemeral_message_parameters": ephemeral_message_parameters,
                "disable_notification": disable_notification,
            }
        )
        files: dict[str, tuple[str, bytes | Path, str]] = {"video": file_part}
        if thumbnail is not None:
            thumb_part = _prepare_file_input(thumbnail, "thumb.jpg")
            fields["thumbnail"] = "attach://thumb_file"
            files["thumb_file"] = thumb_part

        res = await self.call_multipart(
            "sendVideo", fields, files, timeout=_compute_upload_timeout(files, timeout)
        )
        return res["result"]

    # ------------------------------------------------------------------
    # Topics (private-chat topics + forum supergroups)
    # ------------------------------------------------------------------

    async def create_forum_topic(
        self,
        chat_id: int | str,
        name: str,
        *,
        icon_color: int | None = None,
        icon_custom_emoji_id: str | None = None,
    ) -> dict[str, Any]:
        payload = _strip_none(
            {
                "chat_id": chat_id,
                "name": name[:128],
                "icon_color": icon_color,
                "icon_custom_emoji_id": icon_custom_emoji_id,
            }
        )
        res = await self.call("createForumTopic", payload, timeout=15.0)
        return res["result"]

    async def edit_forum_topic(
        self,
        chat_id: int | str,
        message_thread_id: int,
        *,
        name: str | None = None,
        icon_custom_emoji_id: str | None = None,
    ) -> bool:
        payload = _strip_none(
            {
                "chat_id": chat_id,
                "message_thread_id": message_thread_id,
                "name": name[:128] if name is not None else None,
                "icon_custom_emoji_id": icon_custom_emoji_id,
            }
        )
        res = await self.call("editForumTopic", payload, timeout=15.0)
        return bool(res.get("result", True))

    async def delete_forum_topic(
        self,
        chat_id: int | str,
        message_thread_id: int,
    ) -> bool:
        res = await self.call(
            "deleteForumTopic",
            {"chat_id": chat_id, "message_thread_id": message_thread_id},
            timeout=15.0,
        )
        return bool(res.get("result", True))

    # ------------------------------------------------------------------
    # Interactive callbacks, guest mode, inline mode, business & stickers
    # ------------------------------------------------------------------

    async def answer_callback_query(
        self,
        callback_query_id: str,
        *,
        text: str | None = None,
        show_alert: bool = False,
        url: str | None = None,
        cache_time: int | None = None,
    ) -> bool:
        payload = _strip_none(
            {
                "callback_query_id": callback_query_id,
                "text": text[:200] if text is not None else None,
                "show_alert": show_alert if show_alert else None,
                "url": url,
                "cache_time": cache_time,
            }
        )
        res = await self.call("answerCallbackQuery", payload, timeout=10.0)
        return bool(res.get("result", True))

    async def answer_guest_query(
        self,
        guest_query_id: str,
        result: dict[str, Any],
    ) -> dict[str, Any]:
        """Bot API 10.0 answerGuestQuery -> returns SentGuestMessage (inline_message_id)."""
        res = await self.call(
            "answerGuestQuery",
            {"guest_query_id": guest_query_id, "result": result},
            timeout=15.0,
        )
        return res["result"]

    async def answer_inline_query(
        self,
        inline_query_id: str,
        results: list[dict[str, Any]],
        *,
        cache_time: int | None = None,
        is_personal: bool | None = None,
        next_offset: str | None = None,
        button: dict[str, Any] | None = None,
    ) -> bool:
        payload = _strip_none(
            {
                "inline_query_id": inline_query_id,
                "results": results,
                "cache_time": cache_time,
                "is_personal": is_personal,
                "next_offset": next_offset,
                "button": button,
            }
        )
        res = await self.call("answerInlineQuery", payload, timeout=15.0)
        return bool(res.get("result", True))

    async def get_business_connection(self, business_connection_id: str) -> dict[str, Any]:
        """Fetch BusinessConnection info on cache miss (e.g. after add-on restart)."""
        res = await self.call(
            "getBusinessConnection",
            {"business_connection_id": business_connection_id},
            timeout=15.0,
        )
        return res["result"]

    async def read_business_message(
        self,
        business_connection_id: str,
        chat_id: int,
        message_id: int,
    ) -> bool:
        res = await self.call(
            "readBusinessMessage",
            {
                "business_connection_id": business_connection_id,
                "chat_id": chat_id,
                "message_id": message_id,
            },
            timeout=10.0,
            retry_on_429=False,
        )
        return bool(res.get("result", True))

    async def get_sticker_set(self, name: str) -> dict[str, Any]:
        res = await self.call("getStickerSet", {"name": name}, timeout=15.0)
        return res["result"]
