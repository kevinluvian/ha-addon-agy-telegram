#!/usr/bin/env python3
"""
Local Voice / Audio / Video-Note Speech-to-Text (STT) for Antigravity Telegram Bridge.

Zero third-party dependencies (Python 3.11+ stdlib only).
100% generic & public-safe — contains no private domains, add-on slugs, or secrets.

Architecture:
- Hardened `ffmpeg` transcoding (non-root `agy`, stripped env, `-protocol_whitelist file,pipe`,
  bounded PCM stdout cap, hard duration limit, zero temporary WAV files on disk)
- Hybrid auto-cascade STT backends:
  1. Wyoming TCP client (pure stdlib `asyncio.open_connection`) — zero tokens, supports
     omitting `language` for multilingual Whisper auto-detection, survives HA Core restarts.
  2. Home Assistant Core REST STT client (`http://supervisor/core/api/stt/<engine>` via
     in-process stdlib `http.client` + `$SUPERVISOR_TOKEN`) — works with any HA STT provider
     (Wyoming faster-whisper, Nabu Casa Cloud, OpenAI, Google, Vosk, etc.) with automatic
     `stt.*` entity discovery (allowing `unknown` state on fresh boot) and capability-based
     language negotiation (`en` <-> `en-US`).
- Serialized via `asyncio.Semaphore(1)` to protect Raspberry Pi RAM/CPU.
"""

from __future__ import annotations

import asyncio
import http.client
import json
import logging
import os
import re
import socket
import ssl
import stat
import struct
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

try:
    from .memory_sync import agy_subprocess_user_kwargs
except ImportError:
    from memory_sync import agy_subprocess_user_kwargs  # type: ignore[no-redef]

log = logging.getLogger("agy-telegram-bridge.voice_stt")

DEFAULT_HA_CORE_API_URL = "http://supervisor/core/api"
DEFAULT_WYOMING_HOST = "core-whisper"
DEFAULT_WYOMING_PORT = 10300
DEFAULT_SAMPLE_RATE = 16000
DEFAULT_SAMPLE_WIDTH = 2  # 16-bit signed LE PCM
DEFAULT_CHANNELS = 1
DEFAULT_MAX_DURATION_SEC = 300
DEFAULT_MAX_PCM_BYTES = 10 * 1024 * 1024  # 10 MiB (~327s @ 16kHz 16-bit mono)
DEFAULT_FFMPEG_TIMEOUT_SEC = 20.0
DEFAULT_CONNECT_TIMEOUT_SEC = 3.0
DEFAULT_STT_TIMEOUT_SEC = 60.0

_WYOMING_CHUNK_BYTES = 8192
_WYOMING_MAX_HEADER_BYTES = 64 * 1024
_WYOMING_MAX_DATA_BYTES = 1024 * 1024
_WYOMING_MAX_PAYLOAD_BYTES = 4 * 1024 * 1024
_WYOMING_UNREACHABLE_TTL_SEC = 60.0
_HA_CACHE_TTL_SEC = 300.0

_BLANK_AUDIO_RE = re.compile(
    r"^(?:\s*(?:\[BLANK_AUDIO\]|\(blank audio\)|\[silence\]|\(silence\)"
    r"|\[music\]|\(music\)|<\|nospeech\|>)\s*)+$",
    re.IGNORECASE,
)

_TOKEN_REDACT_RE = re.compile(
    r"(?:\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
    r"|\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
    r"|\b0\.[0-9a-fA-F-]{36}\.[A-Za-z0-9+/=_-]{16,}:[A-Za-z0-9+/=_-]{16,}\b"
    r"|Bearer\s+[A-Za-z0-9._~+/=-]{8,})",
    re.IGNORECASE,
)

_NO_AUDIO_PATTERNS = (
    "does not contain any stream",
    "matches no streams",
    "no audio stream",
    "output file #0 does not contain any stream",
)


def _redact_error(text: str, extra_tokens: tuple[str, ...] = ()) -> str:
    """Remove bearer tokens, JWTs, and explicit secrets from error/log messages."""
    out = _TOKEN_REDACT_RE.sub("[REDACTED]", str(text or ""))
    for tok in extra_tokens:
        s = (tok or "").strip()
        if len(s) >= 6 and s in out:
            out = out.replace(s, "[REDACTED]")
    return out.strip()


def _parse_host_port(raw: str, default_port: int) -> tuple[str, int]:
    """Parse `host`, `host:port`, `[ipv6]:port`, or `wyoming://host:port`."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return ("", default_port)

    if "://" in cleaned:
        parsed = urllib.parse.urlsplit(cleaned)
        host = (parsed.hostname or "").strip()
        port = parsed.port or default_port
        return (host, port)

    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket != -1:
            host = cleaned[1:end_bracket].strip()
            rest = cleaned[end_bracket + 1 :].strip()
            if rest.startswith(":"):
                try:
                    p = int(rest[1:])
                    if 1 <= p <= 65535:
                        return (host, p)
                except ValueError:
                    pass
            return (host, default_port)

    if cleaned.count(":") == 1:
        host_part, port_part = cleaned.rsplit(":", 1)
        try:
            p = int(port_part.strip())
            if 1 <= p <= 65535 and host_part.strip():
                return (host_part.strip(), p)
        except ValueError:
            pass

    return (cleaned, default_port)


def normalize_transcript(text: str | None) -> str:
    """Clean leading/trailing whitespace and Whisper blank-audio placeholders."""
    cleaned = (text or "").strip()
    if not cleaned:
        return ""
    if _BLANK_AUDIO_RE.match(cleaned):
        return ""
    return cleaned


class TranscodeError(RuntimeError):
    """Raised when `ffmpeg` cannot decode audio to 16 kHz mono PCM."""

    def __init__(self, message: str, *, no_audio_stream: bool = False) -> None:
        super().__init__(message)
        self.no_audio_stream = no_audio_stream


class STTBackendError(RuntimeError):
    """Raised by an STT backend (Wyoming TCP or HA Core REST) on request failure."""

    def __init__(
        self,
        message: str,
        *,
        transient: bool = False,
        unreachable: bool = False,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.transient = transient
        self.unreachable = unreachable
        self.status_code = status_code


@dataclass(frozen=True)
class STTConfig:
    """Configuration for local/HA voice transcription."""

    backend: str = "auto"  # auto | ha_stt | wyoming | off
    ha_api_url: str = DEFAULT_HA_CORE_API_URL
    ha_token: str = ""
    ha_engine: str = ""
    wyoming_host: str = DEFAULT_WYOMING_HOST
    wyoming_port: int = DEFAULT_WYOMING_PORT
    wyoming_explicit: bool = False
    language: str = ""
    max_duration_sec: int = DEFAULT_MAX_DURATION_SEC
    max_pcm_bytes: int = DEFAULT_MAX_PCM_BYTES
    ffmpeg_timeout_sec: float = DEFAULT_FFMPEG_TIMEOUT_SEC
    connect_timeout_sec: float = DEFAULT_CONNECT_TIMEOUT_SEC
    stt_timeout_sec: float = DEFAULT_STT_TIMEOUT_SEC
    max_concurrency: int = 1
    ffmpeg_bin: str = "ffmpeg"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "STTConfig":
        src = os.environ if env is None else env

        raw_backend = (src.get("VOICE_STT_BACKEND") or "auto").strip().lower()
        if raw_backend in ("", "auto"):
            backend = "auto"
        elif raw_backend in ("ha_stt", "ha", "core", "rest"):
            backend = "ha_stt"
        elif raw_backend in ("wyoming", "whisper"):
            backend = "wyoming"
        elif raw_backend in ("off", "none", "disabled", "false", "0"):
            backend = "off"
        else:
            log.warning("Unknown VOICE_STT_BACKEND=%r; falling back to 'auto'", raw_backend)
            backend = "auto"

        ha_api_url = (
            src.get("HA_CORE_API_URL")
            or src.get("HA_API_URL")
            or DEFAULT_HA_CORE_API_URL
        ).strip().rstrip("/")
        ha_token = (src.get("SUPERVISOR_TOKEN") or src.get("HA_TOKEN") or "").strip()
        ha_engine = (src.get("VOICE_STT_ENGINE") or "").strip()
        language = (src.get("VOICE_STT_LANGUAGE") or "").strip()

        default_port = DEFAULT_WYOMING_PORT
        raw_port = (src.get("VOICE_STT_WYOMING_PORT") or "").strip()
        if raw_port:
            try:
                parsed_port = int(raw_port)
                if 1 <= parsed_port <= 65535:
                    default_port = parsed_port
            except ValueError:
                log.warning("Invalid VOICE_STT_WYOMING_PORT=%r; using %d", raw_port, default_port)

        raw_wyoming_host = (src.get("VOICE_STT_WYOMING_HOST") or "").strip()
        if raw_wyoming_host:
            wyoming_host, wyoming_port = _parse_host_port(raw_wyoming_host, default_port)
            wyoming_explicit = bool(wyoming_host)
            if not wyoming_host:
                wyoming_host = DEFAULT_WYOMING_HOST
        else:
            wyoming_host = DEFAULT_WYOMING_HOST
            wyoming_port = default_port
            wyoming_explicit = False

        ffmpeg_bin = (src.get("FFMPEG_BIN") or "ffmpeg").strip() or "ffmpeg"

        return cls(
            backend=backend,
            ha_api_url=ha_api_url,
            ha_token=ha_token,
            ha_engine=ha_engine,
            wyoming_host=wyoming_host,
            wyoming_port=wyoming_port,
            wyoming_explicit=wyoming_explicit,
            language=language,
            ffmpeg_bin=ffmpeg_bin,
        )


@dataclass(frozen=True)
class STTResult:
    """Outcome of a single file transcription attempt."""

    text: str = ""
    backend: str = "none"
    engine: str = ""
    language: str = ""
    elapsed_ms: float = 0.0
    truncated: bool = False
    error: str | None = None
    no_audio_stream: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None


def build_wav_bytes(
    pcm_bytes: bytes,
    *,
    sample_rate: int = DEFAULT_SAMPLE_RATE,
    sample_width: int = DEFAULT_SAMPLE_WIDTH,
    channels: int = DEFAULT_CHANNELS,
) -> bytes:
    """Wrap raw signed little-endian PCM bytes in an exact 44-byte RIFF/WAVE header."""
    if sample_rate <= 0:
        raise ValueError(f"Invalid sample_rate: {sample_rate}")
    if sample_width not in (1, 2, 4):
        raise ValueError(f"Invalid sample_width: {sample_width}")
    if channels not in (1, 2):
        raise ValueError(f"Invalid channels: {channels}")

    data_size = len(pcm_bytes)
    if data_size > 0xFFFFFFFF - 36:
        raise ValueError(f"PCM payload too large for standard WAV header: {data_size} bytes")

    byte_rate = sample_rate * channels * sample_width
    block_align = channels * sample_width
    bits_per_sample = sample_width * 8

    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        36 + data_size,
        b"WAVE",
        b"fmt ",
        16,  # PCM fmt chunk size
        1,  # AudioFormat = 1 (PCM)
        channels,
        sample_rate,
        byte_rate,
        block_align,
        bits_per_sample,
        b"data",
        data_size,
    )
    return header + pcm_bytes


def _stripped_ffmpeg_env() -> dict[str, str]:
    """Build a minimal environment for `ffmpeg` containing zero secrets or tokens."""
    return {
        "PATH": os.environ.get("PATH") or "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


async def transcode_to_pcm(
    input_path: Path | str,
    *,
    max_duration_sec: int = DEFAULT_MAX_DURATION_SEC,
    max_pcm_bytes: int = DEFAULT_MAX_PCM_BYTES,
    timeout_sec: float = DEFAULT_FFMPEG_TIMEOUT_SEC,
    ffmpeg_bin: str = "ffmpeg",
    drop_privileges: bool = True,
) -> tuple[bytes, bool]:
    """
    Transcode any Telegram voice/audio/video_note file into 16 kHz 16-bit mono PCM bytes.

    Security & resource controls:
    - Rejects symlinks and non-regular files via `os.lstat()`.
    - Uses `create_subprocess_exec` with absolute resolved `-i` path (no shell, no option injection).
    - Passes `-protocol_whitelist file,pipe` (blocks HLS/M3U8 SSRF to local services).
    - Runs with stripped environment (zero secrets) and drops to `agy` uid when `drop_privileges=True`.
    - Enforces hard duration limit (`-t`), bounded stdout (`max_pcm_bytes`), and wall timeout.
    """
    src = Path(input_path)
    try:
        st = os.lstat(src)
    except OSError as exc:
        raise TranscodeError(f"Audio file inaccessible: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise TranscodeError("Refusing to transcode symlink input")
    if not stat.S_ISREG(st.st_mode):
        raise TranscodeError("Audio input is not a regular file")
    if st.st_size <= 0:
        raise TranscodeError("Audio file is empty", no_audio_stream=True)

    abs_input = str(src.resolve())
    safe_max_sec = max(1, int(max_duration_sec))
    safe_max_bytes = max(3200, int(max_pcm_bytes))
    safe_timeout = max(1.0, float(timeout_sec))

    argv = [
        ffmpeg_bin,
        "-nostdin",
        "-hide_banner",
        "-loglevel",
        "error",
        "-protocol_whitelist",
        "file,pipe",
        "-i",
        abs_input,
        "-vn",
        "-sn",
        "-dn",
        "-ac",
        str(DEFAULT_CHANNELS),
        "-ar",
        str(DEFAULT_SAMPLE_RATE),
        "-c:a",
        "pcm_s16le",
        "-t",
        str(safe_max_sec),
        "-f",
        "s16le",
        "pipe:1",
    ]
    user_kw = agy_subprocess_user_kwargs() if drop_privileges else {}

    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=_stripped_ffmpeg_env(),
            **user_kw,
        )
    except FileNotFoundError as exc:
        raise TranscodeError(f"{ffmpeg_bin} is not installed") from exc
    except OSError as exc:
        raise TranscodeError(f"Failed to launch {ffmpeg_bin}: {exc}") from exc

    assert proc.stdout is not None and proc.stderr is not None
    pcm_buf = bytearray()
    err_buf = bytearray()
    byte_cap_hit = False

    async def _read_stdout() -> None:
        nonlocal byte_cap_hit
        while True:
            chunk = await proc.stdout.read(65536)
            if not chunk:
                break
            remaining = safe_max_bytes - len(pcm_buf)
            if len(chunk) > remaining:
                if remaining > 0:
                    pcm_buf.extend(chunk[:remaining])
                byte_cap_hit = True
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                break
            pcm_buf.extend(chunk)

    async def _read_stderr() -> None:
        while True:
            chunk = await proc.stderr.read(4096)
            if not chunk:
                break
            if len(err_buf) < 8192:
                err_buf.extend(chunk[: 8192 - len(err_buf)])

    async def _run_and_wait() -> int:
        await asyncio.gather(_read_stdout(), _read_stderr())
        return await proc.wait()

    try:
        rc = await asyncio.wait_for(_run_and_wait(), timeout=safe_timeout)
    except asyncio.TimeoutError as exc:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        try:
            await proc.wait()
        except Exception:
            pass
        raise TranscodeError(f"ffmpeg timed out after {safe_timeout:.0f}s") from exc
    except BaseException:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            try:
                await proc.wait()
            except Exception:
                pass
        raise

    # Ensure whole 16-bit PCM frames even if truncated at max_pcm_bytes
    if len(pcm_buf) % DEFAULT_SAMPLE_WIDTH != 0:
        del pcm_buf[-(len(pcm_buf) % DEFAULT_SAMPLE_WIDTH) :]

    if byte_cap_hit:
        if not pcm_buf:
            raise TranscodeError("Audio transcode produced no PCM data", no_audio_stream=True)
        return (bytes(pcm_buf), True)

    stderr_text = err_buf.decode("utf-8", errors="replace").strip()
    if rc != 0:
        low_err = stderr_text.lower()
        no_audio = any(pat in low_err for pat in _NO_AUDIO_PATTERNS)
        if no_audio:
            raise TranscodeError("Media file contains no audio track", no_audio_stream=True)
        detail = stderr_text.splitlines()[-1][:180] if stderr_text else f"exit code {rc}"
        raise TranscodeError(f"Audio decode failed: {detail}")

    if not pcm_buf:
        raise TranscodeError("No audio samples decoded", no_audio_stream=True)

    # Check if ffmpeg hit the -t duration cap (within 20ms of max_duration_sec)
    bytes_per_sec = DEFAULT_SAMPLE_RATE * DEFAULT_SAMPLE_WIDTH * DEFAULT_CHANNELS
    duration_cap_hit = len(pcm_buf) >= (safe_max_sec * bytes_per_sec - 640)
    return (bytes(pcm_buf), duration_cap_hit)


class WyomingSTTClient:
    """
    Pure Python stdlib asyncio client for the Wyoming ASR TCP protocol.

    Wire format (newline-delimited JSON header + optional data_length JSON + optional payload):
      1. `{"type": "transcribe", ...}\n` (omit `language` to honor Whisper's auto-detect)
      2. `{"type": "audio-start", "data": {"rate": 16000, "width": 2, "channels": 1}}\n`
      3. `{"type": "audio-chunk", "data": {...}, "payload_length": N}\n` + <N PCM bytes>
      4. `{"type": "audio-stop"}\n`
      5. Read events until `{"type": "transcript", "data": {"text": "..."}}`
    """

    def __init__(
        self,
        host: str = DEFAULT_WYOMING_HOST,
        port: int = DEFAULT_WYOMING_PORT,
        *,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SEC,
        read_timeout: float = DEFAULT_STT_TIMEOUT_SEC,
    ) -> None:
        self.host = host
        self.port = port
        self.connect_timeout = max(0.5, float(connect_timeout))
        self.read_timeout = max(1.0, float(read_timeout))

    @property
    def endpoint_label(self) -> str:
        return f"{self.host}:{self.port}"

    @staticmethod
    def _encode_event(
        event_type: str,
        data: dict[str, Any] | None = None,
        payload: bytes | None = None,
    ) -> bytes:
        header: dict[str, Any] = {"type": event_type}
        if data:
            header["data"] = data
        if payload:
            header["payload_length"] = len(payload)
        line = (json.dumps(header, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        if payload:
            return line + payload
        return line

    @staticmethod
    async def _read_event(
        reader: asyncio.StreamReader,
        deadline: float,
    ) -> tuple[str, dict[str, Any], bytes] | None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError("Wyoming read deadline exceeded")

        raw_line = await asyncio.wait_for(reader.readline(), timeout=remaining)
        if not raw_line:
            return None
        if len(raw_line) > _WYOMING_MAX_HEADER_BYTES:
            raise STTBackendError("Wyoming server sent oversized header line")

        try:
            header = json.loads(raw_line.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise STTBackendError(f"Wyoming server sent invalid JSON header: {exc}") from exc

        if not isinstance(header, dict) or not isinstance(header.get("type"), str):
            raise STTBackendError("Wyoming server sent malformed event header")

        data: dict[str, Any] = {}
        inline_data = header.get("data")
        if isinstance(inline_data, dict):
            data.update(inline_data)

        data_length = int(header.get("data_length") or 0)
        if data_length < 0 or data_length > _WYOMING_MAX_DATA_BYTES:
            raise STTBackendError(f"Invalid Wyoming data_length: {data_length}")
        if data_length > 0:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise asyncio.TimeoutError("Wyoming data read deadline exceeded")
            raw_data = await asyncio.wait_for(reader.readexactly(data_length), timeout=rem)
            try:
                parsed_data = json.loads(raw_data.decode("utf-8", errors="replace"))
                if isinstance(parsed_data, dict):
                    data.update(parsed_data)
            except json.JSONDecodeError as exc:
                raise STTBackendError(f"Wyoming server sent invalid event data: {exc}") from exc

        payload_length = int(header.get("payload_length") or 0)
        if payload_length < 0 or payload_length > _WYOMING_MAX_PAYLOAD_BYTES:
            raise STTBackendError(f"Invalid Wyoming payload_length: {payload_length}")
        payload = b""
        if payload_length > 0:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise asyncio.TimeoutError("Wyoming payload read deadline exceeded")
            payload = await asyncio.wait_for(reader.readexactly(payload_length), timeout=rem)

        return (header["type"], data, payload)

    async def transcribe(
        self,
        pcm_bytes: bytes,
        *,
        language: str = "",
        sample_rate: int = DEFAULT_SAMPLE_RATE,
        sample_width: int = DEFAULT_SAMPLE_WIDTH,
        channels: int = DEFAULT_CHANNELS,
    ) -> str:
        """Transcribe raw 16 kHz 16-bit mono PCM bytes via Wyoming TCP."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.connect_timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise STTBackendError(
                f"Wyoming server {self.endpoint_label} unreachable: {exc}",
                transient=True,
                unreachable=True,
            ) from exc

        try:
            sock = writer.get_extra_info("socket")
            if sock is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass

            deadline = time.monotonic() + self.read_timeout
            lang_clean = (language or "").strip()
            transcribe_data: dict[str, Any] | None = None
            if lang_clean and lang_clean.lower() != "auto":
                transcribe_data = {"language": lang_clean}

            audio_meta = {
                "rate": sample_rate,
                "width": sample_width,
                "channels": channels,
            }

            writer.write(self._encode_event("transcribe", transcribe_data))
            writer.write(self._encode_event("audio-start", audio_meta))

            for offset in range(0, len(pcm_bytes), _WYOMING_CHUNK_BYTES):
                chunk = pcm_bytes[offset : offset + _WYOMING_CHUNK_BYTES]
                writer.write(self._encode_event("audio-chunk", audio_meta, chunk))
                # Periodic drain avoids huge write buffer spikes on long audio
                if (offset // _WYOMING_CHUNK_BYTES) % 16 == 15:
                    rem = max(0.5, deadline - time.monotonic())
                    await asyncio.wait_for(writer.drain(), timeout=rem)

            writer.write(self._encode_event("audio-stop"))
            rem = max(0.5, deadline - time.monotonic())
            await asyncio.wait_for(writer.drain(), timeout=rem)

            while True:
                evt = await self._read_event(reader, deadline)
                if evt is None:
                    raise STTBackendError(
                        f"Wyoming server {self.endpoint_label} closed connection before transcript",
                        transient=True,
                    )
                evt_type, evt_data, _payload = evt
                if evt_type == "transcript":
                    return normalize_transcript(str(evt_data.get("text") or ""))
                if evt_type == "error":
                    err_msg = str(evt_data.get("text") or evt_data.get("code") or "unknown error")
                    raise STTBackendError(f"Wyoming STT error: {err_msg}")
                # Ignore any auxiliary/progress events and keep waiting for transcript
        except STTBackendError:
            raise
        except asyncio.TimeoutError as exc:
            raise STTBackendError(
                f"Wyoming STT timed out after {self.read_timeout:.0f}s",
                transient=True,
            ) from exc
        except (ValueError, asyncio.LimitOverrunError) as exc:
            raise STTBackendError(
                f"Wyoming server {self.endpoint_label} sent oversized or malformed frame: {exc}"
            ) from exc
        except (OSError, asyncio.IncompleteReadError) as exc:
            raise STTBackendError(
                f"Wyoming STT I/O error on {self.endpoint_label}: {exc}",
                transient=True,
            ) from exc
        finally:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:
                pass


class HACoreSTTClient:
    """
    In-process Python stdlib HTTP client for Home Assistant Core's `/api/stt/<engine>` API.

    - Uses `$SUPERVISOR_TOKEN` in-process (never passed via subprocess argv).
    - Redacts tokens from all errors and logs.
    - Auto-discovers `stt.*` entities via `GET /states` (allowing `state == "unknown"` on
      fresh HA boot and skipping only `state == "unavailable"`).
    - Negotiates exact vs base-code language (`en` <-> `en-US`) against `GET /stt/<engine>`.
    """

    def __init__(
        self,
        base_url: str = DEFAULT_HA_CORE_API_URL,
        token: str = "",
        *,
        preferred_engine: str = "",
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SEC,
        read_timeout: float = DEFAULT_STT_TIMEOUT_SEC,
    ) -> None:
        raw_url = (base_url or DEFAULT_HA_CORE_API_URL).strip().rstrip("/")
        parsed = urllib.parse.urlsplit(raw_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid HA Core API URL: {raw_url!r}")

        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/")
        self.token = (token or "").strip()
        self.preferred_engine = (preferred_engine or "").strip()
        self.connect_timeout = max(0.5, float(connect_timeout))
        self.read_timeout = max(1.0, float(read_timeout))

        # Lightweight in-memory TTL caches
        self._cached_engine: tuple[str, float] | None = None
        self._cached_ha_lang: tuple[str, float] | None = None
        self._cached_metadata: dict[str, tuple[dict[str, Any], float]] = {}

    def _redact(self, text: str) -> str:
        return _redact_error(text, (self.token,))

    def _make_conn(self, timeout: float) -> http.client.HTTPConnection:
        if self.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                self.host,
                self.port,
                timeout=timeout,
                context=ssl.create_default_context(),
            )
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        conn.connect()
        if conn.sock is not None:
            try:
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        return conn

    def _request_sync(
        self,
        method: str,
        endpoint: str,
        *,
        body: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: float,
    ) -> tuple[int, bytes]:
        if not self.token:
            raise STTBackendError("SUPERVISOR_TOKEN is not configured for HA Core STT")

        path = f"{self.base_path}/{endpoint.lstrip('/')}"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
            "Connection": "close",
        }
        if extra_headers:
            headers.update(extra_headers)
        if body is not None:
            headers["Content-Length"] = str(len(body))

        conn: http.client.HTTPConnection | None = None
        try:
            conn = self._make_conn(self.connect_timeout)
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            return (resp.status, raw)
        except (OSError, http.client.HTTPException) as exc:
            raise STTBackendError(
                self._redact(f"HA Core STT request failed: {exc}"),
                transient=True,
                unreachable=True,
            ) from exc
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _get_json_sync(self, endpoint: str) -> Any:
        status, raw = self._request_sync(
            "GET",
            endpoint,
            timeout=min(10.0, self.read_timeout),
        )
        text = raw.decode("utf-8", errors="replace")
        if status in (502, 503, 504):
            raise STTBackendError(
                f"Home Assistant Core temporarily unavailable (HTTP {status})",
                transient=True,
                status_code=status,
            )
        if status >= 400:
            raise STTBackendError(
                self._redact(f"HA Core GET {endpoint} failed (HTTP {status}): {text[:200]}"),
                status_code=status,
            )
        try:
            return json.loads(text) if text.strip() else {}
        except json.JSONDecodeError as exc:
            raise STTBackendError(
                self._redact(f"HA Core returned invalid JSON on {endpoint}: {text[:160]}"),
                status_code=status,
            ) from exc

    def _discover_engine_sync(self) -> str:
        if self.preferred_engine:
            eng = self.preferred_engine
            return eng if "." in eng else f"stt.{eng}"

        now = time.monotonic()
        if self._cached_engine is not None and self._cached_engine[1] > now:
            return self._cached_engine[0]

        states = self._get_json_sync("/states")
        if not isinstance(states, list):
            raise STTBackendError("Unexpected HA /states payload during STT discovery")

        candidates: list[str] = []
        for item in states:
            if not isinstance(item, dict):
                continue
            eid = str(item.get("entity_id") or "").strip()
            if not eid.startswith("stt."):
                continue
            # Allow state == "unknown" (fresh HA boot before first STT call); skip only "unavailable"
            st_val = str(item.get("state") or "").strip().lower()
            if st_val == "unavailable":
                continue
            candidates.append(eid)

        if not candidates:
            raise STTBackendError("No available Home Assistant STT engine (stt.*) found")

        candidates.sort()
        chosen = "stt.faster_whisper" if "stt.faster_whisper" in candidates else candidates[0]
        self._cached_engine = (chosen, now + _HA_CACHE_TTL_SEC)
        return chosen

    def _get_ha_language_sync(self) -> str:
        now = time.monotonic()
        if self._cached_ha_lang is not None and self._cached_ha_lang[1] > now:
            return self._cached_ha_lang[0]

        lang = "en"
        try:
            cfg = self._get_json_sync("/config")
            if isinstance(cfg, dict) and isinstance(cfg.get("language"), str) and cfg["language"].strip():
                lang = cfg["language"].strip()
        except STTBackendError:
            pass
        self._cached_ha_lang = (lang, now + _HA_CACHE_TTL_SEC)
        return lang

    def _get_metadata_sync(self, engine: str) -> dict[str, Any]:
        now = time.monotonic()
        cached = self._cached_metadata.get(engine)
        if cached is not None and cached[1] > now:
            return cached[0]

        meta = self._get_json_sync(f"/stt/{urllib.parse.quote(engine, safe='._-')}")
        if not isinstance(meta, dict):
            meta = {}
        self._cached_metadata[engine] = (meta, now + _HA_CACHE_TTL_SEC)
        return meta

    @staticmethod
    def negotiate_language(
        requested: str,
        supported_languages: list[str],
        ha_default: str = "en",
    ) -> str:
        """
        Negotiate a concrete language accepted by HA Core `/api/stt/<engine>`.

        Handles ISO-639-1 <-> BCP-47 differences (`en` <-> `en-US`, `zh` <-> `zh-CN`,
        `en_US` <-> `en-US`) because HA Core returns HTTP 415 on mismatch or `auto`.
        """
        clean_supported = [str(s).strip() for s in supported_languages if str(s).strip()]

        def _match(candidate: str) -> str | None:
            cand = (candidate or "").strip()
            if not cand or cand.lower() == "auto":
                return None
            if not clean_supported:
                return cand

            norm_cand = cand.replace("_", "-").lower()
            by_lower = {s.replace("_", "-").lower(): s for s in clean_supported}

            # 1. Exact case/separator-insensitive match
            if norm_cand in by_lower:
                return by_lower[norm_cand]

            base = norm_cand.split("-", 1)[0]
            # 2. Base code match (e.g. requested "en-US" -> provider supports "en")
            if base in by_lower:
                return by_lower[base]

            # 3. Prefix match (e.g. requested "en" -> provider supports "en-US", "en-GB")
            prefix_matches = [
                orig for low, orig in by_lower.items() if low.startswith(f"{base}-")
            ]
            if prefix_matches:
                # Prefer common canonical locales when multiple variants exist
                for pref in (f"{base}-us", f"{base}-cn", f"{base}-gb", f"{base}-sg"):
                    if pref in by_lower:
                        return by_lower[pref]
                return sorted(prefix_matches)[0]

            return None

        for candidate in (requested, ha_default, "en"):
            matched = _match(candidate)
            if matched is not None:
                return matched

        return clean_supported[0] if clean_supported else "en"

    def _transcribe_sync(self, pcm_bytes: bytes, *, language: str = "") -> tuple[str, str, str]:
        engine = self._discover_engine_sync()
        meta: dict[str, Any] = {}
        try:
            meta = self._get_metadata_sync(engine)
        except STTBackendError as exc:
            if exc.status_code == 404:
                self._cached_engine = None
            raise

        supported_langs = meta.get("languages")
        if not isinstance(supported_langs, list):
            supported_langs = []

        req = (language or "").strip()
        ha_default = self._get_ha_language_sync() if (not req or req.lower() == "auto") else "en"
        negotiated_lang = self.negotiate_language(req, supported_langs, ha_default=ha_default)

        wav_bytes = build_wav_bytes(
            pcm_bytes,
            sample_rate=DEFAULT_SAMPLE_RATE,
            sample_width=DEFAULT_SAMPLE_WIDTH,
            channels=DEFAULT_CHANNELS,
        )

        speech_hdr = (
            f"format=wav; codec=pcm; sample_rate={DEFAULT_SAMPLE_RATE}; "
            f"bit_rate={DEFAULT_SAMPLE_WIDTH * 8}; channel={DEFAULT_CHANNELS}; "
            f"language={negotiated_lang}"
        )
        endpoint = f"/stt/{urllib.parse.quote(engine, safe='._-')}"
        status, raw = self._request_sync(
            "POST",
            endpoint,
            body=wav_bytes,
            extra_headers={
                "Content-Type": "audio/wav",
                "X-Speech-Content": speech_hdr,
            },
            timeout=self.read_timeout,
        )
        body_text = raw.decode("utf-8", errors="replace")

        if status in (502, 503, 504):
            raise STTBackendError(
                f"Home Assistant Core unavailable (HTTP {status})",
                transient=True,
                status_code=status,
            )
        if status == 404:
            self._cached_engine = None
            self._cached_metadata.pop(engine, None)
            raise STTBackendError(
                f"HA STT engine {engine} not found (HTTP 404)",
                status_code=404,
            )
        if status == 415:
            self._cached_metadata.pop(engine, None)
            raise STTBackendError(
                self._redact(
                    f"HA STT engine {engine} rejected audio/language '{negotiated_lang}' (HTTP 415)"
                ),
                status_code=415,
            )
        if status >= 400:
            raise STTBackendError(
                self._redact(f"HA STT {engine} failed (HTTP {status}): {body_text[:200]}"),
                status_code=status,
            )

        try:
            payload = json.loads(body_text) if body_text.strip() else {}
        except json.JSONDecodeError as exc:
            raise STTBackendError(
                self._redact(f"HA STT {engine} returned non-JSON response: {body_text[:160]}"),
                status_code=status,
            ) from exc

        if not isinstance(payload, dict):
            raise STTBackendError(f"HA STT {engine} returned unexpected payload type")

        if str(payload.get("result") or "").lower() == "error":
            raise STTBackendError(
                self._redact(f"HA STT {engine} reported transcription error")
            )

        transcript = normalize_transcript(str(payload.get("text") or ""))
        return (transcript, engine, negotiated_lang)

    async def transcribe(self, pcm_bytes: bytes, *, language: str = "") -> tuple[str, str, str]:
        """Async wrapper around in-process HA Core STT request."""
        return await asyncio.to_thread(self._transcribe_sync, pcm_bytes, language=language)


class VoiceSTTService:
    """
    Serialized, auto-cascading speech-to-text service for Telegram voice/audio/video_note files.
    """

    def __init__(self, config: STTConfig | None = None) -> None:
        self.config = config or STTConfig.from_env()
        self._sem = asyncio.Semaphore(max(1, int(self.config.max_concurrency)))
        self._wyoming = WyomingSTTClient(
            host=self.config.wyoming_host,
            port=self.config.wyoming_port,
            connect_timeout=self.config.connect_timeout_sec,
            read_timeout=self.config.stt_timeout_sec,
        )
        self._ha: HACoreSTTClient | None = None
        if self.config.ha_api_url:
            try:
                self._ha = HACoreSTTClient(
                    base_url=self.config.ha_api_url,
                    token=self.config.ha_token,
                    preferred_engine=self.config.ha_engine,
                    connect_timeout=self.config.connect_timeout_sec,
                    read_timeout=self.config.stt_timeout_sec,
                )
            except ValueError as exc:
                log.warning("Invalid HA Core API URL for Voice STT: %s", exc)
                self._ha = None

        self._wyoming_unreach_until: float = 0.0

    def is_enabled(self) -> bool:
        return self.config.backend != "off"

    def _redact(self, text: str) -> str:
        return _redact_error(text, (self.config.ha_token,))

    def _select_backends(self, req_lang: str) -> list[str]:
        mode = self.config.backend
        if mode == "off":
            return []
        if mode == "wyoming":
            return ["wyoming"]
        if mode == "ha_stt":
            return ["ha_stt"]

        # mode == "auto"
        has_ha = self._ha is not None and bool(self.config.ha_token)
        wyoming_cached_down = (
            not self.config.wyoming_explicit and time.monotonic() < self._wyoming_unreach_until
        )

        # Explicit HA engine configured -> honor HA Core STT first
        if self.config.ha_engine:
            plan = ["ha_stt"]
            if self.config.wyoming_explicit:
                plan.append("wyoming")
            return plan

        # Explicit Wyoming host configured -> prefer Wyoming, fall back to HA Core
        if self.config.wyoming_explicit:
            return ["wyoming", "ha_stt"] if has_ha else ["wyoming"]

        # Auto-detect language -> prefer Wyoming (supports omitting language for Whisper auto-detect)
        is_auto_lang = (not req_lang) or (req_lang.lower() == "auto")
        if is_auto_lang:
            plan: list[str] = []
            if not wyoming_cached_down:
                plan.append("wyoming")
            if has_ha:
                plan.append("ha_stt")
            elif not plan:
                plan.append("wyoming")
            return plan

        # Explicit language in auto mode -> HA Core primary (works with any provider), Wyoming fallback
        plan = []
        if has_ha:
            plan.append("ha_stt")
        if not wyoming_cached_down or not plan:
            plan.append("wyoming")
        return plan

    async def transcribe_file(
        self,
        path: Path | str,
        *,
        max_duration_sec: int = DEFAULT_MAX_DURATION_SEC,
        language: str = "",
        drop_privileges: bool = True,
    ) -> STTResult:
        """
        Transcode `path` to 16 kHz mono PCM and transcribe via Wyoming / HA Core STT.

        Never raises uncaught exceptions — always returns an `STTResult`.
        """
        t0 = time.monotonic()
        if not self.is_enabled():
            return STTResult(
                backend="none",
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                error="Voice STT is disabled",
            )

        effective_max_sec = max(1, min(int(max_duration_sec), int(self.config.max_duration_sec)))
        req_lang = (language or self.config.language or "").strip()

        async with self._sem:
            try:
                pcm_bytes, truncated = await transcode_to_pcm(
                    path,
                    max_duration_sec=effective_max_sec,
                    max_pcm_bytes=self.config.max_pcm_bytes,
                    timeout_sec=self.config.ffmpeg_timeout_sec,
                    ffmpeg_bin=self.config.ffmpeg_bin,
                    drop_privileges=drop_privileges,
                )
            except TranscodeError as exc:
                return STTResult(
                    backend="none",
                    language=req_lang or "auto",
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    error=self._redact(str(exc)),
                    no_audio_stream=exc.no_audio_stream,
                )
            except Exception as exc:
                return STTResult(
                    backend="none",
                    language=req_lang or "auto",
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    error=self._redact(f"Unexpected transcode error: {exc}"),
                )

            backends = self._select_backends(req_lang)
            if not backends:
                return STTResult(
                    backend="none",
                    language=req_lang or "auto",
                    elapsed_ms=(time.monotonic() - t0) * 1000.0,
                    truncated=truncated,
                    error="No STT backend configured",
                )

            errors: list[str] = []
            last_backend = "none"
            last_engine = ""

            for bname in backends:
                last_backend = bname
                if bname == "wyoming":
                    last_engine = self._wyoming.endpoint_label
                    try:
                        text = await self._wyoming.transcribe(pcm_bytes, language=req_lang)
                        self._wyoming_unreach_until = 0.0
                        elapsed_ms = (time.monotonic() - t0) * 1000.0
                        log.info(
                            "Voice STT succeeded via wyoming (%s, lang=%s, %.0fms, chars=%d)",
                            last_engine,
                            req_lang or "auto",
                            elapsed_ms,
                            len(text),
                        )
                        return STTResult(
                            text=text,
                            backend="wyoming",
                            engine=last_engine,
                            language=req_lang or "auto",
                            elapsed_ms=elapsed_ms,
                            truncated=truncated,
                        )
                    except STTBackendError as exc:
                        if exc.unreachable and not self.config.wyoming_explicit:
                            self._wyoming_unreach_until = (
                                time.monotonic() + _WYOMING_UNREACHABLE_TTL_SEC
                            )
                        safe_err = self._redact(str(exc))
                        log.warning("Voice STT wyoming failed: %s", safe_err)
                        errors.append(safe_err)
                    except Exception as exc:
                        safe_err = self._redact(f"Wyoming unexpected error: {exc}")
                        log.warning("Voice STT wyoming unexpected failure: %s", safe_err)
                        errors.append(safe_err)

                elif bname == "ha_stt":
                    if self._ha is None:
                        errors.append("HA Core STT client not configured")
                        continue
                    try:
                        text, engine, negotiated_lang = await self._ha.transcribe(
                            pcm_bytes, language=req_lang
                        )
                        elapsed_ms = (time.monotonic() - t0) * 1000.0
                        log.info(
                            "Voice STT succeeded via ha_stt (%s, lang=%s, %.0fms, chars=%d)",
                            engine,
                            negotiated_lang,
                            elapsed_ms,
                            len(text),
                        )
                        return STTResult(
                            text=text,
                            backend="ha_stt",
                            engine=engine,
                            language=negotiated_lang,
                            elapsed_ms=elapsed_ms,
                            truncated=truncated,
                        )
                    except STTBackendError as exc:
                        safe_err = self._redact(str(exc))
                        log.warning("Voice STT ha_stt failed: %s", safe_err)
                        errors.append(safe_err)
                    except Exception as exc:
                        safe_err = self._redact(f"HA Core STT unexpected error: {exc}")
                        log.warning("Voice STT ha_stt unexpected failure: %s", safe_err)
                        errors.append(safe_err)

            return STTResult(
                backend=last_backend,
                engine=last_engine,
                language=req_lang or "auto",
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                truncated=truncated,
                error=self._redact("; ".join(errors) or "All STT backends failed"),
            )
