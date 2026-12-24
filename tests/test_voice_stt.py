"""
Comprehensive unit & integration tests for `voice_stt.py` and `memory_sync.py`
security hardenings (symlink-safe `chown_for_agy`, CSS-safe `scan_for_secrets`).

Python 3.11+ stdlib only — zero third-party test packages, zero external network calls.
"""

from __future__ import annotations

import asyncio
import http.server
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import wave
from pathlib import Path
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
PKG_DIR = REPO_ROOT / "agy_telegram_bridge"
if str(PKG_DIR) not in sys.path:
    sys.path.insert(0, str(PKG_DIR))

import memory_sync  # noqa: E402
import voice_stt  # noqa: E402
from voice_stt import (  # noqa: E402
    HACoreSTTClient,
    STTBackendError,
    STTConfig,
    STTResult,
    TranscodeError,
    VoiceSTTService,
    WyomingSTTClient,
    build_wav_bytes,
    normalize_transcript,
    transcode_to_pcm,
)


def _unused_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _MockWyomingServer:
    """In-process asyncio TCP server speaking the Wyoming ASR wire protocol."""

    def __init__(
        self,
        *,
        reply_text: str = " Turn on the living room lights please.",
        use_data_length: bool = False,
        error_text: str | None = None,
        close_early: bool = False,
        delay_sec: float = 0.0,
    ) -> None:
        self.reply_text = reply_text
        self.use_data_length = use_data_length
        self.error_text = error_text
        self.close_early = close_early
        self.delay_sec = delay_sec

        self.received_transcribe: list[dict[str, Any]] = []
        self.received_audio_start: list[dict[str, Any]] = []
        self.received_pcm: list[bytes] = []
        self.in_flight = 0
        self.max_in_flight = 0

        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        sockets = self._server.sockets
        assert sockets
        self.port = int(sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        pcm = bytearray()
        try:
            while True:
                raw_line = await reader.readline()
                if not raw_line:
                    break
                hdr = json.loads(raw_line.decode("utf-8"))
                etype = hdr.get("type")
                data = dict(hdr.get("data") or {})
                dlen = int(hdr.get("data_length") or 0)
                if dlen > 0:
                    extra = await reader.readexactly(dlen)
                    data.update(json.loads(extra.decode("utf-8")))
                plen = int(hdr.get("payload_length") or 0)
                payload = await reader.readexactly(plen) if plen > 0 else b""

                if etype == "transcribe":
                    self.received_transcribe.append(data)
                elif etype == "audio-start":
                    self.received_audio_start.append(data)
                elif etype == "audio-chunk":
                    pcm.extend(payload)
                elif etype == "audio-stop":
                    self.received_pcm.append(bytes(pcm))
                    if self.delay_sec > 0:
                        await asyncio.sleep(self.delay_sec)
                    if self.close_early:
                        return
                    if self.error_text is not None:
                        ev = {"type": "error", "data": {"text": self.error_text}}
                        writer.write((json.dumps(ev) + "\n").encode("utf-8"))
                        await writer.drain()
                        return
                    if self.use_data_length:
                        data_bytes = json.dumps({"text": self.reply_text}).encode("utf-8")
                        ev = {"type": "transcript", "data_length": len(data_bytes)}
                        writer.write((json.dumps(ev) + "\n").encode("utf-8") + data_bytes)
                    else:
                        ev = {"type": "transcript", "data": {"text": self.reply_text}}
                        writer.write((json.dumps(ev) + "\n").encode("utf-8"))
                    await writer.drain()
                    return
        finally:
            self.in_flight -= 1
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


class _MockHACoreServer:
    """In-process ThreadingHTTPServer mocking HA Core /api/states, /api/config, /api/stt/*."""

    def __init__(
        self,
        *,
        expected_token: str = "dummy_supervisor_token_123456",
        states: list[dict[str, Any]] | None = None,
        ha_language: str = "en",
        supported_languages: list[str] | None = None,
        transcript_text: str = " Hello from Home Assistant STT.",
        post_status: int = 200,
        post_error_body: str | None = None,
    ) -> None:
        self.expected_token = expected_token
        self.states = states if states is not None else [
            {"entity_id": "stt.offline_engine", "state": "unavailable", "attributes": {}},
            {"entity_id": "stt.faster_whisper", "state": "unknown", "attributes": {"friendly_name": "faster-whisper"}},
        ]
        self.ha_language = ha_language
        self.supported_languages = (
            supported_languages if supported_languages is not None else ["en", "zh", "ms", "id"]
        )
        self.transcript_text = transcript_text
        self.post_status = post_status
        self.post_error_body = post_error_body

        self.requests: list[dict[str, Any]] = []
        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""

    def start(self) -> None:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _send_json(self, code: int, payload: Any) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_text(self, code: int, text: str) -> None:
                raw = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _check_auth(self) -> bool:
                auth = self.headers.get("Authorization") or ""
                if auth != f"Bearer {parent.expected_token}":
                    self._send_text(401, f"Unauthorized token: {parent.expected_token}")
                    return False
                return True

            def do_GET(self) -> None:  # noqa: N802
                parent.requests.append({"method": "GET", "path": self.path})
                if not self._check_auth():
                    return
                if self.path == "/core/api/states":
                    self._send_json(200, parent.states)
                elif self.path == "/core/api/config":
                    self._send_json(200, {"language": parent.ha_language})
                elif self.path.startswith("/core/api/stt/"):
                    engine = self.path.removeprefix("/core/api/stt/")
                    known = {s["entity_id"] for s in parent.states if s.get("state") != "unavailable"}
                    if engine not in known:
                        self._send_text(404, "Not found")
                        return
                    self._send_json(
                        200,
                        {
                            "languages": parent.supported_languages,
                            "formats": ["wav"],
                            "codecs": ["pcm"],
                            "sample_rates": [16000],
                            "bit_rates": [16],
                            "channels": [1],
                        },
                    )
                else:
                    self._send_text(404, "Not found")

            def do_POST(self) -> None:  # noqa: N802
                clen = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(clen) if clen > 0 else b""
                speech_hdr = self.headers.get("X-Speech-Content") or ""
                parent.requests.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "content_type": self.headers.get("Content-Type"),
                        "x_speech_content": speech_hdr,
                        "body": body,
                    }
                )
                if not self._check_auth():
                    return
                if parent.post_status != 200:
                    err = parent.post_error_body or f"Simulated error {parent.post_status}"
                    self._send_text(parent.post_status, err)
                    return

                # Validate language header like real HA Core
                parts = {
                    kv.split("=", 1)[0].strip(): kv.split("=", 1)[1].strip()
                    for kv in speech_hdr.split(";")
                    if "=" in kv
                }
                lang = parts.get("language")
                if not lang:
                    self._send_text(400, "Missing language in X-Speech-Content header")
                    return
                if lang not in parent.supported_languages:
                    self._send_text(415, "415: Unsupported Media Type")
                    return
                if parts.get("format") != "wav" or parts.get("codec") != "pcm":
                    self._send_text(415, "415: Unsupported Media Type")
                    return

                self._send_json(200, {"result": "success", "text": parent.transcript_text})

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = int(self._httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{port}/core/api"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


class TestSTTConfigAndHelpers(unittest.TestCase):
    def test_from_env_defaults_and_parsing(self) -> None:
        cfg = STTConfig.from_env({})
        self.assertEqual(cfg.backend, "auto")
        self.assertEqual(cfg.ha_api_url, "http://supervisor/core/api")
        self.assertEqual(cfg.wyoming_host, "core-whisper")
        self.assertEqual(cfg.wyoming_port, 10300)
        self.assertFalse(cfg.wyoming_explicit)

        cfg2 = STTConfig.from_env(
            {
                "VOICE_STT_BACKEND": "wyoming",
                "VOICE_STT_WYOMING_HOST": "wyoming://127.0.0.1:10400",
                "VOICE_STT_LANGUAGE": "zh",
                "VOICE_STT_ENGINE": "stt.faster_whisper",
                "SUPERVISOR_TOKEN": "tok_abc_123456",
                "HA_CORE_API_URL": "http://localhost:8123/api/",
            }
        )
        self.assertEqual(cfg2.backend, "wyoming")
        self.assertEqual(cfg2.wyoming_host, "127.0.0.1")
        self.assertEqual(cfg2.wyoming_port, 10400)
        self.assertTrue(cfg2.wyoming_explicit)
        self.assertEqual(cfg2.language, "zh")
        self.assertEqual(cfg2.ha_engine, "stt.faster_whisper")
        self.assertEqual(cfg2.ha_token, "tok_abc_123456")
        self.assertEqual(cfg2.ha_api_url, "http://localhost:8123/api")

        cfg_ipv6 = STTConfig.from_env({"VOICE_STT_WYOMING_HOST": "[::1]:10500"})
        self.assertEqual(cfg_ipv6.wyoming_host, "::1")
        self.assertEqual(cfg_ipv6.wyoming_port, 10500)
        self.assertTrue(cfg_ipv6.wyoming_explicit)

        cfg_off = STTConfig.from_env({"VOICE_STT_BACKEND": "off"})
        self.assertEqual(cfg_off.backend, "off")
        self.assertFalse(VoiceSTTService(cfg_off).is_enabled())

        cfg_bad = STTConfig.from_env({"VOICE_STT_BACKEND": "bogus_mode"})
        self.assertEqual(cfg_bad.backend, "auto")

    def test_build_wav_bytes_valid_riff_header(self) -> None:
        pcm = b"\x01\x02\x03\x04" * 200  # 800 bytes = 400 samples @ 16-bit mono
        wav = build_wav_bytes(pcm, sample_rate=16000, sample_width=2, channels=1)
        self.assertEqual(len(wav), 44 + len(pcm))
        self.assertEqual(wav[:4], b"RIFF")
        self.assertEqual(wav[8:12], b"WAVE")

        with wave.open(io.BytesIO(wav), "rb") as wf:
            self.assertEqual(wf.getnchannels(), 1)
            self.assertEqual(wf.getsampwidth(), 2)
            self.assertEqual(wf.getframerate(), 16000)
            self.assertEqual(wf.getnframes(), 400)
            self.assertEqual(wf.readframes(400), pcm)

        with self.assertRaises(ValueError):
            build_wav_bytes(pcm, sample_rate=0)
        with self.assertRaises(ValueError):
            build_wav_bytes(pcm, sample_width=3)
        with self.assertRaises(ValueError):
            build_wav_bytes(pcm, channels=5)

    def test_normalize_transcript_and_blank_audio(self) -> None:
        self.assertEqual(normalize_transcript("  Hello world. \n"), "Hello world.")
        self.assertEqual(normalize_transcript("[BLANK_AUDIO]"), "")
        self.assertEqual(normalize_transcript("  [blank_audio]  [SILENCE] "), "")
        self.assertEqual(normalize_transcript("(blank audio)"), "")
        self.assertEqual(normalize_transcript("<|nospeech|>"), "")
        # Short real speech & multilingual text must be preserved verbatim
        self.assertEqual(normalize_transcript("Thank you"), "Thank you")
        self.assertEqual(normalize_transcript("Yes"), "Yes")
        self.assertEqual(normalize_transcript("打开客厅灯"), "打开客厅灯")
        self.assertEqual(normalize_transcript("Can lah, switch off later"), "Can lah, switch off later")

    def test_language_negotiation(self) -> None:
        # ISO-639-1 provider (like faster_whisper)
        iso_langs = ["en", "zh", "ms", "id"]
        self.assertEqual(HACoreSTTClient.negotiate_language("en-US", iso_langs), "en")
        self.assertEqual(HACoreSTTClient.negotiate_language("en_GB", iso_langs), "en")
        self.assertEqual(HACoreSTTClient.negotiate_language("zh-CN", iso_langs), "zh")
        self.assertEqual(HACoreSTTClient.negotiate_language("auto", iso_langs, ha_default="en"), "en")

        # BCP-47 provider (like Cloud STT)
        bcp_langs = ["en-GB", "en-US", "zh-CN", "ja-JP"]
        self.assertEqual(HACoreSTTClient.negotiate_language("en", bcp_langs), "en-US")
        self.assertEqual(HACoreSTTClient.negotiate_language("zh", bcp_langs), "zh-CN")
        self.assertEqual(HACoreSTTClient.negotiate_language("ja", bcp_langs), "ja-JP")
        self.assertEqual(HACoreSTTClient.negotiate_language("", bcp_langs, ha_default="en"), "en-US")


class TestTranscodeHardening(unittest.IsolatedAsyncioTestCase):
    async def test_transcode_argv_stripped_env_and_drop_privileges(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Leading dash filename tests option-injection defense via resolved absolute path
            audio_file = Path(td) / "-evil_name.oga"
            audio_file.write_bytes(b"fake_audio_bytes")

            captured: dict[str, Any] = {}

            class _FakeStream:
                def __init__(self, chunks: list[bytes]) -> None:
                    self._chunks = list(chunks)

                async def read(self, _n: int) -> bytes:
                    return self._chunks.pop(0) if self._chunks else b""

            class _FakeProc:
                def __init__(self) -> None:
                    self.stdout = _FakeStream([b"\x00\x01" * 1000, b""])
                    self.stderr = _FakeStream([b""])
                    self.returncode: int | None = 0

                async def wait(self) -> int:
                    return 0

                def kill(self) -> None:
                    self.returncode = -9

            async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
                captured["argv"] = list(argv)
                captured["kwargs"] = kwargs
                return _FakeProc()

            fake_env = {
                "PATH": "/usr/bin:/bin",
                "SUPERVISOR_TOKEN": "FAKE_SUPERVISOR_TOKEN_999",
                "TELEGRAM_BOT_TOKEN": "123456789:FAKE_" + "AABBCCDDEEFFGGHHIIJJKKLLMMNN",
                "BWS_ACCESS_TOKEN": "0.11111111-2222-3333-4444-555555555555.FAKEaaaa:FAKEbbbb",
                "MEMORY_SYNC_TOKEN": "ghp_" + "FAKE1234567890123456789012345678",
            }
            with (
                patch.dict(os.environ, fake_env, clear=False),
                patch.object(
                    voice_stt,
                    "agy_subprocess_user_kwargs",
                    return_value={"user": 1000, "group": 1000, "extra_groups": []},
                ),
                patch.object(asyncio, "create_subprocess_exec", side_effect=fake_exec),
            ):
                pcm, truncated = await transcode_to_pcm(
                    audio_file, max_duration_sec=120, drop_privileges=True
                )

            self.assertEqual(len(pcm), 2000)
            self.assertFalse(truncated)

            argv = captured["argv"]
            self.assertEqual(argv[0], "ffmpeg")
            self.assertIn("-nostdin", argv)
            self.assertIn("-protocol_whitelist", argv)
            self.assertEqual(argv[argv.index("-protocol_whitelist") + 1], "file,pipe")
            i_arg = argv[argv.index("-i") + 1]
            self.assertTrue(i_arg.startswith("/"))
            self.assertEqual(i_arg, str(audio_file.resolve()))
            self.assertIn("-vn", argv)
            self.assertEqual(argv[argv.index("-t") + 1], "120")
            self.assertEqual(argv[-2:], ["s16le", "pipe:1"])

            sub_env = captured["kwargs"]["env"]
            for secret_key in ("SUPERVISOR_TOKEN", "TELEGRAM_BOT_TOKEN", "BWS_ACCESS_TOKEN", "MEMORY_SYNC_TOKEN"):
                self.assertNotIn(secret_key, sub_env)
            self.assertEqual(captured["kwargs"]["user"], 1000)
            self.assertEqual(captured["kwargs"]["group"], 1000)

    async def test_transcode_rejects_symlink_and_empty_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real = Path(td) / "real.oga"
            real.write_bytes(b"data")
            link = Path(td) / "link.oga"
            link.symlink_to(real)

            with self.assertRaises(TranscodeError) as ctx:
                await transcode_to_pcm(link, drop_privileges=False)
            self.assertIn("symlink", str(ctx.exception).lower())

            empty = Path(td) / "empty.oga"
            empty.write_bytes(b"")
            with self.assertRaises(TranscodeError) as ctx2:
                await transcode_to_pcm(empty, drop_privileges=False)
            self.assertTrue(ctx2.exception.no_audio_stream)

    async def test_transcode_byte_cap_truncation_and_kill(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audio_file = Path(td) / "big.oga"
            audio_file.write_bytes(b"fake")
            killed = False

            class _FloodStream:
                def __init__(self) -> None:
                    self.calls = 0

                async def read(self, _n: int) -> bytes:
                    self.calls += 1
                    if self.calls <= 5:
                        return b"\x11\x22" * 2000  # 4000 bytes per chunk
                    return b""

            class _EmptyStream:
                async def read(self, _n: int) -> bytes:
                    return b""

            class _FakeProc:
                def __init__(self) -> None:
                    self.stdout = _FloodStream()
                    self.stderr = _EmptyStream()
                    self.returncode: int | None = None

                def kill(self) -> None:
                    nonlocal killed
                    killed = True
                    self.returncode = -9

                async def wait(self) -> int:
                    return -9

            with patch.object(asyncio, "create_subprocess_exec", return_value=_FakeProc()):
                # Odd max_pcm_bytes verifies 2-byte sample alignment
                pcm, truncated = await transcode_to_pcm(
                    audio_file, max_pcm_bytes=5001, drop_privileges=False
                )

            self.assertTrue(killed)
            self.assertTrue(truncated)
            self.assertEqual(len(pcm), 5000)

    @unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg not installed")
    async def test_real_ffmpeg_ogg_video_note_muted_corrupt_and_duration_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ogg = tdp / "voice.oga"
            vnote = tdp / "vnote.mp4"
            muted = tdp / "muted.mp4"
            corrupt = tdp / "corrupt.oga"

            # Generate real 3s OGG Opus voice note, 2s MP4 video_note with audio, and 2s muted MP4
            subprocess.run(
                [
                    "ffmpeg", "-y", "-nostdin", "-v", "error",
                    "-f", "lavfi", "-i", "sine=frequency=440:duration=3",
                    "-c:a", "libopus", "-ar", "48000", "-ac", "1",
                    "-f", "ogg", str(ogg),
                ],
                check=True,
            )
            subprocess.run(
                [
                    "ffmpeg", "-y", "-nostdin", "-v", "error",
                    "-f", "lavfi", "-i", "color=c=black:s=64x64:d=2:r=10",
                    "-f", "lavfi", "-i", "sine=frequency=440:duration=2",
                    "-shortest", "-c:v", "libx264", "-c:a", "aac", str(vnote),
                ],
                check=True,
            )
            subprocess.run(
                [
                    "ffmpeg", "-y", "-nostdin", "-v", "error",
                    "-f", "lavfi", "-i", "color=c=black:s=64x64:d=2:r=10",
                    "-an", "-c:v", "libx264", str(muted),
                ],
                check=True,
            )
            corrupt.write_bytes(b"NOT_A_VALID_OGG_STREAM_0123456789")

            # 1. OGG Opus full decode (3s @ 16kHz 16-bit mono ≈ 96000 bytes)
            pcm, trunc = await transcode_to_pcm(ogg, max_duration_sec=10, drop_privileges=False)
            self.assertFalse(trunc)
            self.assertGreater(len(pcm), 90000)
            self.assertEqual(len(pcm) % 2, 0)

            # 2. Duration cap (-t 1 on 3s OGG -> ≈ 32000 bytes, truncated=True)
            pcm_cap, trunc_cap = await transcode_to_pcm(ogg, max_duration_sec=1, drop_privileges=False)
            self.assertTrue(trunc_cap)
            self.assertLessEqual(len(pcm_cap), 33000)

            # 3. Video note MP4 audio extraction
            pcm_v, trunc_v = await transcode_to_pcm(vnote, max_duration_sec=10, drop_privileges=False)
            self.assertFalse(trunc_v)
            self.assertGreater(len(pcm_v), 50000)

            # 4. Muted MP4 -> no_audio_stream=True
            with self.assertRaises(TranscodeError) as muted_ctx:
                await transcode_to_pcm(muted, drop_privileges=False)
            self.assertTrue(muted_ctx.exception.no_audio_stream)

            # 5. Corrupted OGG -> no_audio_stream=False
            with self.assertRaises(TranscodeError) as corrupt_ctx:
                await transcode_to_pcm(corrupt, drop_privileges=False)
            self.assertFalse(corrupt_ctx.exception.no_audio_stream)


class TestWyomingAndHACoreClients(unittest.IsolatedAsyncioTestCase):
    async def test_wyoming_auto_and_explicit_language_and_data_length(self) -> None:
        pcm = b"\x01\x02" * 12000  # 24,000 bytes (> 2 chunks)
        srv = _MockWyomingServer(reply_text="  你好 world lah!  ", use_data_length=True)
        await srv.start()
        try:
            client = WyomingSTTClient("127.0.0.1", srv.port)
            # Empty/auto language omits `language` in `transcribe` event
            text = await client.transcribe(pcm, language="")
            self.assertEqual(text, "你好 world lah!")
            self.assertEqual(srv.received_transcribe[-1], {})
            self.assertEqual(srv.received_audio_start[-1], {"rate": 16000, "width": 2, "channels": 1})
            self.assertEqual(srv.received_pcm[-1], pcm)

            # Explicit language sends `{"language": "zh"}`
            text2 = await client.transcribe(pcm, language="zh")
            self.assertEqual(text2, "你好 world lah!")
            self.assertEqual(srv.received_transcribe[-1], {"language": "zh"})
        finally:
            await srv.stop()

    async def test_wyoming_errors_and_early_eof(self) -> None:
        srv_err = _MockWyomingServer(error_text="model failed")
        await srv_err.start()
        try:
            with self.assertRaises(STTBackendError) as ctx:
                await WyomingSTTClient("127.0.0.1", srv_err.port).transcribe(b"\x00\x00" * 100)
            self.assertIn("model failed", str(ctx.exception))
        finally:
            await srv_err.stop()

        srv_eof = _MockWyomingServer(close_early=True)
        await srv_eof.start()
        try:
            with self.assertRaises(STTBackendError):
                await WyomingSTTClient("127.0.0.1", srv_eof.port).transcribe(b"\x00\x00" * 100)
        finally:
            await srv_eof.stop()

    async def test_ha_core_discovery_unknown_state_language_negotiation_and_redaction(self) -> None:
        secret_tok = (
            "eyJ" + "FAKEhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            + "eyJ" + "FAKEpc3MiOiJ0ZXN0In0."
            + "FAKEsig_secret_value_12345"
        )
        ha = _MockHACoreServer(
            expected_token=secret_tok,
            ha_language="en",
            supported_languages=["en", "zh"],
            transcript_text=" Turn on the kitchen lights.",
        )
        ha.start()
        try:
            client = HACoreSTTClient(base_url=ha.base_url, token=secret_tok)
            pcm = b"\x05\x00" * 4000
            # Request BCP-47 "en-US" -> negotiated to ISO-639-1 "en"
            text, engine, lang = await client.transcribe(pcm, language="en-US")
            self.assertEqual(text, "Turn on the kitchen lights.")
            self.assertEqual(engine, "stt.faster_whisper")
            self.assertEqual(lang, "en")

            post_req = [r for r in ha.requests if r["method"] == "POST"][-1]
            self.assertEqual(post_req["path"], "/core/api/stt/stt.faster_whisper")
            self.assertEqual(post_req["content_type"], "audio/wav")
            self.assertIn("language=en", post_req["x_speech_content"])
            # Body must be a valid RIFF/WAVE wrapping the exact PCM bytes
            with wave.open(io.BytesIO(post_req["body"]), "rb") as wf:
                self.assertEqual(wf.getframerate(), 16000)
                self.assertEqual(wf.getnchannels(), 1)
                self.assertEqual(wf.getsampwidth(), 2)
                self.assertEqual(wf.readframes(4000), pcm)

            # Verify token redaction when server echoes token in an error body
            ha.post_status = 500
            ha.post_error_body = f"Upstream failure for Bearer {secret_tok}"
            with self.assertRaises(STTBackendError) as err_ctx:
                await client.transcribe(pcm, language="en")
            self.assertNotIn(secret_tok, str(err_ctx.exception))
            self.assertIn("[REDACTED]", str(err_ctx.exception))

            # Verify 415 clears metadata cache & raises STTBackendError
            ha.post_status = 415
            ha.post_error_body = "415: Unsupported Media Type"
            with self.assertRaises(STTBackendError) as err_415:
                await client.transcribe(pcm, language="en")
            self.assertEqual(err_415.exception.status_code, 415)
            self.assertNotIn("stt.faster_whisper", client._cached_metadata)
        finally:
            ha.stop()


class TestVoiceSTTServiceCascadeAndSerialization(unittest.IsolatedAsyncioTestCase):
    async def test_auto_cascade_wyoming_unreachable_falls_back_to_ha_stt(self) -> None:
        ha = _MockHACoreServer(
            expected_token="sup_tok_987654",
            transcript_text=" Fallback to HA Core works.",
        )
        ha.start()
        dead_port = _unused_local_port()
        try:
            with tempfile.TemporaryDirectory() as td:
                dummy = Path(td) / "voice.oga"
                dummy.write_bytes(b"fake")
                cfg = STTConfig(
                    backend="auto",
                    ha_api_url=ha.base_url,
                    ha_token="sup_tok_987654",
                    wyoming_host="127.0.0.1",
                    wyoming_port=dead_port,
                    wyoming_explicit=False,
                    language="",
                    connect_timeout_sec=1.0,
                )
                svc = VoiceSTTService(cfg)
                with patch.object(voice_stt, "transcode_to_pcm", return_value=(b"\x00\x00" * 800, False)):
                    res = await svc.transcribe_file(dummy, drop_privileges=False)

                self.assertTrue(res.ok, res.error)
                self.assertEqual(res.backend, "ha_stt")
                self.assertEqual(res.engine, "stt.faster_whisper")
                self.assertEqual(res.text, "Fallback to HA Core works.")
                # Implicit Wyoming unreachable state should now be cached
                self.assertGreater(svc._wyoming_unreach_until, 0.0)
        finally:
            ha.stop()

    async def test_auto_cascade_ha_503_falls_back_to_wyoming_and_blank_audio(self) -> None:
        ha = _MockHACoreServer(
            expected_token="sup_tok_987654",
            post_status=503,
            post_error_body="Service Unavailable",
        )
        ha.start()
        wyoming = _MockWyomingServer(reply_text="  [BLANK_AUDIO]  ")
        await wyoming.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                dummy = Path(td) / "voice.oga"
                dummy.write_bytes(b"fake")
                cfg = STTConfig(
                    backend="auto",
                    ha_api_url=ha.base_url,
                    ha_token="sup_tok_987654",
                    wyoming_host="127.0.0.1",
                    wyoming_port=wyoming.port,
                    language="en",  # explicit language tries HA Core first, then falls back to Wyoming on 503
                )
                svc = VoiceSTTService(cfg)
                with patch.object(voice_stt, "transcode_to_pcm", return_value=(b"\x00\x00" * 800, False)):
                    res = await svc.transcribe_file(dummy, drop_privileges=False)

                self.assertTrue(res.ok, res.error)
                self.assertEqual(res.backend, "wyoming")
                self.assertEqual(res.text, "")  # [BLANK_AUDIO] normalized cleanly to ""
        finally:
            await wyoming.stop()
            ha.stop()

    async def test_semaphore_serializes_concurrent_transcriptions(self) -> None:
        wyoming = _MockWyomingServer(reply_text="Serialized ok", delay_sec=0.15)
        await wyoming.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                dummy = Path(td) / "voice.oga"
                dummy.write_bytes(b"fake")
                cfg = STTConfig(
                    backend="wyoming",
                    wyoming_host="127.0.0.1",
                    wyoming_port=wyoming.port,
                    wyoming_explicit=True,
                    max_concurrency=1,
                )
                svc = VoiceSTTService(cfg)
                with patch.object(voice_stt, "transcode_to_pcm", return_value=(b"\x00\x00" * 400, False)):
                    r1, r2 = await asyncio.gather(
                        svc.transcribe_file(dummy, drop_privileges=False),
                        svc.transcribe_file(dummy, drop_privileges=False),
                    )
                self.assertTrue(r1.ok and r2.ok)
                self.assertEqual(wyoming.max_in_flight, 1)
        finally:
            await wyoming.stop()

    async def test_transcribe_file_never_raises_on_no_audio_or_missing_file(self) -> None:
        svc = VoiceSTTService(STTConfig(backend="wyoming", wyoming_host="127.0.0.1", wyoming_port=1))
        with patch.object(
            voice_stt,
            "transcode_to_pcm",
            side_effect=TranscodeError("Media file contains no audio track", no_audio_stream=True),
        ):
            res = await svc.transcribe_file(Path("/nonexistent/muted.mp4"), drop_privileges=False)
        self.assertFalse(res.ok)
        self.assertTrue(res.no_audio_stream)
        self.assertIn("no audio track", res.error or "")


class TestMemorySyncSecurityFixes(unittest.TestCase):
    def test_chown_for_agy_refuses_symlinks_direct_and_recursive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            outside = tdp / "outside_root_secrets"
            outside.mkdir()
            secret_file = outside / "options.json"
            secret_file.write_text('{"secret":"nope"}', encoding="utf-8")

            workspace = tdp / "workspace"
            workspace.mkdir()
            real_file = workspace / "ok.txt"
            real_file.write_text("hello", encoding="utf-8")
            real_sub = workspace / "sub"
            real_sub.mkdir()
            real_sub_file = real_sub / "nested.txt"
            real_sub_file.write_text("nested", encoding="utf-8")

            # Plant malicious file symlink and directory symlink pointing outside
            file_symlink = workspace / "evil_file_link"
            file_symlink.symlink_to(secret_file)
            dir_symlink = workspace / "evil_dir_link"
            dir_symlink.symlink_to(outside)

            chown_calls: list[tuple[str, int, int, bool]] = []

            def fake_chown(p: Any, uid: int, gid: int, *, follow_symlinks: bool = True) -> None:
                chown_calls.append((str(p), uid, gid, follow_symlinks))

            with (
                patch.object(memory_sync, "resolve_agy_ugid", return_value=(1000, 1000)),
                patch.object(os, "chown", side_effect=fake_chown),
            ):
                # 1. Direct symlink must be rejected completely
                memory_sync.chown_for_agy(file_symlink)
                self.assertEqual(chown_calls, [])

                # 2. Recursive chown on workspace must skip both symlinks & never descend into outside
                memory_sync.chown_for_agy(workspace, recursive=True)

            chowned_paths = {p for p, _u, _g, _f in chown_calls}
            self.assertIn(str(workspace), chowned_paths)
            self.assertIn(str(real_file), chowned_paths)
            self.assertIn(str(real_sub), chowned_paths)
            self.assertIn(str(real_sub_file), chowned_paths)
            self.assertNotIn(str(file_symlink), chowned_paths)
            self.assertNotIn(str(dir_symlink), chowned_paths)
            self.assertNotIn(str(outside), chowned_paths)
            self.assertNotIn(str(secret_file), chowned_paths)
            # Every single os.chown call must explicitly pass follow_symlinks=False
            self.assertTrue(all(fs is False for _p, _u, _g, fs in chown_calls))

    def test_scan_for_secrets_css_slugs_vs_real_sk_keys(self) -> None:
        # Hyphenated CSS / HTML identifiers must NOT trigger false positives
        html_snippet = """
        <div class="sk-wrapper-folding-animation" id="sk-step-controls-container">
          <span class="sk-three-bounce-spinner-item"></span>
          <canvas id="sk-cube-grid-animation-box"></canvas>
        </div>
        """
        self.assertEqual(memory_sync.scan_for_secrets(html_snippet), [])

        # Real prefixed & legacy alphanumeric sk- keys MUST still be caught
        real_keys = [
            "sk-" + "proj-" + "abcdefghijklmnopqrstuvwxyz123456",
            "sk-" + "proj-" + "AbCdEf_1234-5678-901234567890",
            "sk-" + "live-" + "1234567890abcdefghij1234",
            "sk-" + "test-" + "1234567890abcdefghij1234",
            "sk-" + "svcacct-" + "AbCdEf1234567890_xyz12345",
            "sk-" + "ant-" + "api03-abcdefghijklmnopqrstuvwxyz1234",
            "sk-" + "1234567890abcdefT3BlbkFJ1234567890abcdef",
        ]
        for key in real_keys:
            self.assertIn("openai_api_key", memory_sync.scan_for_secrets(f"token={key}"), key)


if __name__ == "__main__":
    unittest.main()
