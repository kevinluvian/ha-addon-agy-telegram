#!/usr/bin/env python3
"""
Unit & integration tests for 3D HTML rendering, sandboxed HA Ingress HTML Preview,
Vault Ingress CSRF/CSWSH hardening, Telegram streaming multipart & sendVideo upgrades,
and file:// URI unquoting.

Zero third-party dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "agy_telegram_bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

import html_render  # noqa: E402
import tg_api  # noqa: E402
import tg_format  # noqa: E402
import vault_broker  # noqa: E402
import vault_ingress  # noqa: E402


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_solid_png(width: int, height: int, rgb: tuple[int, int, int]) -> bytes:
    """Create a valid minimal RGB PNG image using Python stdlib zlib only."""
    r, g, b = rgb
    row = b"\x00" + bytes([r, g, b]) * width
    raw = row * height

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", crc)

    ihdr = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw, level=1))
        + _chunk(b"IEND", b"")
    )


async def _raw_http_request(port: int, raw_req: bytes) -> tuple[str, list[tuple[str, str]], bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(raw_req)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(), timeout=5.0)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    head_b, _, body = data.partition(b"\r\n\r\n")
    lines = head_b.decode("latin-1", errors="replace").split("\r\n")
    status_line = lines[0] if lines else ""
    headers: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return status_line, headers, body


class _MockCdpRenderServer:
    """In-process mock Chromium CDP HTTP + RFC 6455 WebSocket server for html_render tests."""

    def __init__(
        self,
        *,
        has_render_hook: bool = True,
        fail_on_frame: int | None = None,
        screenshot_fail_use_canvas_fallback: bool = False,
        frame_width: int = 160,
        frame_height: int = 128,
        create_context_mode: str = "ok",
    ) -> None:
        self.port = _find_free_port()
        self.has_render_hook = has_render_hook
        self.fail_on_frame = fail_on_frame
        self.screenshot_fail_use_canvas_fallback = screenshot_fail_use_canvas_fallback
        self.frame_width = frame_width
        self.frame_height = frame_height
        self.create_context_mode = create_context_mode

        self._server: asyncio.AbstractServer | None = None
        self.version_host_headers: list[str] = []
        self.ws_host_headers: list[str] = []
        self.calls: list[tuple[str, dict[str, Any], str | None]] = []
        self.render_progress_values: list[float] = []
        self.frame_idx = 0
        self.set_document_html: str = ""

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", self.port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    @staticmethod
    async def _ws_read_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
        head = await reader.readexactly(2)
        opcode = head[0] & 0x0F
        masked = bool(head[1] & 0x80)
        length = head[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await reader.readexactly(8))[0]
        mask_key = await reader.readexactly(4) if masked else b""
        data = await reader.readexactly(length) if length else b""
        if masked:
            data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
        return opcode, data

    @staticmethod
    async def _ws_send_text(writer: asyncio.StreamWriter, text: str) -> None:
        payload = text.encode("utf-8")
        hdr = bytearray([0x81])
        n = len(payload)
        if n < 126:
            hdr.append(n)
        elif n < 65536:
            hdr.append(126)
            hdr.extend(struct.pack("!H", n))
        else:
            hdr.append(127)
            hdr.extend(struct.pack("!Q", n))
        writer.write(bytes(hdr) + payload)
        await writer.drain()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req_line = (await reader.readline()).decode("latin-1").strip()
            if not req_line:
                return
            parts = req_line.split(" ")
            path = parts[1] if len(parts) >= 2 else "/"
            hdrs: dict[str, str] = {}
            while True:
                ln = await reader.readline()
                if ln in (b"\r\n", b"\n", b""):
                    break
                if b":" in ln:
                    k, v = ln.decode("latin-1").split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()

            if path == "/json/version":
                self.version_host_headers.append(hdrs.get("host", ""))
                body = json.dumps(
                    {"webSocketDebuggerUrl": f"ws://localhost:{self.port}/devtools/browser/mock-guid"}
                ).encode("utf-8")
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
                await writer.drain()
                return

            if hdrs.get("upgrade", "").lower() == "websocket":
                self.ws_host_headers.append(hdrs.get("host", ""))
                key = hdrs["sec-websocket-key"]
                accept = base64.b64encode(
                    hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                ).decode("ascii")
                writer.write(
                    f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
                )
                await writer.drain()

                while True:
                    try:
                        op, data = await self._ws_read_frame(reader)
                    except (asyncio.IncompleteReadError, ConnectionResetError):
                        break
                    if op == 0x8:
                        break
                    if op != 0x1:
                        continue
                    msg = json.loads(data.decode("utf-8"))
                    req_id = msg.get("id")
                    method = str(msg.get("method") or "")
                    params = msg.get("params") or {}
                    sess_id = msg.get("sessionId")
                    self.calls.append((method, params, sess_id))

                    # Emit an unsolicited event occasionally to verify multiplexer skips events
                    if method == "Page.setDocumentContent":
                        self.set_document_html = str(params.get("html") or "")
                        await self._ws_send_text(
                            writer,
                            json.dumps({"method": "Page.loadEventFired", "params": {"timestamp": 1.0}}),
                        )

                    resp: dict[str, Any] = {"id": req_id, "result": {}}
                    if method == "Target.createBrowserContext":
                        if self.create_context_mode == "error":
                            resp = {"id": req_id, "error": {"code": -32000, "message": "Incognito context disabled"}}
                        elif self.create_context_mode == "empty":
                            resp["result"] = {}
                        else:
                            resp["result"] = {"browserContextId": "ctx-incognito-1"}
                    elif method == "Target.createTarget":
                        resp["result"] = {"targetId": "tgt-render-1"}
                    elif method == "Target.attachToTarget":
                        resp["result"] = {"sessionId": "sess-flat-1"}
                    elif method == "Page.getFrameTree":
                        resp["result"] = {"frameTree": {"frame": {"id": "frame-root-1"}}}
                    elif method == "Runtime.evaluate":
                        expr = str(params.get("expression") or "")
                        if "typeof window.__renderAt" in expr:
                            resp["result"] = {"result": {"type": "boolean", "value": self.has_render_hook}}
                        elif "window.__renderAt(" in expr:
                            m = re.search(r"window\.__renderAt\(([0-9.]+)\)", expr)
                            if m:
                                self.render_progress_values.append(float(m.group(1)))
                            resp["result"] = {"result": {"type": "boolean", "value": True}}
                        elif "toDataURL" in expr:
                            png = _make_solid_png(self.frame_width, self.frame_height, (40, 180, 90))
                            resp["result"] = {
                                "result": {"type": "string", "value": base64.b64encode(png).decode("ascii")}
                            }
                        else:
                            resp["result"] = {"result": {"type": "boolean", "value": True}}
                    elif method == "Page.captureScreenshot":
                        cur = self.frame_idx
                        self.frame_idx += 1
                        if self.fail_on_frame is not None and cur == self.fail_on_frame:
                            resp = {"id": req_id, "error": {"code": -32000, "message": "Simulated capture failure"}}
                        elif self.screenshot_fail_use_canvas_fallback:
                            resp = {"id": req_id, "error": {"code": -32000, "message": "Compositor stalled"}}
                        else:
                            c = (cur * 40) % 255
                            png = _make_solid_png(self.frame_width, self.frame_height, (c, 120, 220))
                            resp["result"] = {"data": base64.b64encode(png).decode("ascii")}

                    await self._ws_send_text(writer, json.dumps(resp))
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class TestPreviewStore(unittest.TestCase):
    def test_register_bounds_eviction_ttl_and_validation(self) -> None:
        store = vault_ingress.PreviewStore(
            max_items=3,
            max_item_bytes=2048,
            max_total_bytes=3000,
            ttl_sec=60.0,
            recent_window_sec=10.0,
        )
        # Invalid inputs rejected
        with self.assertRaises(ValueError):
            store.register(b"")
        with self.assertRaises(ValueError):
            store.register(b"x" * 2049)

        # Filename sanitization + opaque ID format
        e1 = store.register(b"<h1>One</h1>" + b" " * 1000, filename='../../evil"name', title="Step 1\nGuide")
        self.assertRegex(e1.preview_id, vault_ingress.PREVIEW_ID_RE)
        self.assertEqual(e1.filename, "evil_name.html")
        self.assertEqual(e1.title, "Step 1 Guide")
        self.assertIs(store.get(e1.preview_id), e1)

        # Reject malformed / traversal IDs
        self.assertIsNone(store.get("../etc/passwd"))
        self.assertIsNone(store.get("short"))
        self.assertIsNone(store.get("a" * 16 + "/b"))

        # Total-bytes FIFO eviction (e1=1012 + e2=1200 = 2212 <= 3000; adding e3=1200 evicts e1)
        e2 = store.register(b"B" * 1200, filename="two.html", title="Two")
        e3 = store.register(b"C" * 1200, filename="three.html", title="Three")
        self.assertIsNone(store.get(e1.preview_id))
        self.assertIsNotNone(store.get(e2.preview_id))
        self.assertIsNotNone(store.get(e3.preview_id))
        self.assertLessEqual(store.total_bytes, 3000)

        # Item-count FIFO eviction (max_items=3)
        e4 = store.register(b"D" * 100, filename="four.html")
        e5 = store.register(b"E" * 100, filename="five.html")
        active = store.list_active()
        self.assertEqual(len(active), 3)
        # Newest-first ordering & never exposes raw html_bytes
        self.assertEqual([a["id"] for a in active], [e5.preview_id, e4.preview_id, e3.preview_id])
        self.assertNotIn("html_bytes", active[0])
        self.assertIsNotNone(store.latest_recent())
        self.assertIsNone(store.latest_recent(window_sec=0.0))

        # TTL expiration sweeps cleanly
        short_store = vault_ingress.PreviewStore(ttl_sec=1.0)
        ex = short_store.register(b"<p>ephemeral</p>", filename="exp.html")
        # Force expiry via internal timestamp check using sweep
        with short_store._lock:
            short_store._sweep_locked(now=ex.expires_at + 1.0)
        self.assertEqual(short_store.list_active(), [])
        self.assertEqual(short_store.total_bytes, 0)


class TestVaultIngressPreviewAndHardening(unittest.IsolatedAsyncioTestCase):
    async def test_preview_csp_download_404_and_origin_cswsh_guards(self) -> None:
        ttyd_port = _find_free_port()
        ingress_port = _find_free_port()
        ttyd_seen: list[str] = []

        async def _mock_ttyd(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                req = (await reader.readline()).decode("latin-1").strip()
                path = req.split(" ")[1] if len(req.split(" ")) >= 2 else "/"
                ttyd_seen.append(path)
                hdrs: dict[str, str] = {}
                while True:
                    ln = await reader.readline()
                    if ln in (b"\r\n", b"\n", b""):
                        break
                    if b":" in ln:
                        k, v = ln.decode("latin-1").split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                if hdrs.get("upgrade", "").lower() == "websocket":
                    key = hdrs["sec-websocket-key"]
                    acc = base64.b64encode(
                        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                    ).decode("ascii")
                    writer.write(
                        f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode()
                    )
                    await writer.drain()
                    try:
                        op, payload = await _MockCdpRenderServer._ws_read_frame(reader)
                        if op == 0x1:
                            await _MockCdpRenderServer._ws_send_text(writer, "OK:" + payload.decode("utf-8"))
                    except (asyncio.IncompleteReadError, ConnectionResetError):
                        pass
                else:
                    body = f"TTYD:{path}".encode("utf-8")
                    writer.write(
                        f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                        + body
                    )
                    await writer.drain()
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        ttyd_srv = await asyncio.start_server(_mock_ttyd, "127.0.0.1", ttyd_port)
        broker = vault_broker.VaultBroker(
            bws=vault_broker.BwsClient(),
            cdp=vault_broker.CdpCredentialInjector(""),
        )
        ingress = vault_ingress.VaultIngressServer(
            broker,
            listen_host="127.0.0.1",
            listen_port=ingress_port,
            ttyd_host="127.0.0.1",
            ttyd_port=ttyd_port,
        )
        await ingress.start()

        try:
            # 1. Verify VAULT_UI_HTML sandbox attributes (STRICTLY no allow-same-origin!)
            m_iframe = re.search(r'<iframe\s+id="preview-frame"[^>]*>', vault_ingress.VAULT_UI_HTML)
            self.assertIsNotNone(m_iframe)
            iframe_tag = m_iframe.group(0)
            self.assertIn('sandbox="allow-scripts"', iframe_tag)
            self.assertIn('referrerpolicy="no-referrer"', iframe_tag)
            for forbidden in ("allow-same-origin", "allow-top-navigation", "allow-forms", "allow-popups", "allow-modals"):
                self.assertNotIn(forbidden, iframe_tag)

            # 2. Register an interactive 3D HTML snapshot & verify GET /preview/<id>
            sample_html = b"<!doctype html><html><body><canvas id='c'></canvas><script>window.__ok=1;</script></body></html>"
            entry = ingress.previews.register(
                sample_html,
                filename="wrap_3d.html",
                title="3D Box Wrap <script>alert(1)</script>",
            )

            st, hdrs, body = await _raw_http_request(
                ingress_port,
                f"GET /preview/{entry.preview_id} HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nConnection: close\r\n\r\n".encode(),
            )
            self.assertIn("200 OK", st)
            self.assertEqual(body, sample_html)
            csp_headers = [v for k, v in hdrs if k.lower() == "content-security-policy"]
            # Must emit EXACTLY ONE CSP header (no duplicate conflicting CSP!)
            self.assertEqual(len(csp_headers), 1)
            self.assertEqual(csp_headers[0], vault_ingress.PREVIEW_CSP)
            self.assertIn("sandbox allow-scripts", csp_headers[0])
            self.assertIn("connect-src 'none'", csp_headers[0])
            self.assertIn("form-action 'none'", csp_headers[0])
            self.assertNotIn("allow-same-origin", csp_headers[0])

            # 3. ?download=1 forces octet-stream attachment download with strict CSP
            st_dl, hdrs_dl, body_dl = await _raw_http_request(
                ingress_port,
                f"GET /preview/{entry.preview_id}?download=1 HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nConnection: close\r\n\r\n".encode(),
            )
            self.assertIn("200 OK", st_dl)
            self.assertEqual(body_dl, sample_html)
            hdrs_dl_map = {k.lower(): v for k, v in hdrs_dl}
            self.assertEqual(hdrs_dl_map.get("content-type"), "application/octet-stream")
            self.assertIn('attachment; filename="wrap_3d.html"', hdrs_dl_map.get("content-disposition", ""))
            self.assertEqual([v for k, v in hdrs_dl if k.lower() == "content-security-policy"], [vault_ingress.PREVIEW_CSP])

            # 4. Preview miss / traversal returns 404 and NEVER falls through to ttyd!
            for bad_preview in (
                "/preview",
                "/preview/",
                "/preview/nonexistent_id_123456",
                "/preview/../../etc/passwd",
            ):
                st_404, _h, _b = await _raw_http_request(
                    ingress_port,
                    f"GET {bad_preview} HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nConnection: close\r\n\r\n".encode(),
                )
                self.assertIn("404 Not Found", st_404, f"Expected 404 for {bad_preview}, got {st_404}")
            self.assertEqual(ttyd_seen, [], "Preview misses must NEVER fall through to ttyd!")

            # 5. GET /api/preview/list and /api/vault/status expose non-sensitive preview metadata
            st_pl, _h, b_pl = await _raw_http_request(
                ingress_port,
                f"GET /api/preview/list HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nConnection: close\r\n\r\n".encode(),
            )
            self.assertIn("200 OK", st_pl)
            pl_json = json.loads(b_pl.decode("utf-8"))
            self.assertTrue(pl_json["ok"])
            self.assertTrue(pl_json["latest_recent"])
            self.assertEqual(pl_json["previews"][0]["id"], entry.preview_id)
            self.assertNotIn("html_bytes", pl_json["previews"][0])

            st_vs, _h, b_vs = await _raw_http_request(
                ingress_port,
                f"GET /api/vault/status HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nConnection: close\r\n\r\n".encode(),
            )
            self.assertIn("200 OK", st_vs)
            vs_json = json.loads(b_vs.decode("utf-8"))
            self.assertTrue(vs_json["latest_preview_recent"])
            self.assertEqual(vs_json["previews"][0]["id"], entry.preview_id)

            # 6. Origin: null and Sec-Fetch-Site: cross-site rejected on /api/vault/* and /api/preview/*
            for api_req in (
                f"GET /api/vault/status HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nOrigin: null\r\nConnection: close\r\n\r\n",
                f"GET /api/preview/list HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nOrigin: null\r\nConnection: close\r\n\r\n",
                f"POST /api/vault/save HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nOrigin: null\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                f"POST /api/vault/save HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            ):
                st_rej, _h, _b = await _raw_http_request(ingress_port, api_req.encode())
                self.assertIn("403 Forbidden", st_rej)

            # 7. Non-JSON POST to /api/vault/* rejected with 415 Unsupported Media Type
            st_415, _h, _b = await _raw_http_request(
                ingress_port,
                (
                    f"POST /api/vault/save HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\n"
                    "Content-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                ).encode(),
            )
            self.assertIn("415 Unsupported Media Type", st_415)

            # 8. WebSocket upgrades with Origin: null or Sec-Fetch-Site: cross-site blocked BEFORE ttyd
            ws_key = base64.b64encode(b"0123456789abcdef").decode("ascii")
            for bad_ws_path, bad_hdr in (
                ("/terminal/ws", "Origin: null"),
                ("/terminal/ws", "Sec-Fetch-Site: cross-site"),
                ("/ws", "Origin: null"),
            ):
                st_ws, _h, _b = await _raw_http_request(
                    ingress_port,
                    (
                        f"GET {bad_ws_path} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{ingress_port}\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\n"
                        "Sec-WebSocket-Version: 13\r\n"
                        f"{bad_hdr}\r\n\r\n"
                    ).encode(),
                )
                self.assertIn("403 Forbidden", st_ws, f"Expected 403 on {bad_ws_path} ({bad_hdr})")
            self.assertEqual(ttyd_seen, [], "Blocked WS upgrades must never reach ttyd!")

            # 9. Legitimate same-origin WebSocket upgrade to /terminal/ws succeeds
            reader, writer = await asyncio.open_connection("127.0.0.1", ingress_port)
            try:
                writer.write(
                    (
                        f"GET /terminal/ws HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{ingress_port}\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\n"
                        "Sec-WebSocket-Version: 13\r\n"
                        "Origin: https://example.com\r\n"
                        "Sec-Fetch-Site: same-origin\r\n\r\n"
                    ).encode()
                )
                await writer.drain()
                st_ok = (await asyncio.wait_for(reader.readline(), timeout=3.0)).decode("latin-1")
                self.assertIn("101", st_ok)
                while True:
                    ln = await reader.readline()
                    if ln in (b"\r\n", b"\n", b""):
                        break
                self.assertEqual(ttyd_seen, ["/ws"])
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            await ingress.stop()
            ttyd_srv.close()
            await ttyd_srv.wait_closed()


class TestHtmlRenderToMp4(unittest.IsolatedAsyncioTestCase):
    async def test_deterministic_render_with_real_ffmpeg_and_strict_cdp_isolation(self) -> None:
        mock_cdp = _MockCdpRenderServer(has_render_hook=True, frame_width=160, frame_height=128)
        await mock_cdp.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                src_html = td_p / "wrap_3d.html"
                out_mp4 = td_p / "wrap_timelapse.mp4"
                src_html.write_text(
                    "<!doctype html><html><body><canvas id='c'></canvas>"
                    "<script>window.__renderAt = p => {};</script></body></html>",
                    encoding="utf-8",
                )

                # Use real ffmpeg if installed, else fake ffmpeg stub that verifies env stripping
                has_ffmpeg = shutil.which("ffmpeg") is not None
                if has_ffmpeg:
                    res = await html_render.render_html_to_mp4(
                        src_html,
                        out_mp4,
                        width=160,
                        height=128,
                        fps=5,
                        duration=1.0,
                        cdp_url=f"http://127.0.0.1:{mock_cdp.port}",
                    )
                    self.assertTrue(res["ok"])
                    self.assertEqual(res["mode"], "deterministic")
                    self.assertEqual(res["frames"], 5)
                    self.assertTrue(out_mp4.is_file() and out_mp4.stat().st_size > 0)

                    # Verify Telegram mobile compatibility via ffprobe (h264 + yuv420p + exact dims)
                    if shutil.which("ffprobe"):
                        probe = subprocess.run(
                            [
                                "ffprobe",
                                "-v",
                                "error",
                                "-select_streams",
                                "v:0",
                                "-show_entries",
                                "stream=codec_name,pix_fmt,width,height",
                                "-of",
                                "json",
                                str(out_mp4),
                            ],
                            capture_output=True,
                            text=True,
                            check=True,
                        )
                        s = json.loads(probe.stdout)["streams"][0]
                        self.assertEqual(s["codec_name"], "h264")
                        self.assertEqual(s["pix_fmt"], "yuv420p")
                        self.assertEqual(s["width"], 160)
                        self.assertEqual(s["height"], 128)

                # Verify CDP isolation & cleanup sequence
                methods = [m for m, _p, _s in mock_cdp.calls]
                self.assertEqual(mock_cdp.version_host_headers, [f"localhost:{mock_cdp.port}"])
                self.assertEqual(mock_cdp.ws_host_headers, [f"localhost:{mock_cdp.port}"])
                self.assertIn("Target.createBrowserContext", methods)
                self.assertIn("Target.createTarget", methods)
                self.assertIn("Target.attachToTarget", methods)
                self.assertIn("Network.setBlockedURLs", methods)
                self.assertIn("Page.setDocumentContent", methods)
                self.assertIn("Target.closeTarget", methods)
                self.assertIn("Target.disposeBrowserContext", methods)
                self.assertIn("window.__renderAt", mock_cdp.set_document_html)

                # Verify exact incognito context & blocked URLs parameters
                ctx_params = [p for m, p, _s in mock_cdp.calls if m == "Target.createBrowserContext"][0]
                self.assertEqual(ctx_params, {"disposeOnDetach": True})
                tgt_params = [p for m, p, _s in mock_cdp.calls if m == "Target.createTarget"][0]
                self.assertEqual(tgt_params["url"], "about:blank")
                self.assertEqual(tgt_params["browserContextId"], "ctx-incognito-1")
                blk_params = [p for m, p, _s in mock_cdp.calls if m == "Network.setBlockedURLs"][0]
                self.assertEqual(
                    blk_params["urls"], ["http://*", "https://*", "ws://*", "wss://*", "file://*"]
                )
                # Deterministic progress sweep 0.0 -> 1.0
                self.assertEqual(len(mock_cdp.render_progress_values), 5)
                self.assertAlmostEqual(mock_cdp.render_progress_values[0], 0.0)
                self.assertAlmostEqual(mock_cdp.render_progress_values[-1], 1.0)
        finally:
            await mock_cdp.stop()

    async def test_fail_closed_when_create_browser_context_fails_or_returns_empty(self) -> None:
        for ctx_mode in ("error", "empty"):
            with self.subTest(create_context_mode=ctx_mode):
                mock_cdp = _MockCdpRenderServer(create_context_mode=ctx_mode)
                await mock_cdp.start()
                try:
                    with tempfile.TemporaryDirectory() as td:
                        td_p = Path(td)
                        src = td_p / "x.html"
                        out = td_p / "x.mp4"
                        src.write_text("<html><body>test</body></html>", encoding="utf-8")
                        with self.assertRaises(html_render.HtmlRenderError) as ctx:
                            await html_render.render_html_to_mp4(
                                src,
                                out,
                                width=160,
                                height=128,
                                fps=5,
                                duration=1.0,
                                cdp_url=f"http://127.0.0.1:{mock_cdp.port}",
                            )
                        self.assertIn("default browser profile", str(ctx.exception).lower())
                        called_methods = [m for m, _p, _s in mock_cdp.calls]
                        self.assertIn("Target.createBrowserContext", called_methods)
                        self.assertNotIn("Target.createTarget", called_methods)
                finally:
                    await mock_cdp.stop()

    async def test_finally_cleanup_on_mid_render_error_and_canvas_fallback_and_stripped_env(self) -> None:
        # 1. Mid-render error still closes target and disposes incognito browser context
        mock_err = _MockCdpRenderServer(has_render_hook=True, fail_on_frame=1, frame_width=160, frame_height=128)
        await mock_err.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                src = td_p / "a.html"
                out = td_p / "a.mp4"
                src.write_text("<html><body>x</body></html>", encoding="utf-8")
                fake_ff = td_p / "fake_ffmpeg.py"
                fake_ff.write_text(
                    "#!/usr/bin/env python3\n"
                    "import sys\n"
                    "data = sys.stdin.buffer.read()\n"
                    "open(sys.argv[-1], 'wb').write(data or b'MP4')\n",
                    encoding="utf-8",
                )
                os.chmod(fake_ff, 0o755)
                with self.assertRaises(html_render.HtmlRenderError):
                    await html_render.render_html_to_mp4(
                        src,
                        out,
                        width=160,
                        height=128,
                        fps=3,
                        duration=1.0,
                        cdp_url=f"http://127.0.0.1:{mock_err.port}",
                        ffmpeg_bin=str(fake_ff),
                        image_format="jpeg",
                    )
                methods = [m for m, _p, _s in mock_err.calls]
                self.assertIn("Target.closeTarget", methods)
                self.assertIn("Target.disposeBrowserContext", methods)
        finally:
            await mock_err.stop()

        # 2. Timed fallback (no __renderAt) + canvas.toDataURL fallback + stripped ffmpeg env
        mock_fb = _MockCdpRenderServer(
            has_render_hook=False,
            screenshot_fail_use_canvas_fallback=True,
            frame_width=160,
            frame_height=128,
        )
        await mock_fb.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                src = td_p / "b.html"
                out = td_p / "b.mp4"
                env_dump = td_p / "env.json"
                src.write_text("<html><body><canvas></canvas></body></html>", encoding="utf-8")
                fake_ff = td_p / "fake_ffmpeg.py"
                fake_ff.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    f"open({str(env_dump)!r}, 'w').write(json.dumps(dict(os.environ)))\n"
                    "data = sys.stdin.buffer.read()\n"
                    "open(sys.argv[-1], 'wb').write(data)\n",
                    encoding="utf-8",
                )
                os.chmod(fake_ff, 0o755)

                old_tok = os.environ.get("TELEGRAM_BOT_TOKEN")
                old_bws = os.environ.get("BWS_ACCESS_TOKEN")
                old_sup = os.environ.get("SUPERVISOR_TOKEN")
                os.environ["TELEGRAM_BOT_TOKEN"] = "12345678:FAKE_SECRET_TOKEN_FOR_STRIP_TEST"
                os.environ["BWS_ACCESS_TOKEN"] = "FAKE_BWS_SECRET_TOKEN"
                os.environ["SUPERVISOR_TOKEN"] = "FAKE_SUPERVISOR_SECRET"
                try:
                    res = await html_render.render_html_to_mp4(
                        src,
                        out,
                        width=160,
                        height=128,
                        fps=4,
                        duration=0.5,
                        cdp_url=f"http://127.0.0.1:{mock_fb.port}",
                        ffmpeg_bin=str(fake_ff),
                    )
                finally:
                    for k, prev in (
                        ("TELEGRAM_BOT_TOKEN", old_tok),
                        ("BWS_ACCESS_TOKEN", old_bws),
                        ("SUPERVISOR_TOKEN", old_sup),
                    ):
                        if prev is None:
                            os.environ.pop(k, None)
                        else:
                            os.environ[k] = prev

                self.assertTrue(res["ok"])
                self.assertEqual(res["mode"], "timed")
                self.assertEqual(res["frames"], 2)
                self.assertTrue(out.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
                ff_env = json.loads(env_dump.read_text(encoding="utf-8"))
                self.assertNotIn("TELEGRAM_BOT_TOKEN", ff_env)
                self.assertNotIn("BWS_ACCESS_TOKEN", ff_env)
                self.assertNotIn("SUPERVISOR_TOKEN", ff_env)
        finally:
            await mock_fb.stop()

    async def test_caps_and_missing_cdp_url_graceful_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src = td_p / "c.html"
            out = td_p / "c.mp4"
            src.write_text("<html><body>hi</body></html>", encoding="utf-8")

            # Hard caps rejected
            for bad_kwargs in (
                {"width": 1920},
                {"height": 1080},
                {"width": 64},
                {"fps": 60},
                {"duration": 45.0},
                {"fps": 30, "duration": 25.0},  # 750 > 600 frames
            ):
                with self.assertRaises(ValueError):
                    await html_render.render_html_to_mp4(
                        src, out, cdp_url="http://127.0.0.1:9222", **bad_kwargs
                    )

            # Unset CHROMIUM_CDP_URL -> clear HtmlRenderError & CLI exits 1 cleanly
            with self.assertRaises(html_render.HtmlRenderError) as ctx:
                await html_render.render_html_to_mp4(src, out, cdp_url="")
            self.assertIn("CHROMIUM_CDP_URL", str(ctx.exception))

            clean_env = {k: v for k, v in os.environ.items() if k != "CHROMIUM_CDP_URL"}
            proc = subprocess.run(
                [sys.executable, str(BRIDGE_DIR / "html_render.py"), str(src), str(out)],
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            err_json = json.loads(proc.stderr)
            self.assertFalse(err_json["ok"])
            self.assertIn("CHROMIUM_CDP_URL", err_json["error"])


class TestTelegramApiStreamingAndSendVideo(unittest.IsolatedAsyncioTestCase):
    def test_streaming_multipart_chunks_exact_length_reset_and_escaping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            big_path = Path(td) / 'weird\\name"clip.mp4'
            # 200 KiB payload (> 3 x 64 KiB chunks)
            payload = (b"0123456789ABCDEF" * 12800)
            big_path.write_bytes(payload)

            stream = tg_api._MultipartStream(
                {"chat_id": 99, "supports_streaming": True, "width": 720, "height": 720},
                {"video": (big_path.name, big_path, "video/mp4")},
                boundary="TESTBOUNDARY",
            )
            try:
                read_chunks: list[bytes] = []
                while True:
                    c = stream.read(65536)
                    if not c:
                        break
                    self.assertLessEqual(len(c), 65536)
                    read_chunks.append(c)
                full_1 = b"".join(read_chunks)
                self.assertEqual(len(full_1), stream.content_length)
                # Ensure streaming actually required multiple reads (never read all at once)
                self.assertGreaterEqual(len(read_chunks), 4)
                # Backslash and quote escaped in filename header
                self.assertIn(b'filename="weird_name_clip.mp4"', full_1)
                self.assertIn(b"Content-Type: video/mp4\r\n\r\n", full_1)
                self.assertIn(payload, full_1)

                # Reset replays byte-for-byte identically (for keep-alive reconnect retry)
                stream.reset()
                full_2 = stream.read(-1)
                self.assertEqual(full_2, full_1)
            finally:
                stream.close()

    def test_mime_fallbacks_and_dynamic_upload_timeout(self) -> None:
        self.assertEqual(tg_api._guess_mime_type("guide.html"), "text/html")
        self.assertEqual(tg_api._guess_mime_type("clip.mp4"), "video/mp4")
        self.assertEqual(tg_api._guess_mime_type("clip.webm"), "video/webm")
        self.assertEqual(tg_api._guess_mime_type("voice.ogg"), "audio/ogg")
        self.assertEqual(tg_api._guess_mime_type("voice.oga"), "audio/ogg")
        self.assertEqual(tg_api._guess_mime_type("pic.webp"), "image/webp")
        self.assertEqual(tg_api._guess_mime_type("track.m4a"), "audio/mp4")

        t_small = tg_api._compute_upload_timeout({"doc": ("a.txt", b"hi", "text/plain")})
        self.assertAlmostEqual(t_small, 60.0, places=3)
        t_large = tg_api._compute_upload_timeout(
            {"video": ("big.mp4", b"x" * (20 * 1024 * 1024), "video/mp4")}
        )
        self.assertAlmostEqual(t_large, 140.0, places=1)
        t_capped = tg_api._compute_upload_timeout(
            {"video": ("huge.mp4", b"x" * (100 * 1024 * 1024), "video/mp4")}
        )
        self.assertEqual(t_capped, 300.0)
        self.assertEqual(
            tg_api._compute_upload_timeout({"doc": ("a.txt", b"hi", "text/plain")}, explicit_timeout=95.0),
            95.0,
        )

    async def test_send_video_metadata_thumbnail_streaming_and_path_passthrough(self) -> None:
        api = tg_api.TelegramAPI("12345:TOKEN")
        recorded: list[tuple[str, dict[str, Any], dict[str, Any], float | None]] = []

        async def _fake_multipart(
            method: str,
            fields: dict[str, Any],
            files: dict[str, Any],
            timeout: float | None = None,
        ) -> dict[str, Any]:
            recorded.append((method, dict(fields), dict(files), timeout))
            return {"ok": True, "result": {"message_id": 77}}

        api.call_multipart = _fake_multipart  # type: ignore[method-assign]

        with tempfile.TemporaryDirectory() as td:
            vid = Path(td) / "timelapse.mp4"
            vid.write_bytes(b"FAKE_MP4_STREAM")
            thumb = ("thumb.jpg", b"\xff\xd8\xffTHUMB", "image/jpeg")

            res = await api.send_video(
                42,
                vid,
                caption="3D Wrap",
                duration=12,
                width=720,
                height=720,
                thumbnail=thumb,
            )
            self.assertEqual(res["message_id"], 77)
            method, fields, files, timeout = recorded[0]
            self.assertEqual(method, "sendVideo")
            self.assertEqual(fields["duration"], 12)
            self.assertEqual(fields["width"], 720)
            self.assertEqual(fields["height"], 720)
            self.assertIs(fields["supports_streaming"], True)
            self.assertEqual(fields["thumbnail"], "attach://thumb_file")
            # Disk Path stays a Path (not read into bytes prematurely!)
            self.assertIsInstance(files["video"][1], Path)
            self.assertEqual(files["video"][2], "video/mp4")
            self.assertEqual(files["thumb_file"], thumb)
            self.assertGreaterEqual(timeout or 0.0, 60.0)

            # Explicit supports_streaming=False respected and no thumbnail part added when omitted
            await api.send_video(42, ("clip.mp4", b"DATA", "video/mp4"), supports_streaming=False)
            self.assertIs(recorded[1][1]["supports_streaming"], False)
            self.assertEqual(list(recorded[1][2].keys()), ["video"])
        api.close()


class TestTgFormatFileUnquoteAndMediaSkill(unittest.TestCase):
    def test_extract_outbound_media_unquotes_file_uris(self) -> None:
        md = (
            "Done!\n"
            "[[send_document:file:///workspace/my%203D%20guide%20%28v2%29.html | 3D Guide]]\n"
            "[[send_video:file://localhost/workspace/wrap%20timelapse.mp4 | Timelapse]]\n"
            "![Step 1](file:///workspace/step%201%20preview.png)\n"
        )
        cleaned, items = tg_format.extract_outbound_media(md)
        self.assertEqual(cleaned, "Done!")
        self.assertEqual(
            items,
            [
                ("document", "/workspace/my 3D guide (v2).html", "3D Guide"),
                ("video", "/workspace/wrap timelapse.mp4", "Timelapse"),
                ("photo", "/workspace/step 1 preview.png", "Step 1"),
            ],
        )

    def test_media_skill_exists_and_documents_workflow(self) -> None:
        skill_path = BRIDGE_DIR / "media_skill.md"
        self.assertTrue(skill_path.is_file())
        text = skill_path.read_text(encoding="utf-8")
        self.assertIn("name: interactive-media", text)
        self.assertIn("[[send_video:", text)
        self.assertIn("[[send_document:", text)
        self.assertIn("render-html-video", text)
        self.assertIn("window.__renderAt", text)
        self.assertIn("connect-src 'none'", text)
        self.assertIn("sk-", text)


if __name__ == "__main__":
    unittest.main()
