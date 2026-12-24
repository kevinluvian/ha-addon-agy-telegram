#!/usr/bin/env python3
"""
Standalone HTML Animation -> Telegram-Ready MP4 Renderer (Python 3.11+ stdlib only).

Renders self-contained interactive 3D/2D HTML files into inline-playable H.264
`yuv420p` `+faststart` MP4 timelapses using an existing Chromium Chrome DevTools
Protocol (CDP) endpoint (`CHROMIUM_CDP_URL`) and `ffmpeg` via stdin piping
(zero temporary frame files written to disk).

Security & isolation invariants:
- Zero third-party Python dependencies.
- Runs inside a disposable incognito CDP `BrowserContext` (`disposeOnDetach: true`)
  and closes both the target and context in `finally:` — never touches the user's
  logged-in tabs, cookies, or profile.
- Blocks all outbound HTTP/HTTPS/WS network requests during rendering by default
  (`Network.setBlockedURLs`) so local HTML stays air-gapped.
- Runs `ffmpeg` with `-protocol_whitelist file,pipe`, stripped environment (no
  tokens/secrets), and strict resolution/FPS/duration/frame/timeout caps.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import secrets
import shutil
import struct
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

MIN_DIM = 128
MAX_WIDTH = 1280
MAX_HEIGHT = 720
MAX_FPS = 30
MAX_DURATION_SEC = 30.0
MAX_FRAMES = 600
MAX_HTML_BYTES = 10 * 1024 * 1024  # 10 MiB input HTML cap
DEFAULT_FRAME_TIMEOUT_SEC = 8.0
DEFAULT_TOTAL_TIMEOUT_SEC = 90.0

_BLOCKED_NETWORK_URLS: list[str] = [
    "http://*",
    "https://*",
    "ws://*",
    "wss://*",
    "file://*",
]


class HtmlRenderError(RuntimeError):
    """Sanitized HTML-to-MP4 rendering error."""


def _stripped_ffmpeg_env() -> dict[str, str]:
    """Return a minimal environment for ffmpeg with zero bridge/vault/HA tokens."""
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": "/tmp",
    }


def _rewrite_cdp_ws_url(cdp_url: str, raw_ws_url: str) -> str:
    """Rewrite Chromium's returned ws://localhost:9222/... to match cdp_url host:port."""
    base = urllib.parse.urlparse(cdp_url)
    target = urllib.parse.urlparse(raw_ws_url)
    scheme = "wss" if base.scheme == "https" else "ws"
    netloc = base.netloc or target.netloc
    path = target.path or "/"
    query = f"?{target.query}" if target.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def _fetch_browser_ws_url_sync(cdp_url: str, *, timeout: float = 5.0) -> str:
    """Query `/json/version` on Chromium CDP (with `Host: localhost:<port>`) for browser WS URL."""
    url = f"{cdp_url.rstrip('/')}/json/version"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HtmlRenderError(f"Invalid CHROMIUM_CDP_URL: {cdp_url!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "Host": f"localhost:{port}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        raise HtmlRenderError(f"Could not reach Chromium CDP at {cdp_url}: {exc}") from exc
    if not isinstance(data, dict):
        raise HtmlRenderError("Unexpected response from Chromium CDP /json/version.")
    raw_ws = str(data.get("webSocketDebuggerUrl") or "").strip()
    if not raw_ws:
        raise HtmlRenderError("Chromium CDP /json/version did not expose webSocketDebuggerUrl.")
    return _rewrite_cdp_ws_url(cdp_url, raw_ws)


class _CdpWebSocket:
    """Minimal RFC 6455 text WebSocket client using Python stdlib asyncio only."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        self._closed = False

    @classmethod
    async def connect(cls, ws_url: str, *, timeout: float = 10.0) -> "_CdpWebSocket":
        parsed = urllib.parse.urlparse(ws_url)
        if parsed.scheme not in ("ws", "wss"):
            raise HtmlRenderError(f"Unsupported CDP WebSocket scheme: {parsed.scheme!r}")
        host = parsed.hostname or "127.0.0.1"
        use_ssl = parsed.scheme == "wss"
        port = parsed.port or (443 if use_ssl else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=use_ssl if use_ssl else None),
                timeout=timeout,
            )
        except Exception as exc:
            raise HtmlRenderError(f"Failed connecting to Chromium CDP WebSocket: {exc}") from exc

        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        # Chromium rejects non-IP/non-localhost DNS Host headers (e.g. Docker add-on hostnames)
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
        try:
            writer.write(req)
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            status_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if b"101" not in status_line:
                writer.close()
                raise HtmlRenderError(
                    f"CDP WebSocket handshake rejected: {status_line.decode('latin-1', 'replace').strip()[:120]}"
                )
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
                raise HtmlRenderError("Invalid Sec-WebSocket-Accept from Chromium CDP.")
            return cls(reader, writer)
        except HtmlRenderError:
            raise
        except Exception as exc:
            try:
                writer.close()
            except Exception:
                pass
            raise HtmlRenderError(f"CDP WebSocket handshake failed: {exc}") from exc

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
        deadline = time.monotonic() + max(0.1, float(timeout))
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise asyncio.TimeoutError("CDP WebSocket read timed out")
            head = await asyncio.wait_for(self._reader.readexactly(2), timeout=rem)
            fin = bool(head[0] & 0x80)
            opcode = head[0] & 0x0F
            masked = bool(head[1] & 0x80)
            length = head[1] & 0x7F
            if length == 126:
                rem = max(0.05, deadline - time.monotonic())
                length = struct.unpack(
                    "!H", await asyncio.wait_for(self._reader.readexactly(2), timeout=rem)
                )[0]
            elif length == 127:
                rem = max(0.05, deadline - time.monotonic())
                length = struct.unpack(
                    "!Q", await asyncio.wait_for(self._reader.readexactly(8), timeout=rem)
                )[0]
            mask_key = b""
            if masked:
                rem = max(0.05, deadline - time.monotonic())
                mask_key = await asyncio.wait_for(self._reader.readexactly(4), timeout=rem)
            data = b""
            if length > 0:
                rem = max(0.05, deadline - time.monotonic())
                data = await asyncio.wait_for(self._reader.readexactly(length), timeout=rem)
            if masked:
                data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
            if opcode == 0x9:  # Ping -> Pong
                await self.send_frame(0xA, data)
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode == 0x8:  # Close
                raise HtmlRenderError("CDP WebSocket closed by Chromium.")
            if opcode in (0x0, 0x1):
                chunks.append(data)
                if fin:
                    return b"".join(chunks).decode("utf-8", errors="replace")

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            await self.send_frame(0x8, b"")
        except Exception:
            pass
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass


class _CdpSession:
    """Thin request/response multiplexer over a browser-level CDP WebSocket."""

    def __init__(self, ws: _CdpWebSocket) -> None:
        self._ws = ws
        self._msg_id = 0

    async def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        self._msg_id += 1
        req_id = self._msg_id
        payload: dict[str, Any] = {"id": req_id, "method": method, "params": params or {}}
        if session_id:
            payload["sessionId"] = session_id
        await self._ws.send_text(json.dumps(payload, ensure_ascii=False))
        deadline = time.monotonic() + max(0.1, float(timeout))
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise HtmlRenderError(f"CDP command {method} timed out after {timeout:.1f}s.")
            try:
                raw = await self._ws.recv_text(timeout=rem)
            except asyncio.TimeoutError as exc:
                raise HtmlRenderError(f"CDP command {method} timed out after {timeout:.1f}s.") from exc
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):
                continue
            if msg.get("id") == req_id:
                if "error" in msg:
                    err_obj = msg["error"]
                    err_txt = (
                        err_obj.get("message")
                        if isinstance(err_obj, dict)
                        else str(err_obj)
                    ) or "CDP error"
                    raise HtmlRenderError(f"CDP {method} failed: {err_txt}")
                res = msg.get("result")
                return res if isinstance(res, dict) else {}


def _validate_render_params(
    *,
    width: int,
    height: int,
    fps: int,
    duration: float,
    image_format: str,
    frame_timeout_sec: float,
    total_timeout_sec: float,
) -> tuple[int, int, int, float, int, str, float, float]:
    w = int(width)
    h = int(height)
    f = int(fps)
    dur = float(duration)
    fmt = (image_format or "png").strip().lower()
    if fmt == "jpg":
        fmt = "jpeg"

    if w < MIN_DIM or w > MAX_WIDTH:
        raise ValueError(f"width must be between {MIN_DIM} and {MAX_WIDTH} (got {w}).")
    if h < MIN_DIM or h > MAX_HEIGHT:
        raise ValueError(f"height must be between {MIN_DIM} and {MAX_HEIGHT} (got {h}).")
    # Ensure even dimensions for yuv420p H.264 compliance
    w = (w // 2) * 2
    h = (h // 2) * 2

    if f < 1 or f > MAX_FPS:
        raise ValueError(f"fps must be between 1 and {MAX_FPS} (got {f}).")
    if dur <= 0.0 or dur > MAX_DURATION_SEC:
        raise ValueError(f"duration must be > 0 and <= {MAX_DURATION_SEC}s (got {dur}).")
    total_frames = max(1, int(round(f * dur)))
    if total_frames > MAX_FRAMES:
        raise ValueError(
            f"Requested {total_frames} frames ({f} fps x {dur}s) exceeds hard limit of {MAX_FRAMES} frames."
        )
    if fmt not in ("png", "jpeg"):
        raise ValueError(f"Unsupported image_format {fmt!r} (expected 'png' or 'jpeg').")

    f_to = max(0.5, min(float(frame_timeout_sec), 30.0))
    t_to = max(1.0, min(float(total_timeout_sec), 180.0))
    return (w, h, f, dur, total_frames, fmt, f_to, t_to)


def build_ffmpeg_pipe_cmd(
    *,
    ffmpeg_bin: str,
    output_path: Path,
    width: int,
    height: int,
    fps: int,
    image_format: str = "png",
) -> list[str]:
    """Build hardened Telegram-compatible H.264 yuv420p +faststart ffmpeg command."""
    vcodec_in = "png" if image_format == "png" else "mjpeg"
    return [
        ffmpeg_bin,
        "-y",
        "-nostdin",
        "-hide_banner",
        "-loglevel",
        "error",
        "-protocol_whitelist",
        "file,pipe",
        "-f",
        "image2pipe",
        "-vcodec",
        vcodec_in,
        "-framerate",
        str(fps),
        "-i",
        "pipe:0",
        "-c:v",
        "libx264",
        "-preset",
        "veryfast",
        "-profile:v",
        "main",
        "-level",
        "3.1",
        "-crf",
        "22",
        "-pix_fmt",
        "yuv420p",
        "-vf",
        f"scale={width}:{height}:flags=lanczos,scale=trunc(iw/2)*2:trunc(ih/2)*2",
        "-movflags",
        "+faststart",
        "-an",
        str(output_path.resolve()),
    ]


async def render_html_to_mp4(
    html_path: str | Path,
    output_path: str | Path,
    *,
    width: int = 720,
    height: int = 720,
    fps: int = 20,
    duration: float = 12.0,
    image_format: str = "png",
    cdp_url: str | None = None,
    ffmpeg_bin: str = "ffmpeg",
    allow_network: bool = False,
    frame_timeout_sec: float = DEFAULT_FRAME_TIMEOUT_SEC,
    total_timeout_sec: float = DEFAULT_TOTAL_TIMEOUT_SEC,
) -> dict[str, Any]:
    """
    Render a standalone HTML animation to a Telegram-playable H.264 MP4 video.

    - Uses `window.__renderAt(progress)` (`0.0..1.0`) for frame-accurate deterministic
      timelapse rendering when defined by the page, falling back to timed capture.
    - Isolates execution inside a disposable incognito CDP `BrowserContext` with
      outbound HTTP/HTTPS/WS blocked by default.
    - Streams decoded frames straight into `ffmpeg`'s stdin pipe (no temp frame files).
    """
    t0 = time.monotonic()
    w, h, f, dur, total_frames, fmt, f_to, t_to = _validate_render_params(
        width=width,
        height=height,
        fps=fps,
        duration=duration,
        image_format=image_format,
        frame_timeout_sec=frame_timeout_sec,
        total_timeout_sec=total_timeout_sec,
    )

    src = Path(html_path).expanduser().resolve()
    if not src.is_file():
        raise HtmlRenderError(f"Input HTML file not found: {src}")
    html_size = src.stat().st_size
    if html_size <= 0:
        raise HtmlRenderError(f"Input HTML file is empty: {src}")
    if html_size > MAX_HTML_BYTES:
        raise HtmlRenderError(
            f"Input HTML file ({html_size} bytes) exceeds {MAX_HTML_BYTES} byte limit."
        )
    html_text = src.read_text(encoding="utf-8", errors="replace")

    out = Path(output_path).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)

    effective_cdp = (
        cdp_url if cdp_url is not None else os.environ.get("CHROMIUM_CDP_URL", "")
    ).strip().rstrip("/")
    if not effective_cdp:
        raise HtmlRenderError(
            "CHROMIUM_CDP_URL is not configured; cannot render HTML to MP4 via Chromium CDP. "
            "Deliver the standalone .html file (and interactive HA Preview) directly instead."
        )

    ffmpeg_resolved = shutil.which(ffmpeg_bin) or (ffmpeg_bin if Path(ffmpeg_bin).is_file() else None)
    if not ffmpeg_resolved:
        raise HtmlRenderError(f"ffmpeg binary not found ({ffmpeg_bin!r}).")

    total_deadline = t0 + t_to
    ws_url = await asyncio.to_thread(
        _fetch_browser_ws_url_sync,
        effective_cdp,
        timeout=min(5.0, max(0.5, total_deadline - time.monotonic())),
    )

    ws = await _CdpWebSocket.connect(
        ws_url,
        timeout=min(10.0, max(0.5, total_deadline - time.monotonic())),
    )
    cdp = _CdpSession(ws)
    ctx_id: str | None = None
    target_id: str | None = None
    ffmpeg_proc: asyncio.subprocess.Process | None = None
    stderr_task: asyncio.Task[None] | None = None
    captured_frames = 0
    mode = "timed"

    try:
        # 1. Create disposable incognito browser context so user tabs/cookies stay untouched (fail-closed)
        try:
            ctx_res = await cdp.call(
                "Target.createBrowserContext",
                {"disposeOnDetach": True},
                timeout=min(f_to, max(0.5, total_deadline - time.monotonic())),
            )
        except HtmlRenderError as exc:
            raise HtmlRenderError(
                f"Refused to render in default browser profile: isolated incognito BrowserContext creation failed ({exc})."
            ) from exc

        ctx_id = str(ctx_res.get("browserContextId") or "").strip() or None
        if not ctx_id:
            raise HtmlRenderError(
                "Refused to render in default browser profile: Chromium CDP returned no browserContextId."
            )

        create_params: dict[str, Any] = {
            "url": "about:blank",
            "browserContextId": ctx_id,
            "width": w,
            "height": h,
        }
        tgt_res = await cdp.call(
            "Target.createTarget",
            create_params,
            timeout=min(f_to, max(0.5, total_deadline - time.monotonic())),
        )
        target_id = str(tgt_res.get("targetId") or "").strip()
        if not target_id:
            raise HtmlRenderError("Chromium CDP failed to create isolated render target.")

        attach_res = await cdp.call(
            "Target.attachToTarget",
            {"targetId": target_id, "flatten": True},
            timeout=min(f_to, max(0.5, total_deadline - time.monotonic())),
        )
        session_id = str(attach_res.get("sessionId") or "").strip()
        if not session_id:
            raise HtmlRenderError("Chromium CDP failed to attach flattened session.")

        async def _page_call(
            method: str, params: dict[str, Any] | None = None, *, timeout: float | None = None
        ) -> dict[str, Any]:
            rem = total_deadline - time.monotonic()
            if rem <= 0:
                raise HtmlRenderError(f"Total render timeout ({t_to:.0f}s) exceeded.")
            eff_to = min(timeout if timeout is not None else f_to, rem)
            return await cdp.call(method, params, session_id=session_id, timeout=eff_to)

        async def _eval_val(
            expression: str, *, await_promise: bool = False, timeout: float | None = None
        ) -> Any:
            res = await _page_call(
                "Runtime.evaluate",
                {
                    "expression": expression,
                    "returnByValue": True,
                    "awaitPromise": await_promise,
                },
                timeout=timeout,
            )
            if res.get("exceptionDetails"):
                desc = (
                    ((res.get("exceptionDetails") or {}).get("exception") or {}).get("description")
                    or (res.get("exceptionDetails") or {}).get("text")
                    or "JS evaluation exception"
                )
                raise HtmlRenderError(f"HTML script error: {str(desc)[:200]}")
            return (res.get("result") or {}).get("value")

        # 2. Configure isolated page viewport & air-gapped network block before loading HTML
        await _page_call("Page.enable")
        await _page_call("Runtime.enable")
        if not allow_network:
            await _page_call("Network.enable")
            await _page_call("Network.setBlockedURLs", {"urls": list(_BLOCKED_NETWORK_URLS)})

        await _page_call(
            "Emulation.setDeviceMetricsOverride",
            {
                "width": w,
                "height": h,
                "deviceScaleFactor": 1,
                "mobile": False,
            },
        )

        # 3. Load HTML content cross-container via Page.setDocumentContent (never relies on file://)
        tree = await _page_call("Page.getFrameTree")
        frame_id = str(((tree.get("frameTree") or {}).get("frame") or {}).get("id") or "").strip()
        if not frame_id:
            raise HtmlRenderError("Chromium CDP did not return a root frameId.")
        await _page_call("Page.setDocumentContent", {"frameId": frame_id, "html": html_text})

        # Settle DOM + initial paint (2 animation frames)
        await _eval_val(
            "new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))",
            await_promise=True,
        )

        has_hook = bool(await _eval_val("typeof window.__renderAt === 'function'"))
        mode = "deterministic" if has_hook else "timed"

        # 4. Launch hardened ffmpeg stdin pipe encoder
        ffmpeg_cmd = build_ffmpeg_pipe_cmd(
            ffmpeg_bin=ffmpeg_resolved,
            output_path=out,
            width=w,
            height=h,
            fps=f,
            image_format=fmt,
        )
        ffmpeg_proc = await asyncio.create_subprocess_exec(
            *ffmpeg_cmd,
            env=_stripped_ffmpeg_env(),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        assert ffmpeg_proc.stdin is not None
        stderr_chunks: list[bytes] = []

        async def _drain_ffmpeg_stderr() -> None:
            if ffmpeg_proc is None or ffmpeg_proc.stderr is None:
                return
            total_err = 0
            while True:
                chunk = await ffmpeg_proc.stderr.read(4096)
                if not chunk:
                    break
                if total_err < 8192:
                    stderr_chunks.append(chunk[: max(0, 8192 - total_err)])
                    total_err += len(chunk)

        stderr_task = asyncio.create_task(_drain_ffmpeg_stderr())

        # 5. Capture & pipe every frame directly to ffmpeg
        loop_start = time.monotonic()
        cap_params: dict[str, Any] = {"format": fmt}
        if fmt == "jpeg":
            cap_params["quality"] = 92

        for idx in range(total_frames):
            rem = total_deadline - time.monotonic()
            if rem <= 0:
                raise HtmlRenderError(f"Total render timeout ({t_to:.0f}s) exceeded at frame {idx}/{total_frames}.")
            step_to = min(f_to, rem)

            if has_hook:
                progress = idx / (total_frames - 1) if total_frames > 1 else 1.0
                await _eval_val(
                    f"(function(){{ window.__renderAt({progress:.6f}); "
                    f"return new Promise(r => requestAnimationFrame(() => r(true))); }})()",
                    await_promise=True,
                    timeout=step_to,
                )
            elif idx > 0:
                target_t = loop_start + (idx / float(f))
                delay = target_t - time.monotonic()
                if delay > 0:
                    await asyncio.sleep(min(delay, max(0.0, total_deadline - time.monotonic())))

            b64_data = ""
            try:
                shot = await _page_call("Page.captureScreenshot", cap_params, timeout=step_to)
                b64_data = str(shot.get("data") or "")
            except HtmlRenderError:
                if fmt != "png":
                    raise
                # Software-WebGL compositor fallback: read primary <canvas> PNG directly
                fallback_b64 = await _eval_val(
                    "(function(){ const c = document.querySelector('canvas'); "
                    "if (!c || !c.toDataURL) return ''; "
                    "const u = c.toDataURL('image/png'); "
                    "const i = u.indexOf(','); return i >= 0 ? u.slice(i + 1) : ''; })()",
                    timeout=min(f_to, max(0.5, total_deadline - time.monotonic())),
                )
                b64_data = str(fallback_b64 or "")
                if not b64_data:
                    raise

            if not b64_data:
                raise HtmlRenderError(f"Empty frame captured at index {idx}.")
            frame_bytes = base64.b64decode(b64_data)
            try:
                ffmpeg_proc.stdin.write(frame_bytes)
                await ffmpeg_proc.stdin.drain()
            except (BrokenPipeError, ConnectionResetError) as exc:
                raise HtmlRenderError(f"ffmpeg pipe closed unexpectedly at frame {idx}: {exc}") from exc
            captured_frames += 1

        # 6. Finalize MP4 encoding
        ffmpeg_proc.stdin.close()
        try:
            await ffmpeg_proc.stdin.wait_closed()
        except Exception:
            pass

        rem = max(5.0, total_deadline - time.monotonic())
        try:
            await asyncio.wait_for(ffmpeg_proc.wait(), timeout=rem)
            await asyncio.wait_for(stderr_task, timeout=2.0)
        except asyncio.TimeoutError as exc:
            stderr_task.cancel()
            raise HtmlRenderError("ffmpeg finalization timed out.") from exc

        stderr_b = b"".join(stderr_chunks)
        if ffmpeg_proc.returncode != 0:
            err_txt = stderr_b.decode("utf-8", errors="replace").strip()[:300]
            raise HtmlRenderError(f"ffmpeg failed (rc={ffmpeg_proc.returncode}): {err_txt or 'encode error'}")
        ffmpeg_proc = None

        if not out.is_file() or out.stat().st_size <= 0:
            raise HtmlRenderError("ffmpeg exited cleanly but produced no output video file.")

        return {
            "ok": True,
            "output": str(out),
            "width": w,
            "height": h,
            "fps": f,
            "frames": captured_frames,
            "duration_sec": round(captured_frames / float(f), 3),
            "mode": mode,
            "size_bytes": out.stat().st_size,
            "elapsed_sec": round(time.monotonic() - t0, 2),
        }
    finally:
        # Always reap ffmpeg subprocess on error/cancellation
        if ffmpeg_proc is not None:
            try:
                if ffmpeg_proc.stdin and not ffmpeg_proc.stdin.is_closing():
                    ffmpeg_proc.stdin.close()
            except Exception:
                pass
            if ffmpeg_proc.returncode is None:
                try:
                    ffmpeg_proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(ffmpeg_proc.wait(), timeout=3.0)
                except Exception:
                    pass
        if stderr_task is not None and not stderr_task.done():
            stderr_task.cancel()
            try:
                await stderr_task
            except (asyncio.CancelledError, Exception):
                pass
        # Always close isolated target and dispose incognito context
        if target_id:
            try:
                await cdp.call("Target.closeTarget", {"targetId": target_id}, timeout=3.0)
            except Exception:
                pass
        if ctx_id:
            try:
                await cdp.call("Target.disposeBrowserContext", {"browserContextId": ctx_id}, timeout=3.0)
            except Exception:
                pass
        await ws.close()


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="render-html-video",
        description="Render a self-contained HTML animation into a Telegram-playable H.264 MP4 video.",
    )
    p.add_argument("input_html", help="Path to standalone self-contained .html file")
    p.add_argument("output_mp4", help="Destination .mp4 file path")
    p.add_argument("--width", type=int, default=720, help=f"Video width ({MIN_DIM}..{MAX_WIDTH}, default 720)")
    p.add_argument("--height", type=int, default=720, help=f"Video height ({MIN_DIM}..{MAX_HEIGHT}, default 720)")
    p.add_argument("--fps", type=int, default=20, help=f"Frames per second (1..{MAX_FPS}, default 20)")
    p.add_argument(
        "--duration",
        type=float,
        default=12.0,
        help=f"Timelapse duration in seconds (<= {MAX_DURATION_SEC:g}s, default 12)",
    )
    p.add_argument(
        "--format",
        dest="image_format",
        choices=("png", "jpeg"),
        default="png",
        help="CDP capture format piped to ffmpeg (default: png)",
    )
    p.add_argument(
        "--cdp-url",
        default=None,
        help="Chromium CDP base URL (defaults to $CHROMIUM_CDP_URL)",
    )
    p.add_argument(
        "--ffmpeg",
        dest="ffmpeg_bin",
        default="ffmpeg",
        help="Path to ffmpeg binary (default: ffmpeg)",
    )
    p.add_argument(
        "--allow-network",
        action="store_true",
        help="Allow outbound HTTP/HTTPS/WS requests during render (default: offline air-gapped)",
    )
    p.add_argument(
        "--frame-timeout",
        type=float,
        default=DEFAULT_FRAME_TIMEOUT_SEC,
        help=f"Per-frame timeout in seconds (default {DEFAULT_FRAME_TIMEOUT_SEC:g})",
    )
    p.add_argument(
        "--total-timeout",
        type=float,
        default=DEFAULT_TOTAL_TIMEOUT_SEC,
        help=f"Total render timeout in seconds (default {DEFAULT_TOTAL_TIMEOUT_SEC:g})",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    try:
        res = asyncio.run(
            render_html_to_mp4(
                args.input_html,
                args.output_mp4,
                width=args.width,
                height=args.height,
                fps=args.fps,
                duration=args.duration,
                image_format=args.image_format,
                cdp_url=args.cdp_url,
                ffmpeg_bin=args.ffmpeg_bin,
                allow_network=args.allow_network,
                frame_timeout_sec=args.frame_timeout,
                total_timeout_sec=args.total_timeout,
            )
        )
        print(json.dumps(res, ensure_ascii=False))
        return 0
    except (HtmlRenderError, ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(json.dumps({"ok": False, "error": "Interrupted"}, ensure_ascii=False), file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
