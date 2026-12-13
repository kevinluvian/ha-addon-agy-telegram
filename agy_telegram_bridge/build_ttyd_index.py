#!/usr/bin/env python3
"""
Extract ttyd's built-in index.html and inject a touch-friendly mobile keybar
(Esc, Tab, arrow keys, Space, Enter, Ctrl+C, Ctrl+D) so mobile phone users
can navigate interactive TUI screens (like `agy` first-time onboarding) in
Home Assistant Ingress without a hardware keyboard.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import urllib.request

HEAD_INJECT = """<script>
(function () {
  var OrigWS = window.WebSocket;
  window.__ttydWs = null;
  window.WebSocket = function (url, protocols) {
    var ws = protocols !== undefined ? new OrigWS(url, protocols) : new OrigWS(url);
    window.__ttydWs = ws;
    return ws;
  };
  window.WebSocket.prototype = OrigWS.prototype;
  window.WebSocket.CONNECTING = OrigWS.CONNECTING;
  window.WebSocket.OPEN = OrigWS.OPEN;
  window.WebSocket.CLOSING = OrigWS.CLOSING;
  window.WebSocket.CLOSED = OrigWS.CLOSED;
})();
</script>
<style>
  html, body {
    height: 100%;
    overflow: hidden;
  }
  #terminal-container {
    height: calc(100% - 48px) !important;
  }
  #agy-keybar {
    position: fixed;
    left: 0;
    right: 0;
    bottom: 0;
    height: 48px;
    z-index: 9999;
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    box-sizing: border-box;
    background: #18181b;
    border-top: 1px solid #3f3f46;
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
    user-select: none;
    -webkit-user-select: none;
    touch-action: manipulation;
  }
  #agy-keybar button {
    flex: 1 0 auto;
    min-width: 40px;
    height: 34px;
    padding: 0 10px;
    border: 1px solid #52525b;
    border-radius: 6px;
    background: #27272a;
    color: #f4f4f5;
    font: 600 14px/1 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
    cursor: pointer;
    touch-action: manipulation;
    -webkit-tap-highlight-color: transparent;
  }
  #agy-keybar button:active {
    background: #3f3f46;
    border-color: #a1a1aa;
  }
  #agy-keybar button.primary {
    background: #2563eb;
    border-color: #3b82f6;
  }
  #agy-keybar button.primary:active {
    background: #1d4ed8;
  }
</style>
"""

BODY_INJECT = """<div id="agy-keybar" role="toolbar" aria-label="Terminal keys">
  <button type="button" data-key="up" title="Up Arrow">↑</button>
  <button type="button" data-key="down" title="Down Arrow">↓</button>
  <button type="button" data-key="left" title="Left Arrow">←</button>
  <button type="button" data-key="right" title="Right Arrow">→</button>
  <button type="button" data-key="enter" class="primary" title="Enter">Enter</button>
  <button type="button" data-key="tab" title="Tab">Tab</button>
  <button type="button" data-key="space" title="Space">Space</button>
  <button type="button" data-key="esc" title="Escape">Esc</button>
  <button type="button" data-key="ctrlc" title="Ctrl+C">^C</button>
  <button type="button" data-key="ctrld" title="Ctrl+D">^D</button>
</div>
<script>
(function () {
  var enc = new TextEncoder();

  function getSeq(name) {
    var appCursor = !!(window.term && window.term.modes && window.term.modes.applicationCursorKeysMode);
    switch (name) {
      case "up":    return appCursor ? "\\x1bOA" : "\\x1b[A";
      case "down":  return appCursor ? "\\x1bOB" : "\\x1b[B";
      case "right": return appCursor ? "\\x1bOC" : "\\x1b[C";
      case "left":  return appCursor ? "\\x1bOD" : "\\x1b[D";
      case "enter": return "\\r";
      case "tab":   return "\\t";
      case "space": return " ";
      case "esc":   return "\\x1b";
      case "ctrlc": return "\\x03";
      case "ctrld": return "\\x04";
      default:      return "";
    }
  }

  function sendKey(name) {
    var seq = getSeq(name);
    if (!seq) return;
    var ws = window.__ttydWs;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(enc.encode("0" + seq));
      return;
    }
    if (window.term && typeof window.term.input === "function") {
      window.term.input(seq, true);
    }
  }

  var bar = document.getElementById("agy-keybar");
  if (!bar) return;

  var usePointer = typeof window.PointerEvent !== "undefined";
  bar.addEventListener(usePointer ? "pointerdown" : "touchstart", function (e) {
    var btn = e.target && e.target.closest ? e.target.closest("button[data-key]") : null;
    if (!btn) return;
    e.preventDefault();
    sendKey(btn.getAttribute("data-key"));
  }, { passive: false });

  if (!usePointer) {
    bar.addEventListener("mousedown", function (e) {
      var btn = e.target && e.target.closest ? e.target.closest("button[data-key]") : null;
      if (!btn) return;
      e.preventDefault();
      sendKey(btn.getAttribute("data-key"));
    });
  }

  function refit() {
    if (window.term && typeof window.term.fit === "function") {
      try { window.term.fit(); } catch (_) {}
    }
  }
  window.addEventListener("load", function () { setTimeout(refit, 300); });
  if (window.visualViewport) {
    window.visualViewport.addEventListener("resize", refit);
  }
})();
</script>
"""


def extract_html(ttyd_bin: str, port: int = 18099) -> str:
    proc = subprocess.Popen(
        [ttyd_bin, "-p", str(port), "-i", "127.0.0.1", "--", "true"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.time() + 10.0
        last_err: Exception | None = None
        while time.time() < deadline:
            if proc.poll() is not None:
                stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                raise RuntimeError(f"ttyd exited early ({proc.returncode}): {stderr}")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2) as resp:
                    return resp.read().decode("utf-8")
            except Exception as exc:
                last_err = exc
                time.sleep(0.15)
        raise RuntimeError(f"Timed out waiting for ttyd on port {port}: {last_err}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def patch_html(html: str) -> str:
    if "</head>" not in html or "</body>" not in html:
        raise RuntimeError("Unexpected ttyd index.html structure (missing </head> or </body>)")
    patched = html.replace("</head>", HEAD_INJECT + "</head>", 1)
    patched = patched.replace("</body>", BODY_INJECT + "</body>", 1)
    return patched


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(f"Usage: {sys.argv[0]} <path-to-ttyd> <output-index.html>")
    ttyd_bin, out_path = sys.argv[1], sys.argv[2]
    raw = extract_html(ttyd_bin)
    patched = patch_html(raw)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(patched)
    print(f"[build_ttyd_index.py] Wrote patched ttyd index ({len(patched)} bytes) to {out_path}")


if __name__ == "__main__":
    main()
