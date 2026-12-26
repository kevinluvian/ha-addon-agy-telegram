#!/usr/bin/env python3
"""
Exhaustive security, zero-logging, Bitwarden Secrets Manager (`bws`), domain-pinned
Chromium CDP blind injection, HA Ingress UI + WebSocket proxy, and non-root `agy`
isolation tests for Antigravity Telegram Bridge v2.1.1.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import logging
import os
import socket
import struct
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agy_telegram_bridge import bot as bot_mod
from agy_telegram_bridge import memory_sync
from agy_telegram_bridge import tg_format
from agy_telegram_bridge import vault_broker
from agy_telegram_bridge import vault_cli
from agy_telegram_bridge import vault_ingress
from tests.test_bot_integration import MockTelegramAPI, _make_bot, _write_fake_agy_script


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _write_fake_bws(
    td: Path,
    db_path: Path,
    *,
    projects: list[dict[str, str]] | None = None,
    read_only_projects: list[str] | None = None,
    name: str = "fake_bws",
) -> str:
    """Create a faithful stub `bws` binary implementing project list + secret list/create/edit/get/delete."""
    default_projects = (
        [
            {"id": "proj-1", "name": "Test Vault", "organizationId": "org-test"},
            {"id": "proj-home-bot", "name": "Home Bot", "organizationId": "org-test"},
        ]
        if projects is None
        else projects
    )
    ro_set = list(read_only_projects or [])
    script = td / name
    script.write_text(
        textwrap.dedent(
            f"""\
            #!/usr/bin/env python3
            import json, os, sys, uuid
            from pathlib import Path

            DB = Path({str(db_path)!r})
            PROJECTS = {json.dumps(default_projects)}
            READ_ONLY = set({json.dumps(ro_set)})
            ALLOWED_IDS = {{p["id"] for p in PROJECTS}}

            if not os.environ.get("BWS_ACCESS_TOKEN"):
                print("Error: missing BWS_ACCESS_TOKEN", file=sys.stderr)
                sys.exit(1)

            def load():
                if DB.exists():
                    return json.loads(DB.read_text(encoding="utf-8"))
                return []

            def save(items):
                DB.write_text(json.dumps(items, indent=2), encoding="utf-8")

            def fail_404():
                print(
                    'Error:\\n0: Received error message from server: [404 Not Found] '
                    '{{"object":"error","message":"Resource not found."}}\\n'
                    'Location: crates/bws/src/command/secret.rs:148',
                    file=sys.stderr,
                )
                sys.exit(1)

            args = sys.argv[1:]
            # Strip global options (--output json --color no)
            cleaned = []
            i = 0
            while i < len(args):
                if args[i] in ("-o", "--output", "-c", "--color", "-t", "--access-token", "-u", "--server-url"):
                    i += 2
                    continue
                cleaned.append(args[i])
                i += 1

            if len(cleaned) < 2:
                print("unsupported command", file=sys.stderr)
                sys.exit(2)

            if cleaned[0] == "project" and cleaned[1] == "list":
                print(json.dumps(PROJECTS))
                sys.exit(0)

            if cleaned[0] != "secret":
                print("unsupported command", file=sys.stderr)
                sys.exit(2)

            sub = cleaned[1]
            rest = cleaned[2:]
            items = load()

            if sub == "list":
                proj = rest[0] if rest else None
                out = [it for it in items if not proj or it.get("projectId") == proj]
                print(json.dumps(out))
                sys.exit(0)

            if sub == "get":
                sid = rest[0]
                for it in items:
                    if it["id"] == sid:
                        print(json.dumps(it))
                        sys.exit(0)
                fail_404()

            if sub == "create":
                note = ""
                pos = []
                j = 0
                while j < len(rest):
                    if rest[j] == "--note":
                        note = rest[j + 1]
                        j += 2
                    else:
                        pos.append(rest[j])
                        j += 1
                key, val, proj = pos[0], pos[1], pos[2]
                if proj not in ALLOWED_IDS or proj in READ_ONLY:
                    fail_404()
                obj = {{
                    "id": str(uuid.uuid4()),
                    "organizationId": "org-test",
                    "projectId": proj,
                    "key": key,
                    "value": val,
                    "note": note,
                    "creationDate": "2026-12-20T00:00:00Z",
                    "revisionDate": "2026-12-20T00:00:00Z",
                }}
                items.append(obj)
                save(items)
                print(json.dumps(obj))
                sys.exit(0)

            if sub == "edit":
                key = val = note = None
                pos = []
                j = 0
                while j < len(rest):
                    if rest[j] == "--key":
                        key = rest[j + 1]; j += 2
                    elif rest[j] == "--value":
                        val = rest[j + 1]; j += 2
                    elif rest[j] == "--note":
                        note = rest[j + 1]; j += 2
                    elif rest[j] == "--project-id":
                        j += 2
                    else:
                        pos.append(rest[j]); j += 1
                sid = pos[0]
                for it in items:
                    if it["id"] == sid:
                        if it.get("projectId") in READ_ONLY:
                            fail_404()
                        if key is not None: it["key"] = key
                        if val is not None: it["value"] = val
                        if note is not None: it["note"] = note
                        save(items)
                        print(json.dumps(it))
                        sys.exit(0)
                fail_404()

            if sub == "delete":
                sid = rest[0]
                for it in items:
                    if it["id"] == sid and it.get("projectId") in READ_ONLY:
                        fail_404()
                items = [it for it in items if it["id"] != sid]
                save(items)
                # Matches real bws v2.1.0 secret.rs:210 plain-text stdout!
                print("1 secret deleted successfully.")
                sys.exit(0)

            sys.exit(2)
            """
        ),
        encoding="utf-8",
    )
    script.chmod(0o755)
    return str(script)


class _MockCdpServer:
    """Local mock Chromium CDP server supporting /json/list + RFC 6455 page WebSocket."""

    def __init__(
        self,
        *,
        tab_url: str = "https://portal.example.com/login",
        live_url: str | None = None,
        password_input_type: str = "password",
        split_boxes: int = 0,
    ) -> None:
        self.tab_url = tab_url
        self.live_url = live_url if live_url is not None else tab_url
        self.password_input_type = password_input_type
        self.split_boxes = int(split_boxes)
        self.port = _find_free_port()
        self.inserted_texts: list[str] = []
        self.split_focus_indices: list[int] = []
        self.eval_expressions: list[str] = []
        self.seen_hosts: list[str] = []
        self.submitted = False
        self._server: asyncio.AbstractServer | None = None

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
        mask = await reader.readexactly(4) if masked else b""
        data = await reader.readexactly(length) if length else b""
        if masked:
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        return (opcode, data)

    @staticmethod
    async def _ws_send_text(writer: asyncio.StreamWriter, text: str) -> None:
        payload = text.encode("utf-8")
        n = len(payload)
        hdr = bytearray([0x81])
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
            parts = req_line.split(" ", 2)
            path = parts[1] if len(parts) >= 2 else "/"
            headers: dict[str, str] = {}
            while True:
                line = await reader.readline()
                if line in (b"\r\n", b"\n", b""):
                    break
                if b":" in line:
                    k, v = line.decode("latin-1").split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            if "host" in headers:
                self.seen_hosts.append(headers["host"])

            if path == "/json/list":
                tabs = [
                    {
                        "id": "tab-1",
                        "type": "page",
                        "title": "Portal Login",
                        "url": self.tab_url,
                        "webSocketDebuggerUrl": f"ws://localhost:{self.port}/devtools/page/tab-1",
                    }
                ]
                body = json.dumps(tabs).encode("utf-8")
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
                await writer.drain()
                return

            if path.startswith("/devtools/page/") and headers.get("upgrade", "").lower() == "websocket":
                key = headers["sec-websocket-key"]
                accept = base64.b64encode(
                    hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                ).decode("ascii")
                writer.write(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                )
                await writer.drain()

                total_len = 0
                while True:
                    opcode, data = await self._ws_read_frame(reader)
                    if opcode == 0x8:
                        break
                    msg = json.loads(data.decode("utf-8"))
                    mid = msg["id"]
                    method = msg["method"]
                    params = msg.get("params") or {}

                    if method == "Runtime.evaluate":
                        expr = str(params.get("expression") or "")
                        self.eval_expressions.append(expr)
                        if expr == "window.location.href":
                            val: Any = self.live_url
                        elif "document.activeElement" in expr:
                            val = self.password_input_type == "password"
                        elif "Split input index out of range" in expr:
                            # _JS_FOCUS_SPLIT_BOX
                            m_idx = expr.rsplit("(", 1)[-1].rstrip(")")
                            idx_val = int(m_idx)
                            self.split_focus_indices.append(idx_val)
                            val = {"ok": True, "idx": idx_val}
                        elif "__agyVaultTarget" in expr and "expectedLen" in expr:
                            val = {
                                "ok": total_len > 0,
                                "len": total_len,
                                "matched": True,
                                "split_boxes": self.split_boxes if self.split_boxes > 1 else 0,
                            }
                            total_len = 0
                        elif "__agyVaultTarget" in expr:
                            # _JS_FOCUS_FIELD
                            total_len = 0
                            if '"password"' in expr and self.password_input_type != "password":
                                val = {
                                    "ok": False,
                                    "error": f'Refused: password target must be <input type="password"> (got type={self.password_input_type}).',
                                }
                            elif self.split_boxes > 1 and any(
                                m in expr for m in ('"totp"', '"otp"', '"pin"')
                            ):
                                val = {
                                    "ok": True,
                                    "count": self.split_boxes,
                                    "split": True,
                                    "type": "tel",
                                }
                            else:
                                val = {
                                    "ok": True,
                                    "count": 1,
                                    "split": False,
                                    "type": self.password_input_type,
                                }
                        elif "button_click" in expr:
                            self.submitted = True
                            val = {"ok": True, "method": "button_click"}
                        else:
                            val = None
                        await self._ws_send_text(
                            writer, json.dumps({"id": mid, "result": {"result": {"value": val}}})
                        )
                    elif method == "Input.insertText":
                        txt = str(params.get("text") or "")
                        self.inserted_texts.append(txt)
                        total_len += len(txt)
                        await self._ws_send_text(writer, json.dumps({"id": mid, "result": {}}))
                    else:
                        await self._ws_send_text(writer, json.dumps({"id": mid, "result": {}}))
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


class TestDomainPinningTotpAndDirectives(unittest.TestCase):
    def test_domain_pinning_anti_phishing(self) -> None:
        allow = vault_broker.normalize_domains("https://portal.example.com/login, example.org, 192.168.1.50:8443, *.bad.com")
        self.assertEqual(allow, ["portal.example.com", "example.org", "192.168.1.50:8443"])

        # Allowed exact & subdomain matches
        self.assertTrue(vault_broker.is_url_allowed_for_domains("https://portal.example.com/auth", allow))
        self.assertTrue(vault_broker.is_url_allowed_for_domains("https://sso.portal.example.com/", allow))
        self.assertTrue(vault_broker.is_url_allowed_for_domains("https://example.org/login", allow))
        self.assertTrue(vault_broker.is_url_allowed_for_domains("https://192.168.1.50:8443/ui", allow))

        # Hard-rejected phishing / spoof / scheme / port mismatches
        for bad_url in (
            "https://portal.example.com.evil.com/login",
            "https://notexample.org/login",
            "https://example.com/login",
            "https://192.168.1.50:9000/ui",
            "https://1.192.168.1.50:8443/ui",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,hi",
            "",
        ):
            self.assertFalse(vault_broker.is_url_allowed_for_domains(bad_url, allow), f"must reject {bad_url!r}")
        self.assertFalse(vault_broker.is_url_allowed_for_domains("https://example.org/", []))
        self.assertFalse(vault_broker.is_url_allowed_for_domains("https://example.org/", ["*"]))

    def test_secret_key_normalization_and_totp_rfc6238(self) -> None:
        self.assertEqual(vault_broker.normalize_secret_key("Utility Portal"), "login/utility-portal")
        self.assertEqual(vault_broker.normalize_secret_key("login/my_site"), "login/my_site")
        with self.assertRaises(ValueError):
            vault_broker.normalize_secret_key("///")

        # RFC 6238 SHA-1 test vector ("12345678901234567890" Base32 = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
        code = vault_broker.generate_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", now=59, digits=8)
        self.assertEqual(code, "94287082")
        code_uri = vault_broker.generate_totp(
            "otpauth://totp/Test:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30",
            now=59,
        )
        self.assertEqual(code_uri, "287082")

    def test_vault_directive_extraction_and_stream_strip(self) -> None:
        md = (
            "I need your login to continue.\n"
            "[[request_credential: utility-portal | Utility Portal | portal.example.com, sso.example.com]]\n"
            "```text\n[[request_credential: inside-code | Ignore | evil.com]]\n```"
        )
        cleaned, reqs = tg_format.extract_vault_requests(md)
        self.assertEqual(reqs, [("utility-portal", "Utility Portal", ["portal.example.com", "sso.example.com"])])
        self.assertNotIn("utility-portal", cleaned)
        self.assertIn("inside-code", cleaned)

        partial = "Hold on\n[[request_credential: utility-por"
        self.assertEqual(tg_format.strip_vault_request_tags(partial), "Hold on")

    def test_non_root_isolation_env_and_bws_token_secret_scanner(self) -> None:
        fake_bws_tok = "0.11111111-2222-3333-4444-555555555555." + "SYNTHETICTOKENPAYLOADAAAA:SYNTHETICSECRETBBBB"
        self.assertIn("bitwarden_bws_token", memory_sync.scan_for_secrets(f"leak: {fake_bws_tok}"))

        with mock.patch.dict(
            os.environ,
            {
                "TELEGRAM_BOT_TOKEN": "12345:SYNTHETIC",
                "BWS_ACCESS_TOKEN": fake_bws_tok,
                "BWS_PROJECT_ID": "proj-1",
                "BWS_SERVER_URL": "https://example.com",
                "MEMORY_SYNC_TOKEN": "ghp_SYNTHETIC000000000000000000",
            },
        ):
            bot_env = bot_mod._agy_subprocess_env()
            mem_env = memory_sync.MemoryManager._agy_env()
            for env in (bot_env, mem_env):
                for key in ("TELEGRAM_BOT_TOKEN", "BWS_ACCESS_TOKEN", "BWS_PROJECT_ID", "BWS_SERVER_URL", "MEMORY_SYNC_TOKEN"):
                    self.assertNotIn(key, env)

        # Verify agy_subprocess_user_kwargs activates only when euid == 0 and AGY_RUN_AS_USER resolves
        fake_pw = mock.Mock(pw_uid=1000, pw_gid=1000)
        with mock.patch.dict(os.environ, {"AGY_RUN_AS_USER": "agy"}):
            with mock.patch("os.geteuid", return_value=0), mock.patch("pwd.getpwnam", return_value=fake_pw):
                self.assertEqual(
                    memory_sync.agy_subprocess_user_kwargs(),
                    {"user": 1000, "group": 1000, "extra_groups": []},
                )
            with mock.patch("os.geteuid", return_value=1000):
                self.assertEqual(memory_sync.agy_subprocess_user_kwargs(), {})


class TestVaultBrokerCdpIngressAndZeroLeak(unittest.IsolatedAsyncioTestCase):
    async def test_canary_zero_leak_end_to_end_ingress_bws_cdp_and_telegram(self) -> None:
        """
        Full E2E security proof at LOG_LEVEL=DEBUG:
        1. `agy` emits [[request_credential:...]] in DM -> bot sends HA Vault UI link button.
        2. User submits canary credentials via HTTP POST /api/vault/save on VaultIngressServer.
        3. Saved straight to Bitwarden (`bws`), button cleared, DM confirmed, follow-up sent to `agy`.
        4. `vault-list` & `vault-fill --secret login/portal --totp --submit` inject blindly into
           mock Chromium CDP over Unix socket.
        5. ASSERT canary password, TOTP secret, and BWS token appear ZERO TIMES in logs,
           Telegram API payloads, `agy` stdin prompts, HTTP responses, and CLI stdout!
        """
        canary_user = "CANARY_USER_7741@example.com"
        canary_pass = "CANARY_PASS_9982!SuperSecret"
        canary_totp = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        canary_bws_tok = "0.aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.SYNTHETIC_BWS_TOKEN_123456:SYNTHETIC_KEY_789012"

        log_buf = io.StringIO()
        log_handler = logging.StreamHandler(log_buf)
        log_handler.setLevel(logging.DEBUG)
        root_logger = logging.getLogger()
        old_level = root_logger.level
        root_logger.setLevel(logging.DEBUG)
        root_logger.addHandler(log_handler)

        cdp = _MockCdpServer(tab_url="https://portal.example.com/login")
        await cdp.start()

        try:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                fake_bws = _write_fake_bws(td_p, td_p / "bws_db.json")
                captured_prompts_file = td_p / "agy_prompts.jsonl"
                fake_agy = _write_fake_agy_script(
                    td_p,
                    "fake_agy_vault.py",
                    f"""
                    import json, sys
                    from pathlib import Path
                    LOG = Path({str(captured_prompts_file)!r})
                    print(json.dumps({{"event": "init", "conversation_id": "conv-v", "init": {{}}}}), flush=True)
                    for line in sys.stdin:
                        line = line.strip()
                        if not line: continue
                        content = json.loads(line)["message"]["content"]
                        with LOG.open("a", encoding="utf-8") as fh:
                            fh.write(json.dumps(content) + "\\n")
                        if "open portal" in content.lower():
                            resp = "Please enter your portal login:\\n[[request_credential: portal | Utility Portal | portal.example.com]]"
                        else:
                            resp = "Proceeding with blind login via vault-fill."
                        print(json.dumps({{"event": "result", "result": {{"conversation_id": "conv-v", "status": "SUCCESS", "response": resp, "num_turns": 1}}}}), flush=True)
                    """,
                )

                ingress_port = _find_free_port()
                sock_path = str(td_p / "vault.sock")
                bot, tg = _make_bot(
                    td_p,
                    {
                        "AGY_BIN": fake_agy,
                        "STREAMING_MODE": "off",
                        "HA_EXTERNAL_URL": "https://example.com",
                        "HA_ADDON_SLUG": "test_agy_bridge",
                        "BWS_BIN": fake_bws,
                        "BWS_ACCESS_TOKEN": canary_bws_tok,
                        "BWS_PROJECT_ID": "proj-home-bot",
                        "CHROMIUM_CDP_URL": f"http://127.0.0.1:{cdp.port}",
                        "VAULT_SOCKET_PATH": sock_path,
                        "INGRESS_PORT": str(ingress_port),
                    },
                )
                await bot.bootstrap()

                # 1. Trigger agent-requested credential in private DM
                await bot.handle_message(
                    {
                        "message_id": 10,
                        "chat": {"id": 100, "type": "private"},
                        "from": {"id": 100, "first_name": "Alex"},
                        "text": "Please open portal and download my bill",
                    }
                )
                pending = bot.vault_broker.pending.list_active()
                self.assertEqual(len(pending), 1)
                req_id = pending[0]["request_id"]
                self.assertEqual(pending[0]["key"], "login/portal")

                # Verify Telegram button points to HA Ingress Vault UI (/{slug})
                vault_msgs = [
                    p for m, p in tg.calls
                    if m == "sendFormattedText" and p.get("reply_markup")
                ]
                self.assertTrue(
                    any(
                        "https://example.com/test_agy_bridge"
                        in json.dumps(p["reply_markup"])
                        for p in vault_msgs
                    )
                )

                # 2. Submit credentials directly to HA Ingress HTTP server (POST /api/vault/save)
                reader, writer = await asyncio.open_connection("127.0.0.1", ingress_port)
                body_b = json.dumps(
                    {
                        "request_id": req_id,
                        "key": "login/portal",
                        "label": "Utility Portal",
                        "domains": "portal.example.com",
                        "username": canary_user,
                        "password": canary_pass,
                        "totp_secret": canary_totp,
                    }
                ).encode("utf-8")
                writer.write(
                    (
                        "POST /api/vault/save HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{ingress_port}\r\n"
                        "Content-Type: application/json\r\n"
                        f"Content-Length: {len(body_b)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    + body_b
                )
                await writer.drain()
                raw_http = (await reader.read()).decode("utf-8")
                writer.close()
                await writer.wait_closed()

                self.assertIn("200 OK", raw_http)
                self.assertIn("Cache-Control: no-store", raw_http)
                resp_json = json.loads(raw_http.split("\r\n\r\n", 1)[1])
                self.assertTrue(resp_json["ok"])
                self.assertEqual(resp_json["key"], "login/portal")
                self.assertTrue(resp_json["has_totp"])
                self.assertNotIn(canary_pass, raw_http)
                self.assertNotIn(canary_totp, raw_http)

                # Wait briefly for post-save follow-up turn to finish
                await asyncio.sleep(0.25)

                # 3. Call unprivileged `vault-list` and `vault-fill` CLI over Unix socket
                list_resp = await asyncio.to_thread(
                    vault_cli._send_broker_request, {"action": "list"}, sock_path
                )
                self.assertTrue(list_resp["ok"])
                self.assertEqual(len(list_resp["secrets"]), 1)
                self.assertEqual(list_resp["secrets"][0]["key"], "login/portal")
                self.assertNotIn("value", list_resp["secrets"][0])
                self.assertNotIn(canary_pass, json.dumps(list_resp))

                fill_resp = await asyncio.to_thread(
                    vault_cli._send_broker_request,
                    {"action": "fill", "secret": "login/portal", "fill_totp": True, "submit": True},
                    sock_path,
                )
                self.assertTrue(fill_resp["ok"])
                self.assertEqual(fill_resp["origin"], "https://portal.example.com")
                self.assertEqual(fill_resp["filled"], ["username", "password", "totp"])
                self.assertTrue(fill_resp["submitted"])
                self.assertTrue(cdp.submitted)
                # Confirm Chromium received exact credentials + 6-digit TOTP and localhost Host header
                self.assertEqual(cdp.inserted_texts[0], canary_user)
                self.assertEqual(cdp.inserted_texts[1], canary_pass)
                self.assertRegex(cdp.inserted_texts[2], r"^\d{6}$")
                self.assertTrue(all(h.startswith("localhost:") for h in cdp.seen_hosts))

                # 4. Restricted Unix socket rejects raw reads and deletes
                bad_del = await asyncio.to_thread(
                    vault_cli._send_broker_request, {"action": "delete", "id": "x"}, sock_path
                )
                self.assertFalse(bad_del["ok"])

                # 5. Upsert updates existing Bitwarden entry without duplicates
                upd_meta = await bot.vault_broker.save_from_ui(
                    key="login/portal",
                    label="Utility Portal v2",
                    domains="portal.example.com",
                    username=canary_user,
                    password=canary_pass,
                )
                self.assertTrue(upd_meta["updated"])
                self.assertEqual(len(await bot.bws_client.list_metadata()), 1)

                # 6. Group `/vault` and group `[[request_credential:...]]` are strictly blocked
                await bot.handle_message(
                    {
                        "message_id": 20,
                        "chat": {"id": -5001, "type": "supergroup"},
                        "from": {"id": 100, "first_name": "Alex"},
                        "text": "/vault portal",
                    }
                )
                self.assertEqual(bot.vault_broker.pending.list_active(), [])

                # 7. HARD ZERO-LEAK CANARY ASSERTIONS across ALL surfaces!
                all_logs = log_buf.getvalue()
                all_tg = json.dumps(tg.calls, default=str)
                all_prompts = captured_prompts_file.read_text(encoding="utf-8") if captured_prompts_file.exists() else ""
                all_cli_out = json.dumps([list_resp, fill_resp])
                for secret_val in (canary_pass, canary_totp, canary_bws_tok):
                    self.assertNotIn(secret_val, all_logs, "CANARY LEAKED IN LOGS!")
                    self.assertNotIn(secret_val, all_tg, "CANARY LEAKED IN TELEGRAM API CALLS!")
                    self.assertNotIn(secret_val, all_prompts, "CANARY LEAKED IN AGY PROMPTS!")
                    self.assertNotIn(secret_val, all_cli_out, "CANARY LEAKED IN CLI OUTPUT!")

                await bot.shutdown()
        finally:
            await cdp.stop()
            root_logger.removeHandler(log_handler)
            root_logger.setLevel(old_level)

    async def test_cdp_anti_phishing_redirect_race_and_non_password_field_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_bws = _write_fake_bws(td_p, td_p / "bws.json")
            bws = vault_broker.BwsClient(
                access_token="0.11111111-2222-3333-4444-555555555555.SYNTHETIC_TOK_AAAA:SYNTHETIC_KEY_BBBB",
                project_id="proj-1",
                bws_bin=fake_bws,
            )
            await bws.upsert_login(
                key="login/bank",
                label="Portal",
                domains=["portal.example.com"],
                username="alex",
                password="CANARY_NEVER_FILL_ON_EVIL",
            )

            # 1. Phishing domain lookalike rejected
            cdp_phish = _MockCdpServer(tab_url="https://portal.example.com.evil.com/login")
            await cdp_phish.start()
            try:
                broker = vault_broker.VaultBroker(
                    bws=bws,
                    cdp=vault_broker.CdpCredentialInjector(f"http://127.0.0.1:{cdp_phish.port}"),
                )
                res = await broker.handle_broker_request({"action": "fill", "secret": "login/bank"})
                self.assertFalse(res["ok"])
                self.assertIn("Domain pinning mismatch", res["error"])
                self.assertEqual(cdp_phish.inserted_texts, [])
            finally:
                await cdp_phish.stop()

            # 2. Live redirect race rejected before filling
            cdp_race = _MockCdpServer(
                tab_url="https://portal.example.com/login",
                live_url="https://attacker.example.net/steal",
            )
            await cdp_race.start()
            try:
                broker = vault_broker.VaultBroker(
                    bws=bws,
                    cdp=vault_broker.CdpCredentialInjector(f"http://127.0.0.1:{cdp_race.port}"),
                )
                res = await broker.handle_broker_request({"action": "fill", "secret": "login/bank"})
                self.assertFalse(res["ok"])
                self.assertIn("Domain pinning mismatch", res["error"])
                self.assertEqual(cdp_race.inserted_texts, [])
            finally:
                await cdp_race.stop()

            # 3. Non-password <input type="text"> target refused for password
            cdp_txt = _MockCdpServer(
                tab_url="https://portal.example.com/login",
                password_input_type="text",
            )
            await cdp_txt.start()
            try:
                broker = vault_broker.VaultBroker(
                    bws=bws,
                    cdp=vault_broker.CdpCredentialInjector(f"http://127.0.0.1:{cdp_txt.port}"),
                )
                res = await broker.handle_broker_request(
                    {"action": "fill", "secret": "login/bank", "fill_username": False}
                )
                self.assertFalse(res["ok"])
                self.assertIn('type="password"', res["error"])
                self.assertEqual(cdp_txt.inserted_texts, [])
            finally:
                await cdp_txt.stop()

    async def test_ingress_csrf_and_ttyd_http_websocket_proxy(self) -> None:
        """Verify VaultIngressServer blocks cross-site POSTs and transparently proxies ttyd HTTP + WebSocket."""
        ttyd_port = _find_free_port()
        ingress_port = _find_free_port()
        seen_paths: list[str] = []

        async def _mock_ttyd(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                req = (await reader.readline()).decode("latin-1").strip()
                path = req.split(" ")[1]
                seen_paths.append(path)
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
                    # Echo one raw WebSocket frame payload back
                    op, data = await _MockCdpServer._ws_read_frame(reader)
                    if op == 0x1:
                        await _MockCdpServer._ws_send_text(writer, "ECHO:" + data.decode("utf-8"))
                else:
                    body = f"UPSTREAM:{path}".encode("utf-8")
                    writer.write(
                        f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                        + body
                    )
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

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
            # 1. Cross-site POST blocked with 403
            r, w = await asyncio.open_connection("127.0.0.1", ingress_port)
            w.write(
                (
                    "POST /api/vault/save HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{ingress_port}\r\n"
                    "Sec-Fetch-Site: cross-site\r\n"
                    "Content-Length: 2\r\nConnection: close\r\n\r\n{}"
                ).encode()
            )
            await w.drain()
            resp_403 = (await r.read()).decode("utf-8")
            w.close()
            await w.wait_closed()
            self.assertIn("403 Forbidden", resp_403)

            # 2. GET /terminal redirects to ./terminal/
            r, w = await asyncio.open_connection("127.0.0.1", ingress_port)
            w.write(f"GET /terminal HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nConnection: close\r\n\r\n".encode())
            await w.drain()
            resp_302 = (await r.read()).decode("utf-8")
            w.close()
            await w.wait_closed()
            self.assertIn("302 Found", resp_302)
            self.assertIn("Location: ./terminal/", resp_302)

            # 3. GET /terminal/token proxies to upstream /token
            r, w = await asyncio.open_connection("127.0.0.1", ingress_port)
            w.write(f"GET /terminal/token HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nConnection: close\r\n\r\n".encode())
            await w.drain()
            resp_tok = (await r.read()).decode("utf-8")
            w.close()
            await w.wait_closed()
            self.assertIn("UPSTREAM:/token", resp_tok)

            # 4. WebSocket /terminal/ws proxies bidirectionally to upstream /ws
            ws = await vault_broker._MinimalWebSocket.connect(f"ws://127.0.0.1:{ingress_port}/terminal/ws")
            await ws.send_text("hello-ttyd")
            echoed = await ws.recv_text()
            await ws.close()
            self.assertEqual(echoed, "ECHO:hello-ttyd")
            self.assertIn("/ws", seen_paths)
        finally:
            await ingress.stop()
            ttyd_srv.close()
            await ttyd_srv.wait_closed()

    async def test_bws_project_diagnostics_404_explanations_and_plain_text_delete(self) -> None:
        """Verify bws secret delete handles plain-text stdout and 404 write errors produce exact diagnostics."""
        tok = "0.11111111-2222-3333-4444-555555555555.SYNTHETIC_TOK_AAAA:SYNTHETIC_KEY_BBBB"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)

            # Case 1: Writable project + plain-text `bws secret delete` stdout
            bws_ok_bin = _write_fake_bws(
                td_p,
                td_p / "db_ok.json",
                projects=[{"id": "proj-rw-1", "name": "Home Vault", "organizationId": "org-111"}],
                name="fake_bws_ok",
            )
            bws_ok = vault_broker.BwsClient(access_token=tok, project_id="proj-rw-1", bws_bin=bws_ok_bin)
            diag_ok = await bws_ok.diagnose_project_access()
            self.assertEqual(diag_ok["project_match"], {"id": "proj-rw-1", "name": "Home Vault"})
            self.assertEqual(diag_ok["project_warning"], "")
            created = await bws_ok.upsert_login(
                key="login/sample",
                label="Sample",
                domains=["example.com"],
                username="alice",
                password="SYNTHETIC_PASSWORD_DELETE_TEST",
            )
            self.assertTrue(await bws_ok.delete_secret(created["id"]))
            self.assertEqual(await bws_ok.list_metadata(), [])

            # Case 2: Matched project but Read-Only Machine Account -> 404 explains "Can read, write"
            bws_ro_bin = _write_fake_bws(
                td_p,
                td_p / "db_ro.json",
                projects=[{"id": "proj-ro-1", "name": "My Logins", "organizationId": "org-222"}],
                read_only_projects=["proj-ro-1"],
                name="fake_bws_ro",
            )
            bws_ro = vault_broker.BwsClient(access_token=tok, project_id="proj-ro-1", bws_bin=bws_ro_bin)
            with self.assertRaises(vault_broker.BwsError) as ctx_ro:
                await bws_ro.upsert_login(
                    key="login/sample",
                    label="Sample",
                    domains=["example.com"],
                    username="alice",
                    password="SYNTHETIC_PASSWORD_RO_TEST",
                )
            self.assertIn("Can read, write", str(ctx_ro.exception))
            self.assertIn("My Logins", str(ctx_ro.exception))
            self.assertNotIn("SYNTHETIC_PASSWORD_RO_TEST", str(ctx_ro.exception))

            # Case 3: User accidentally pasted Organization ID as bws_project_id
            bws_org = vault_broker.BwsClient(access_token=tok, project_id="org-111", bws_bin=bws_ok_bin)
            diag_org = await bws_org.diagnose_project_access()
            self.assertIsNone(diag_org["project_match"])
            self.assertIn("Organization ID", diag_org["project_warning"])
            self.assertIn("proj-rw-1", diag_org["project_warning"])
            with self.assertRaises(vault_broker.BwsError) as ctx_org:
                await bws_org.upsert_login(
                    key="login/sample",
                    label="Sample",
                    domains=["example.com"],
                    username="alice",
                    password="SYNTHETIC_PASSWORD_ORG_TEST",
                )
            self.assertIn("Organization ID", str(ctx_org.exception))
            self.assertIn("proj-rw-1", str(ctx_org.exception))

            # Case 4: Machine Account has 0 projects assigned + /api/vault/status exposes project_warning
            bws_empty_bin = _write_fake_bws(
                td_p, td_p / "db_empty.json", projects=[], name="fake_bws_empty"
            )
            bws_empty = vault_broker.BwsClient(access_token=tok, project_id="proj-missing", bws_bin=bws_empty_bin)
            ingress_port = _find_free_port()
            broker = vault_broker.VaultBroker(
                bws=bws_empty,
                cdp=vault_broker.CdpCredentialInjector(""),
            )
            ingress = vault_ingress.VaultIngressServer(
                broker, listen_host="127.0.0.1", listen_port=ingress_port
            )
            await ingress.start()
            try:
                r, w = await asyncio.open_connection("127.0.0.1", ingress_port)
                w.write(
                    f"GET /api/vault/status HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nConnection: close\r\n\r\n".encode()
                )
                await w.drain()
                raw_resp = (await r.read()).decode("utf-8")
                w.close()
                await w.wait_closed()
                body = json.loads(raw_resp.split("\r\n\r\n", 1)[1])
                self.assertTrue(body["ok"])
                self.assertEqual(body["projects"], [])
                self.assertIsNone(body["project_match"])
                self.assertIn("0 projects", body["project_warning"])
                self.assertIn("Can read, write", body["project_warning"])
            finally:
                await ingress.stop()

    async def test_vault_ingress_url_modes(self) -> None:
        """Verify HA Ingress button URL chooses /{slug}, /app/{slug}/ingress, or /config/apps."""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            agy_script = _write_fake_agy_script(td_p, "fake_agy.py", "pass\n")
            bot, _tg = _make_bot(
                td_p,
                {
                    "AGY_BIN": agy_script,
                    "HA_EXTERNAL_URL": "https://example.com",
                    "HA_ADDON_SLUG": "test_agy_bridge",
                },
            )
            bot.ha_ingress_panel = True
            self.assertEqual(bot._vault_ingress_url(), "https://example.com/test_agy_bridge")
            bot.ha_ingress_panel = False
            self.assertEqual(bot._vault_ingress_url(), "https://example.com/app/test_agy_bridge/ingress")
            bot.ha_addon_slug = ""
            self.assertEqual(bot._vault_ingress_url(), "https://example.com/config/apps")

    async def test_otp_and_browser_action_parsers_and_preview_stripping(self) -> None:
        """Verify [[request_otp:...]] and [[request_browser_action:...]] extract cleanly, preserve fences, and strip previews."""
        sample = (
            "Please verify the login:\n"
            "```text\n"
            "[[request_otp: Fenced Ignore | ignored.example.com]]\n"
            "[[request_browser_action: Fenced Ignore | ignored.example.com]]\n"
            "```\n"
            "[[request_otp: Portal SMS Code | portal.example.com, sso.example.com]]\n"
            "[[request_browser_action: Complete the slider puzzle | portal.example.com]]"
        )
        c1, otps = tg_format.extract_otp_requests(sample)
        self.assertEqual(otps, [("Portal SMS Code", ["portal.example.com", "sso.example.com"])])
        self.assertIn("Fenced Ignore", c1)
        c2, actions = tg_format.extract_browser_action_requests(c1)
        self.assertEqual(actions, [("Complete the slider puzzle", "portal.example.com")])
        self.assertNotIn("Complete the slider puzzle", c2)
        self.assertIn("Fenced Ignore", c2)

        # In-flight streaming preview stripping hides incomplete directive tails
        for partial in (
            "Working on login...\n[[request_otp: SMS",
            "Almost there...\n[[request_browser_action: Slide",
            "Need password...\n[[request_credential: foo | Bar",
        ):
            stripped = tg_format.strip_vault_request_tags(partial)
            self.assertNotIn("[[request_", stripped)

    async def test_static_pin_and_split_box_cdp_injection_zero_leak(self) -> None:
        """Verify static PIN storage, 6-box split CDP digit-by-digit injection, length guard, and zero leakage."""
        tok = "0.11111111-2222-3333-4444-555555555555.SYNTHETIC_TOK_PIN:SYNTHETIC_KEY_PIN"
        canary_pin = "948271"
        canary_pw = "CANARY_PW_STATIC_PIN_TEST"

        log_buf = io.StringIO()
        log_handler = logging.StreamHandler(log_buf)
        log_handler.setLevel(logging.DEBUG)
        root_logger = logging.getLogger()
        old_level = root_logger.level
        root_logger.setLevel(logging.DEBUG)
        root_logger.addHandler(log_handler)

        cdp = _MockCdpServer(tab_url="https://portal.example.com/pin", split_boxes=6)
        await cdp.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                fake_bws = _write_fake_bws(td_p, td_p / "bws_pin.json", name="fake_bws_pin")
                bws = vault_broker.BwsClient(access_token=tok, project_id="proj-1", bws_bin=fake_bws)
                sock_path = str(td_p / "vault_pin.sock")
                broker = vault_broker.VaultBroker(
                    bws=bws,
                    cdp=vault_broker.CdpCredentialInjector(f"http://127.0.0.1:{cdp.port}"),
                    socket_path=sock_path,
                )
                await broker.start_socket_server()
                try:
                    meta = await broker.save_from_ui(
                        key="login/wallet",
                        label="Wallet Portal",
                        domains="portal.example.com",
                        username="alice",
                        password=canary_pw,
                        pin=canary_pin,
                    )
                    self.assertTrue(meta["has_pin"])
                    listed = await bws.list_metadata()
                    self.assertEqual(len(listed), 1)
                    self.assertTrue(listed[0]["has_pin"])
                    self.assertNotIn(canary_pin, json.dumps(listed))

                    # Fill via CLI socket (`vault-fill --secret login/wallet --pin-only --submit`)
                    fill_resp = await asyncio.to_thread(
                        vault_cli._send_broker_request,
                        {
                            "action": "fill",
                            "secret": "login/wallet",
                            "fill_username": False,
                            "fill_password": False,
                            "fill_totp": False,
                            "fill_pin": True,
                            "submit": True,
                        },
                        sock_path,
                    )
                    self.assertTrue(fill_resp["ok"], fill_resp)
                    self.assertEqual(fill_resp["filled"], ["pin"])
                    self.assertEqual(fill_resp["split_boxes"], 6)
                    self.assertTrue(fill_resp["submitted"])
                    self.assertEqual(cdp.split_focus_indices, [0, 1, 2, 3, 4, 5])
                    self.assertEqual(cdp.inserted_texts, ["9", "4", "8", "2", "7", "1"])

                    # PIN digits MUST NEVER appear in any JS Runtime.evaluate source string
                    all_evals = "\n".join(cdp.eval_expressions)
                    self.assertNotIn(canary_pin, all_evals)
                    self.assertNotIn(canary_pin, json.dumps(fill_resp))
                    self.assertNotIn(canary_pin, log_buf.getvalue())
                    self.assertNotIn(canary_pw, log_buf.getvalue())

                    # Too-long PIN (> 6 boxes) fails closed
                    await broker.save_from_ui(
                        key="login/wallet",
                        label="Wallet Portal",
                        domains="portal.example.com",
                        username="alice",
                        password=canary_pw,
                        pin="1234567",
                    )
                    too_long = await broker.handle_broker_request(
                        {
                            "action": "fill",
                            "secret": "login/wallet",
                            "fill_username": False,
                            "fill_password": False,
                            "fill_pin": True,
                        }
                    )
                    self.assertFalse(too_long["ok"])
                    self.assertIn("exceeds 6 split input boxes", too_long["error"])
                finally:
                    await broker.stop_socket_server()
        finally:
            await cdp.stop()
            root_logger.removeHandler(log_handler)
            root_logger.setLevel(old_level)

    async def test_ephemeral_otp_directive_blind_inject_and_redirect_guard(self) -> None:
        """Full E2E test of [[request_otp:...]] -> Vault UI /api/vault/inject-otp -> split CDP -> agy resume (zero leak)."""
        canary_otp = "654321"
        tok = "0.11111111-2222-3333-4444-555555555555.SYNTHETIC_TOK_OTP:SYNTHETIC_KEY_OTP"

        log_buf = io.StringIO()
        log_handler = logging.StreamHandler(log_buf)
        log_handler.setLevel(logging.DEBUG)
        root_logger = logging.getLogger()
        old_level = root_logger.level
        root_logger.setLevel(logging.DEBUG)
        root_logger.addHandler(log_handler)

        cdp = _MockCdpServer(tab_url="https://portal.example.com/verify", split_boxes=6)
        await cdp.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                fake_bws = _write_fake_bws(td_p, td_p / "bws_otp.json", name="fake_bws_otp")
                prompts_file = td_p / "otp_prompts.jsonl"
                fake_agy = _write_fake_agy_script(
                    td_p,
                    "fake_agy_otp.py",
                    f"""
                    import json, sys
                    from pathlib import Path
                    LOG = Path({str(prompts_file)!r})
                    print(json.dumps({{"event": "init", "conversation_id": "conv-otp", "init": {{}}}}), flush=True)
                    for line in sys.stdin:
                        line = line.strip()
                        if not line: continue
                        content = json.loads(line)["message"]["content"]
                        with LOG.open("a", encoding="utf-8") as fh:
                            fh.write(json.dumps(content) + "\\n")
                        if "login now" in content.lower():
                            resp = "Site requires SMS code:\\n[[request_otp: Portal SMS Code | portal.example.com]]"
                        else:
                            resp = "Verification succeeded — now logged in."
                        print(json.dumps({{"event": "result", "result": {{"conversation_id": "conv-otp", "status": "SUCCESS", "response": resp, "num_turns": 1}}}}), flush=True)
                    """,
                )
                ingress_port = _find_free_port()
                bot, tg = _make_bot(
                    td_p,
                    {
                        "AGY_BIN": fake_agy,
                        "HA_EXTERNAL_URL": "https://example.com",
                        "HA_ADDON_SLUG": "test_agy_bridge",
                        "BWS_ACCESS_TOKEN": tok,
                        "BWS_PROJECT_ID": "proj-1",
                        "BWS_BIN": fake_bws,
                        "CHROMIUM_CDP_URL": f"http://127.0.0.1:{cdp.port}",
                        "VAULT_SOCKET_PATH": str(td_p / "vault_otp.sock"),
                        "INGRESS_PORT": str(ingress_port),
                        "STREAMING_MODE": "off",
                    },
                )
                await bot.bootstrap()
                try:
                    # 1. Agent emits [[request_otp:...]] in private DM
                    await bot.handle_message(
                        {
                            "message_id": 10,
                            "chat": {"id": 100, "type": "private"},
                            "from": {"id": 100, "first_name": "Alex"},
                            "text": "login now",
                        }
                    )
                    # Check /api/vault/status exposes cdp_tabs + pending kind=otp
                    r, w = await asyncio.open_connection("127.0.0.1", ingress_port)
                    w.write(
                        f"GET /api/vault/status HTTP/1.1\r\nHost: 127.0.0.1:{ingress_port}\r\nConnection: close\r\n\r\n".encode()
                    )
                    await w.drain()
                    status_body = json.loads((await r.read()).decode("utf-8").split("\r\n\r\n", 1)[1])
                    w.close()
                    await w.wait_closed()
                    self.assertEqual(len(status_body["cdp_tabs"]), 1)
                    self.assertEqual(status_body["cdp_tabs"][0]["origin"], "https://portal.example.com")
                    self.assertEqual(len(status_body["pending"]), 1)
                    self.assertEqual(status_body["pending"][0]["kind"], "otp")
                    req_id = status_body["pending"][0]["request_id"]

                    # 2. Owner blind-injects ephemeral OTP via POST /api/vault/inject-otp
                    post_body = json.dumps(
                        {
                            "request_id": req_id,
                            "tab_id": "tab-1",
                            "code": canary_otp,
                            "mode": "otp",
                            "submit": True,
                        }
                    ).encode("utf-8")
                    r, w = await asyncio.open_connection("127.0.0.1", ingress_port)
                    w.write(
                        (
                            "POST /api/vault/inject-otp HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{ingress_port}\r\n"
                            "Content-Type: application/json\r\n"
                            f"Content-Length: {len(post_body)}\r\n"
                            "Sec-Fetch-Site: same-origin\r\n"
                            "Connection: close\r\n\r\n"
                        ).encode()
                        + post_body
                    )
                    await w.drain()
                    raw_http = (await r.read()).decode("utf-8")
                    w.close()
                    await w.wait_closed()
                    self.assertIn("200 OK", raw_http)
                    inject_json = json.loads(raw_http.split("\r\n\r\n", 1)[1])
                    self.assertTrue(inject_json["ok"])
                    self.assertEqual(inject_json["split_boxes"], 6)
                    self.assertTrue(inject_json["submitted"])
                    self.assertEqual(cdp.inserted_texts, ["6", "5", "4", "3", "2", "1"])

                    # Wait briefly for auto-resume follow-up turn
                    for _ in range(30):
                        if prompts_file.exists() and len(prompts_file.read_text(encoding="utf-8").splitlines()) >= 2:
                            break
                        await asyncio.sleep(0.1)

                    # Ephemeral code was NEVER saved to Bitwarden and NEVER leaked anywhere!
                    self.assertEqual(await bot.bws_client.list_metadata(), [])
                    self.assertEqual(bot.vault_broker.pending.list_active(), [])
                    all_prompts = prompts_file.read_text(encoding="utf-8")
                    self.assertIn("blindly injected the one-time verification code", all_prompts)
                    for surf in (log_buf.getvalue(), json.dumps(tg.calls, default=str), all_prompts, "\n".join(cdp.eval_expressions)):
                        self.assertNotIn(canary_otp, surf, "CANARY OTP LEAKED!")

                    # 3. Anti-redirect guard: tab navigated to attacker origin -> rejected!
                    cdp.inserted_texts.clear()
                    cdp.live_url = "https://evil.example.net/steal"
                    post_bad = json.dumps({"tab_id": "tab-1", "code": "999888", "mode": "otp"}).encode("utf-8")
                    r, w = await asyncio.open_connection("127.0.0.1", ingress_port)
                    w.write(
                        (
                            "POST /api/vault/inject-otp HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{ingress_port}\r\n"
                            "Content-Type: application/json\r\n"
                            f"Content-Length: {len(post_bad)}\r\n"
                            "Sec-Fetch-Site: same-origin\r\n"
                            "Connection: close\r\n\r\n"
                        ).encode()
                        + post_bad
                    )
                    await w.drain()
                    resp_bad = (await r.read()).decode("utf-8")
                    w.close()
                    await w.wait_closed()
                    self.assertIn("400 Bad Request", resp_bad)
                    self.assertEqual(cdp.inserted_texts, [])

                    # 4. Group [[request_otp:...]] is ignored
                    await bot.handle_message(
                        {
                            "message_id": 11,
                            "chat": {"id": -9001, "type": "supergroup"},
                            "from": {"id": 100, "first_name": "Alex"},
                            "text": "@testbot login now",
                        }
                    )
                    self.assertEqual(bot.vault_broker.pending.list_active(), [])
                finally:
                    await bot.shutdown()
        finally:
            await cdp.stop()
            root_logger.removeHandler(log_handler)
            root_logger.setLevel(old_level)

    async def test_browser_handoff_directive_callbacks_and_browser_command(self) -> None:
        """Verify [[request_browser_action:...]], Open Chromium URL derivation, bh:done/cancel callbacks, and /browser."""
        cdp = _MockCdpServer(tab_url="https://portal.example.com/challenge")
        await cdp.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                prompts_file = td_p / "bh_prompts.jsonl"
                fake_agy = _write_fake_agy_script(
                    td_p,
                    "fake_agy_bh.py",
                    f"""
                    import json, sys
                    from pathlib import Path
                    LOG = Path({str(prompts_file)!r})
                    print(json.dumps({{"event": "init", "conversation_id": "conv-bh", "init": {{}}}}), flush=True)
                    for line in sys.stdin:
                        line = line.strip()
                        if not line: continue
                        content = json.loads(line)["message"]["content"]
                        with LOG.open("a", encoding="utf-8") as fh:
                            fh.write(json.dumps(content) + "\\n")
                        if "open site" in content.lower():
                            resp = "Captcha detected:\\n[[request_browser_action: Complete the slider puzzle | portal.example.com]]"
                        else:
                            resp = "Resumed after manual browser step!"
                        print(json.dumps({{"event": "result", "result": {{"conversation_id": "conv-bh", "status": "SUCCESS", "response": resp, "num_turns": 1}}}}), flush=True)
                    """,
                )
                bot, tg = _make_bot(
                    td_p,
                    {
                        "AGY_BIN": fake_agy,
                        "HA_EXTERNAL_URL": "https://example.com",
                        "CHROMIUM_CDP_URL": f"http://127.0.0.1:{cdp.port}",
                        "STREAMING_MODE": "off",
                    },
                )
                # 1. Verify _chromium_ingress_url auto-derivation & overrides
                bot.cdp_injector.cdp_url = "http://deadbeef-chromium:9222"
                self.assertEqual(
                    bot._chromium_ingress_url(),
                    "https://example.com/app/deadbeef_chromium/ingress",
                )
                bot.chromium_addon_slug = "custom_chrome_slug"
                self.assertEqual(
                    bot._chromium_ingress_url(),
                    "https://example.com/app/custom_chrome_slug/ingress",
                )
                bot.chromium_addon_slug = ""
                bot.cdp_injector.cdp_url = f"http://127.0.0.1:{cdp.port}"
                self.assertEqual(bot._chromium_ingress_url(), "https://example.com/config/apps")
                bot.chromium_addon_slug = "deadbeef_chromium"

                # 2. Agent emits [[request_browser_action:...]] in private DM
                await bot.handle_message(
                    {
                        "message_id": 30,
                        "chat": {"id": 100, "type": "private"},
                        "from": {"id": 100, "first_name": "Alex"},
                        "text": "open site",
                    }
                )
                self.assertEqual(len(bot._pending_browser_handoffs), 1)
                hid = next(iter(bot._pending_browser_handoffs))
                bh_msgs = [
                    c[1] for c in tg.calls
                    if c[0] in ("sendMessage", "sendFormattedText") and "Manual Browser Step Needed" in str(c[1].get("text", ""))
                ]
                self.assertEqual(len(bh_msgs), 1)
                kb_rows = bh_msgs[0]["reply_markup"]["inline_keyboard"]
                self.assertEqual(kb_rows[0][0]["url"], "https://example.com/app/deadbeef_chromium/ingress")
                self.assertEqual(kb_rows[1][0]["callback_data"], f"bh:done:{hid}")
                self.assertEqual(kb_rows[1][1]["callback_data"], f"bh:cancel:{hid}")

                # 3. Unauthorized user clicking bh:done is blocked and handoff stays pending
                await bot.handle_callback_query(
                    {
                        "id": "cb-unauth",
                        "from": {"id": 999, "first_name": "Eve"},
                        "data": f"bh:done:{hid}",
                        "message": {"message_id": 500, "chat": {"id": 100, "type": "private"}},
                    }
                )
                self.assertIn(hid, bot._pending_browser_handoffs)

                # 4. Owner clicks bh:done -> consumes handoff and resumes agy
                await bot.handle_callback_query(
                    {
                        "id": "cb-done",
                        "from": {"id": 100, "first_name": "Alex"},
                        "data": f"bh:done:{hid}",
                        "message": {"message_id": 500, "chat": {"id": 100, "type": "private"}},
                    }
                )
                self.assertNotIn(hid, bot._pending_browser_handoffs)
                for _ in range(30):
                    if prompts_file.exists() and len(prompts_file.read_text(encoding="utf-8").splitlines()) >= 2:
                        break
                    await asyncio.sleep(0.1)
                all_prompts = prompts_file.read_text(encoding="utf-8")
                self.assertIn("Browser handoff completed", all_prompts)
                self.assertIn("Complete the slider puzzle", all_prompts)

                # 5. bh:cancel removes handoff without triggering another agy turn
                before_lines = len(prompts_file.read_text(encoding="utf-8").splitlines())
                bot._pending_browser_handoffs["hid-cancel"] = {
                    "chat_id": 100,
                    "thread_id": 0,
                    "reason": "Solve puzzle",
                    "domain": "portal.example.com",
                    "created_at": 1e12,
                    "expires_at": 1e13,
                }
                await bot.handle_callback_query(
                    {
                        "id": "cb-cancel",
                        "from": {"id": 100, "first_name": "Alex"},
                        "data": "bh:cancel:hid-cancel",
                        "message": {"message_id": 501, "chat": {"id": 100, "type": "private"}},
                    }
                )
                self.assertNotIn("hid-cancel", bot._pending_browser_handoffs)
                await asyncio.sleep(0.15)
                self.assertEqual(len(prompts_file.read_text(encoding="utf-8").splitlines()), before_lines)

                # 6. /browser command lists open tab origins + Open Chromium button in DM, blocked in group
                tg.calls.clear()
                await bot.handle_message(
                    {
                        "message_id": 31,
                        "chat": {"id": 100, "type": "private"},
                        "from": {"id": 100, "first_name": "Alex"},
                        "text": "/browser",
                    }
                )
                dm_browser = [c[1] for c in tg.calls if c[0] in ("sendMessage", "sendFormattedText")]
                self.assertTrue(any("https://portal.example.com" in str(m.get("text", "")) for m in dm_browser))
                self.assertTrue(
                    any(
                        "https://example.com/app/deadbeef_chromium/ingress" in json.dumps(m.get("reply_markup") or {})
                        for m in dm_browser
                    )
                )

                tg.calls.clear()
                await bot.handle_message(
                    {
                        "message_id": 32,
                        "chat": {"id": -9001, "type": "supergroup"},
                        "from": {"id": 100, "first_name": "Alex"},
                        "text": "/browser",
                    }
                )
                grp_browser = [c[1] for c in tg.calls if c[0] in ("sendMessage", "sendFormattedText")]
                self.assertTrue(any("restricted to private DMs" in str(m.get("text", "")) for m in grp_browser))

                await bot.shutdown()
        finally:
            await cdp.stop()

    async def test_v231_update_domains_silent_csv_save_and_ui_features(self) -> None:
        """Verify /api/vault/update-domains preserves secret values, silent CSV saves skip DM spam, and UI/skill support host:port & Chrome picker."""
        tok = "0.11111111-2222-3333-4444-555555555555.SYNTHETIC_TOK_V231:SYNTHETIC_KEY_V231"
        saved_events: list[tuple[object, dict]] = []

        async def _on_saved(req, meta) -> None:
            saved_events.append((req, dict(meta)))

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_bws = _write_fake_bws(td_p, td_p / "bws_v231.json", name="fake_bws_v231")
            bws = vault_broker.BwsClient(access_token=tok, project_id="proj-1", bws_bin=fake_bws)
            broker = vault_broker.VaultBroker(
                bws=bws,
                cdp=vault_broker.CdpCredentialInjector(""),
                on_secret_saved=_on_saved,
            )
            ingress_port = _find_free_port()
            ingress = vault_ingress.VaultIngressServer(
                broker, listen_host="127.0.0.1", listen_port=ingress_port
            )
            await ingress.start()
            try:
                async def _post(path: str, obj: dict, extra_headers: str = "") -> tuple[int, dict]:
                    raw_body = json.dumps(obj).encode("utf-8")
                    r, w = await asyncio.open_connection("127.0.0.1", ingress_port)
                    w.write(
                        (
                            f"POST {path} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{ingress_port}\r\n"
                            f"Content-Type: application/json\r\n"
                            f"Content-Length: {len(raw_body)}\r\n"
                            f"{extra_headers}"
                            f"Connection: close\r\n\r\n"
                        ).encode("utf-8")
                        + raw_body
                    )
                    await w.drain()
                    raw_resp = (await r.read()).decode("utf-8")
                    w.close()
                    await w.wait_closed()
                    head, body_txt = raw_resp.split("\r\n\r\n", 1)
                    code = int(head.splitlines()[0].split()[1])
                    return code, json.loads(body_txt)

                # 1. Create a login initially pinned to a bare local IP with TOTP + PIN
                code, created = await _post(
                    "/api/vault/save",
                    {
                        "key": "login/media-indexer",
                        "label": "Media Indexer",
                        "domains": "192.168.1.50",
                        "username": "admin",
                        "password": "SYNTHETIC_KEEP_ME_INTACT",
                        "totp_secret": "JBSWY3DPEHPK3PXP",
                        "pin": "246810",
                    },
                )
                self.assertEqual(code, 200)
                self.assertTrue(created["ok"])
                self.assertEqual(created["domains"], ["192.168.1.50"])
                self.assertEqual(len(saved_events), 1)
                sid = created["id"]

                # 2. Update pinned domains to exact host:port without touching password/TOTP/PIN
                code2, upd = await _post(
                    "/api/vault/update-domains",
                    {"id": sid, "domains": "192.168.1.50:9696"},
                )
                self.assertEqual(code2, 200)
                self.assertTrue(upd["ok"])
                self.assertEqual(upd["domains"], ["192.168.1.50:9696"])
                self.assertTrue(upd["has_totp"])
                self.assertTrue(upd["has_pin"])
                self.assertEqual(upd["label"], "Media Indexer")
                # Confirm underlying credentials are 100% intact and port pinning is strict
                meta_after, secret_after = await bws.get_login_for_injection("login/media-indexer")
                self.assertEqual(meta_after["domains"], ["192.168.1.50:9696"])
                self.assertEqual(secret_after["username"], "admin")
                self.assertEqual(secret_after["password"], "SYNTHETIC_KEEP_ME_INTACT")
                self.assertEqual(secret_after["totp_secret"], "JBSWY3DPEHPK3PXP")
                self.assertEqual(secret_after["pin"], "246810")
                self.assertTrue(
                    vault_broker.is_url_allowed_for_domains(
                        "http://192.168.1.50:9696/login", meta_after["domains"]
                    )
                )
                self.assertFalse(
                    vault_broker.is_url_allowed_for_domains(
                        "http://192.168.1.50:8989/login", meta_after["domains"]
                    )
                )

                # 3. Validation & CSRF checks on /api/vault/update-domains
                code_bad_id, _ = await _post(
                    "/api/vault/update-domains", {"id": "../bad", "domains": "example.com"}
                )
                self.assertEqual(code_bad_id, 400)
                code_bad_dom, _ = await _post(
                    "/api/vault/update-domains", {"id": sid, "domains": "*.example.com"}
                )
                self.assertEqual(code_bad_dom, 400)
                code_csrf, _ = await _post(
                    "/api/vault/update-domains",
                    {"id": sid, "domains": "example.com"},
                    extra_headers="Origin: null\r\n",
                )
                self.assertEqual(code_csrf, 403)

                # 4. Silent CSV batch save skips on_secret_saved when request_id is empty
                saved_events.clear()
                code_s, res_s = await _post(
                    "/api/vault/save",
                    {
                        "key": "login/csv-imported",
                        "label": "CSV Service",
                        "domains": "192.168.1.50:8080",
                        "username": "user1",
                        "password": "SYNTHETIC_CSV_PASSWORD",
                        "silent": True,
                    },
                )
                self.assertEqual(code_s, 200)
                self.assertTrue(res_s["ok"])
                self.assertEqual(res_s["domains"], ["192.168.1.50:8080"])
                self.assertEqual(len(saved_events), 0)

                # Pending request ALWAYS fires on_secret_saved even if silent=True
                req = broker.pending.create(
                    chat_id=100,
                    thread_id=0,
                    key="login/pending-site",
                    label="Pending Site",
                    domains=["portal.example.com"],
                )
                code_p, res_p = await _post(
                    "/api/vault/save",
                    {
                        "request_id": req.request_id,
                        "key": "login/pending-site",
                        "label": "Pending Site",
                        "domains": "portal.example.com",
                        "username": "alice",
                        "password": "SYNTHETIC_PENDING_PW",
                        "silent": True,
                    },
                )
                self.assertEqual(code_p, 200)
                self.assertTrue(res_p["ok"])
                self.assertEqual(len(saved_events), 1)
            finally:
                await ingress.stop()

        # 5. Vault UI & vault_skill.md content invariants (host:port chips, Chrome picker, zero web storage)
        html = vault_ingress.VAULT_UI_HTML
        self.assertIn('autocomplete="username"', html)
        self.assertIn('autocomplete="current-password"', html)
        self.assertIn('id="open-tab-chips"', html)
        self.assertIn('id="csv-import-card"', html)
        self.assertIn("./api/vault/update-domains", html)
        self.assertIn("tabMatchesDomainEntry", html)
        self.assertNotIn("localStorage", html)
        self.assertNotIn("sessionStorage", html)

        skill_text = (
            Path(__file__).resolve().parent.parent / "agy_telegram_bridge" / "vault_skill.md"
        ).read_text(encoding="utf-8")
        self.assertIn("host:port", skill_text)
        self.assertIn("192.168.1.50:9696", skill_text)


if __name__ == "__main__":
    unittest.main()
