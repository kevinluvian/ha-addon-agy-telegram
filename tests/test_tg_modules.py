"""Comprehensive unit tests for tg_format.py and tg_api.py (stdlib unittest)."""

from __future__ import annotations

import asyncio
import http.client
import io
import json
import os
import socket
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

# Support importing from repo root
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agy_telegram_bridge import tg_api, tg_format  # noqa: E402
from agy_telegram_bridge.tg_api import (  # noqa: E402
    TelegramAPI,
    TelegramAPIError,
    _NoDelayHTTPSConnection,
    _build_multipart_body,
)


class FakeHTTPResponse:
    """Minimal mock of http.client.HTTPResponse for keep-alive & download tests."""

    def __init__(
        self,
        status: int = 200,
        body: bytes | dict[str, Any] = b'{"ok": true, "result": true}',
        headers: dict[str, str] | None = None,
        version: int = 11,
    ) -> None:
        self.status = status
        if isinstance(body, dict):
            self._data = json.dumps(body).encode("utf-8")
        else:
            self._data = body
        self._stream = io.BytesIO(self._data)
        self._headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.version = version

    def read(self, amt: int | None = None) -> bytes:
        return self._stream.read() if amt is None else self._stream.read(amt)

    def getheader(self, name: str, default: str | None = None) -> str | None:
        return self._headers.get(name.lower(), default)


class FakeHTTPSConnection:
    """Mock HTTPSConnection recording requests and replaying queued responses/errors."""

    def __init__(self, script: list[Any], *, conn_id: int = 0) -> None:
        self.conn_id = conn_id
        self.script = script
        self.requests: list[tuple[str, str, bytes | None, dict[str, str]]] = []
        self.closed = False
        self.timeout: float | None = 40.0
        self.sock: Any = None

    def request(
        self,
        method: str,
        url: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.requests.append((method, url, body, dict(headers or {})))
        if self.script and isinstance(self.script[0], BaseException):
            raise self.script.pop(0)

    def getresponse(self) -> FakeHTTPResponse:
        if not self.script:
            raise AssertionError("FakeHTTPSConnection ran out of scripted responses")
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self) -> None:
        self.closed = True


class TestReactionEmojis(unittest.TestCase):
    def test_whitelist_has_exact_73_emojis(self) -> None:
        self.assertEqual(len(tg_format.VALID_REACTION_EMOJIS), 73)
        for em in ("👀", "🫡", "🤔", "⚡", "👨‍💻", "👍", "❤", "✍", "🔥"):
            self.assertIn(em, tg_format.VALID_REACTION_EMOJIS)

    def test_normalize_standard_and_variation_selector(self) -> None:
        self.assertEqual(tg_format.normalize_reaction_emoji("👀"), ("emoji", "👀"))
        self.assertEqual(tg_format.normalize_reaction_emoji("  🫡  "), ("emoji", "🫡"))
        # Variation selector-16 (\uFE0F) stripped automatically
        self.assertEqual(tg_format.normalize_reaction_emoji("❤️"), ("emoji", "❤"))
        self.assertEqual(tg_format.normalize_reaction_emoji("✍️"), ("emoji", "✍"))
        self.assertEqual(tg_format.normalize_reaction_emoji("❤️‍🔥"), ("emoji", "❤‍🔥"))
        self.assertEqual(tg_format.normalize_reaction_emoji("🤷‍♂️"), ("emoji", "🤷‍♂"))
        self.assertEqual(tg_format.normalize_reaction_emoji("🕊️"), ("emoji", "🕊"))
        self.assertTrue(tg_format.is_valid_reaction_emoji("❤️"))
        self.assertTrue(tg_format.is_valid_reaction_emoji("👀"))

    def test_normalize_custom_emoji_and_invalid(self) -> None:
        self.assertEqual(
            tg_format.normalize_reaction_emoji("5368324170671202286"),
            ("custom_emoji", "5368324170671202286"),
        )
        # Custom emoji ID is not a standard emoji
        self.assertFalse(tg_format.is_valid_reaction_emoji("5368324170671202286"))

        for bad in ("", "   ", None, "⏳", "🤖", "🔄", "⚙️", "hello"):
            self.assertEqual(tg_format.normalize_reaction_emoji(bad), (None, None))
            self.assertFalse(tg_format.is_valid_reaction_emoji(bad))


class TestSanitizeFileLinks(unittest.TestCase):
    def test_markdown_and_bare_file_links(self) -> None:
        src = (
            "Check [bot.py](file:///app/bot.py) and [`BridgeBot`](file:///app/bot.py#L262-L300).\n"
            "Also see file:///data/home/workspace/CORE.md, or <file:///etc/hosts>.\n"
            "Keep [Telegram](https://core.telegram.org/bots/api)."
        )
        out = tg_format.sanitize_file_links(src)
        self.assertNotIn("file://", out)
        self.assertIn("`bot.py`", out)
        self.assertIn("`BridgeBot`", out)
        self.assertNotIn("``BridgeBot``", out)
        self.assertIn("`/data/home/workspace/CORE.md`,", out)
        self.assertIn("`/etc/hosts`", out)
        self.assertIn("[Telegram](https://core.telegram.org/bots/api)", out)

    def test_preserves_fenced_code_blocks(self) -> None:
        src = "Outside [a.py](file:///a.py)\n```bash\ncurl file:///local/path\n```\nDone."
        out = tg_format.sanitize_file_links(src)
        self.assertIn("Outside `a.py`", out)
        self.assertIn("curl file:///local/path", out)


class TestMarkdownToTelegramHTML(unittest.TestCase):
    def test_inline_formatting_and_snake_case_safety(self) -> None:
        md = (
            "**bold** __also bold__ *italic* _word italic_ ***both*** "
            "~~strike~~ ||secret|| `a < b & c` "
            "ha_addon_agy_telegram foo_bar_baz __init__"
        )
        html = tg_format.markdown_to_telegram_html(md)
        self.assertIn("<b>bold</b>", html)
        self.assertIn("<b>also bold</b>", html)
        self.assertIn("<i>italic</i>", html)
        self.assertIn("<i>word italic</i>", html)
        self.assertIn("<b><i>both</i></b>", html)
        self.assertIn("<s>strike</s>", html)
        self.assertIn("<tg-spoiler>secret</tg-spoiler>", html)
        self.assertIn("<code>a &lt; b &amp; c</code>", html)
        # Identifiers with underscores must NOT be italicized
        self.assertIn("ha_addon_agy_telegram", html)
        self.assertIn("foo_bar_baz", html)
        self.assertNotIn("<i>addon</i>", html)
        self.assertNotIn("<i>bar</i>", html)

    def test_headings_lists_blockquotes_links_and_code_blocks(self) -> None:
        md = (
            "# Main Title\n"
            "## **Bold Heading**\n"
            "- [x] Done task\n"
            "- [ ] Open task\n"
            "- Plain bullet\n"
            "> Short quote\n"
            "\n"
            "See [Wiki](https://en.wikipedia.org/wiki/Python_(programming_language)) "
            "and [Search](https://example.com/?a=1&b=2) and [f.py](file:///f.py).\n"
            "```python\n"
            "if x < 10 and y > 0:\n"
            "    print('**literal**')\n"
            "```\n"
            "<script>alert(1)</script>"
        )
        html = tg_format.markdown_to_telegram_html(md)
        self.assertIn("<b>Main Title</b>", html)
        self.assertIn("<b>Bold Heading</b>", html)
        self.assertNotIn("<b><b>", html)
        self.assertIn("☑ Done task", html)
        self.assertIn("☐ Open task", html)
        self.assertIn("• Plain bullet", html)
        self.assertIn("<blockquote>Short quote</blockquote>", html)
        self.assertIn(
            '<a href="https://en.wikipedia.org/wiki/Python_(programming_language)">Wiki</a>',
            html,
        )
        self.assertIn('<a href="https://example.com/?a=1&amp;b=2">Search</a>', html)
        self.assertIn("<code>f.py</code>", html)
        self.assertNotIn("file://", html)
        self.assertIn(
            '<pre><code class="language-python">if x &lt; 10 and y &gt; 0:\n'
            "    print('**literal**')</code></pre>",
            html,
        )
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)

    def test_expandable_blockquote_for_long_quotes(self) -> None:
        md = "\n".join(f"> Line {i}" for i in range(7))
        html = tg_format.markdown_to_telegram_html(md)
        self.assertTrue(html.startswith("<blockquote expandable>"))
        self.assertTrue(html.endswith("</blockquote>"))

    def test_preserves_tg_time_tag(self) -> None:
        md = 'Meeting at <tg-time unix="1700000000" format="t">20:00</tg-time>.'
        html = tg_format.markdown_to_telegram_html(md)
        self.assertIn('<tg-time unix="1700000000" format="t">20:00</tg-time>', html)

    def test_nested_bold_italic_never_misnests(self) -> None:
        self.assertEqual(
            tg_format.markdown_to_telegram_html("**bold *italic***"),
            "<b>bold <i>italic</i></b>",
        )
        self.assertEqual(
            tg_format.markdown_to_telegram_html("*italic **bold***"),
            "<i>italic <b>bold</b></i>",
        )
        # Crossed markers must never emit misnested <b>...<i>...</b>...</i>
        crossed = tg_format.markdown_to_telegram_html("**a *b** c*")
        self.assertNotIn("</b></i>", crossed)
        self.assertIn("<b>a *b</b>", crossed)


class TestRichMarkdownAndDetection(unittest.TestCase):
    def test_sanitize_rich_markdown(self) -> None:
        md = (
            "Prices: $20 and $30.50 (already \\$50).\n"
            "Formula: $$E = mc^2$$\n"
            "Raw tags: <chat_id> and a < b and x > y.\n"
            "> Quoted line with <placeholder>\n"
            "<tg-thinking>Working...</tg-thinking>\n"
            "<details><summary>Info</summary>Hidden</details>\n"
            "Code: `$100 <tag>`\n"
            "```bash\necho $100 <foo>\n```\n"
            "[file](file:///app/x.py)"
        )
        out = tg_format.sanitize_rich_markdown(md)
        self.assertIn("\\$20 and \\$30.50 (already \\$50).", out)
        self.assertIn("$$E = mc^2$$", out)
        self.assertIn("&lt;chat_id&gt;", out)
        self.assertIn("a &lt; b and x &gt; y", out)
        self.assertIn("> Quoted line with &lt;placeholder&gt;", out)
        self.assertIn("<tg-thinking>Working...</tg-thinking>", out)
        self.assertIn("<details><summary>Info</summary>Hidden</details>", out)
        self.assertIn("`$100 <tag>`", out)
        self.assertIn("echo $100 <foo>", out)
        self.assertIn("`file`", out)
        self.assertNotIn("file://", out)

    def test_needs_rich_message(self) -> None:
        self.assertFalse(tg_format.needs_rich_message("Done, Master Alex — lights off."))
        # Heading inside fenced code block must NOT trigger rich mode
        self.assertFalse(tg_format.needs_rich_message("```python\n# comment\nx = 1\n```"))
        self.assertTrue(tg_format.needs_rich_message("# Report\nAll clear."))
        self.assertTrue(tg_format.needs_rich_message("| A | B |\n|---|---|\n| 1 | 2 |"))
        self.assertTrue(tg_format.needs_rich_message("- [ ] Buy milk\n- [x] Water plants"))
        self.assertTrue(tg_format.needs_rich_message("Energy: $$E = mc^2$$"))
        self.assertTrue(tg_format.needs_rich_message("x" * 4001))


class TestSplitMarkdownChunks(unittest.TestCase):
    def test_splits_fenced_code_cleanly_with_reopened_lang(self) -> None:
        code_lines = [f"val_{i} = {i}  # sample python line with content" for i in range(180)]
        md = "Intro paragraph.\n\n```python\n" + "\n".join(code_lines) + "\n```\n\nClosing note."
        chunks = tg_format.split_markdown_chunks(md, limit=1200)
        self.assertGreater(len(chunks), 2)
        for chunk in chunks:
            html = tg_format.markdown_to_telegram_html(chunk)
            self.assertLessEqual(len(html), 4096)
            # Every chunk must have balanced <pre><code class="language-python"> and </code></pre>
            self.assertEqual(html.count('<pre><code class="language-python">'), 1)
            self.assertEqual(html.count("</code></pre>"), 1)
            self.assertEqual(html.count("<pre>"), 1)
            self.assertEqual(html.count("</pre>"), 1)
        self.assertIn("Intro paragraph.", chunks[0])
        self.assertIn("Closing note.", chunks[-1])

    def test_empty_fenced_code_block(self) -> None:
        html = tg_format.markdown_to_telegram_html("```python\n```")
        self.assertEqual(html, '<pre><code class="language-python"></code></pre>')

    def test_html_expansion_stays_under_4096(self) -> None:
        # 3000 raw `<` chars expand to 12000 chars of `&lt;` in HTML!
        md = ("<" * 50 + " ") * 60
        chunks = tg_format.split_markdown_chunks(md, limit=3800)
        self.assertGreaterEqual(len(chunks), 3)
        for chunk in chunks:
            html = tg_format.markdown_to_telegram_html(chunk)
            self.assertLessEqual(len(html), 4096)


class TestFlattenRichMessage(unittest.TestCase):
    def test_flattens_blocks_tables_lists_quotes_and_10_5_expandable(self) -> None:
        rich_msg = {
            "blocks": [
                {"type": "section_heading", "level": 2, "text": "Summary"},
                {
                    "type": "paragraph",
                    "text": [
                        "Status: ",
                        {"type": "bold", "text": "OK"},
                        " — ",
                        {"type": "url", "text": "Docs", "url": "https://example.com"},
                        " ",
                        {"type": "code", "text": "v10.5"},
                    ],
                },
                {
                    "type": "list",
                    "is_ordered": True,
                    "items": [
                        {"text": "First item"},
                        {"text": "Checked item", "is_checked": True},
                        {"text": "Unchecked item", "is_checked": False},
                    ],
                },
                {
                    "type": "table",
                    "rows": [
                        [{"text": "Room"}, {"text": "State"}],
                        [{"text": "Study"}, {"text": "On | 80%"}],
                    ],
                },
                {"type": "preformatted", "language": "json", "text": '{"ok": true}'},
                {
                    "type": "expandable_block_quotation",
                    "blocks": [{"type": "paragraph", "text": "Nested quote block"}],
                },
                {
                    "type": "details",
                    "header": "More info",
                    "blocks": [{"type": "paragraph", "text": "Hidden details"}],
                },
                {"type": "divider"},
                {"type": "photo", "caption": "Living room camera"},
                {"type": "future_widget_block"},
            ]
        }
        flat = tg_format.flatten_rich_message(rich_msg)
        self.assertIn("## Summary", flat)
        self.assertIn("Status: **OK** — [Docs](https://example.com) `v10.5`", flat)
        self.assertIn("1. First item", flat)
        self.assertIn("- [x] Checked item", flat)
        self.assertIn("- [ ] Unchecked item", flat)
        self.assertIn("| Room | State |", flat)
        self.assertIn("| Study | On \\| 80% |", flat)
        self.assertIn('```json\n{"ok": true}\n```', flat)
        self.assertIn("> Nested quote block", flat)
        self.assertIn("**More info**\nHidden details", flat)
        self.assertIn("---", flat)
        self.assertIn("[photo: Living room camera]", flat)
        self.assertIn("[rich block: future_widget_block]", flat)


class TestTelegramAPI(unittest.IsolatedAsyncioTestCase):
    def test_nodelay_connection_sets_tcp_nodelay(self) -> None:
        conn = _NoDelayHTTPSConnection("api.telegram.org", 443)
        fake_sock = MagicMock()
        with patch.object(http.client.HTTPSConnection, "connect", autospec=True) as mock_connect:
            def _attach_sock(self_conn: Any) -> None:
                self_conn.sock = fake_sock

            mock_connect.side_effect = _attach_sock
            conn.connect()
        fake_sock.setsockopt.assert_called_once_with(
            socket.IPPROTO_TCP, socket.TCP_NODELAY, 1
        )

    async def test_keep_alive_reuse_and_dedicated_poll_connection(self) -> None:
        created: list[FakeHTTPSConnection] = []
        pool_conn = FakeHTTPSConnection(
            [
                FakeHTTPResponse(body={"ok": True, "result": {"id": 1, "username": "mybot"}}),
                FakeHTTPResponse(body={"ok": True, "result": True}),
            ],
            conn_id=1,
        )
        poll_conn = FakeHTTPSConnection(
            [
                FakeHTTPResponse(body={"ok": True, "result": [{"update_id": 10}]}),
                FakeHTTPResponse(body={"ok": True, "result": [{"update_id": 11}]}),
            ],
            conn_id=2,
        )

        api = TelegramAPI("12345:SECRET_TOKEN_XYZ")
        conns_iter = iter([pool_conn, poll_conn])

        def _factory(timeout: float) -> Any:
            c = next(conns_iter)
            created.append(c)
            return c

        api._create_connection = _factory  # type: ignore[method-assign]

        me = await api.get_me()
        self.assertEqual(me["username"], "mybot")
        # Next outbound call must reuse pool_conn!
        ok = await api.set_my_settings(has_topics_enabled=True, has_topic_sidebar=True)
        self.assertTrue(ok)
        self.assertEqual(len(pool_conn.requests), 2)
        self.assertEqual(len(created), 1)

        # Polling calls must use a separate dedicated connection
        u1 = await api.get_updates(offset=1, timeout=30, allowed_updates=["message"])
        u2 = await api.get_updates(offset=11, timeout=30)
        self.assertEqual(u1[0]["update_id"], 10)
        self.assertEqual(u2[0]["update_id"], 11)
        self.assertEqual(len(poll_conn.requests), 2)
        self.assertEqual(len(created), 2)

        api.close()
        self.assertTrue(pool_conn.closed)
        self.assertTrue(poll_conn.closed)

    async def test_transparent_reconnect_on_stale_keepalive(self) -> None:
        for exc_factory in (
            lambda: http.client.RemoteDisconnected("closed"),
            lambda: BrokenPipeError("broken pipe"),
            lambda: ConnectionResetError("reset"),
            lambda: http.client.CannotSendRequest("stale"),
        ):
            with self.subTest(exc=type(exc_factory()).__name__):
                bad_conn = FakeHTTPSConnection([exc_factory()], conn_id=1)
                good_conn = FakeHTTPSConnection(
                    [FakeHTTPResponse(body={"ok": True, "result": {"id": 99}})],
                    conn_id=2,
                )
                api = TelegramAPI("12345:SECRET_TOKEN_XYZ")
                conns_iter = iter([bad_conn, good_conn])
                api._create_connection = lambda timeout: next(conns_iter)  # type: ignore[method-assign]

                res = await api.get_me()
                self.assertEqual(res["id"], 99)
                self.assertTrue(bad_conn.closed)
                self.assertEqual(len(good_conn.requests), 1)
                api.close()

    async def test_429_retry_on_normal_call_and_no_retry_on_draft(self) -> None:
        conn = FakeHTTPSConnection(
            [
                FakeHTTPResponse(
                    status=429,
                    body={
                        "ok": False,
                        "error_code": 429,
                        "description": "Too Many Requests: retry after 2",
                        "parameters": {"retry_after": 2},
                    },
                ),
                FakeHTTPResponse(body={"ok": True, "result": {"message_id": 77}}),
                FakeHTTPResponse(
                    status=429,
                    body={
                        "ok": False,
                        "error_code": 429,
                        "description": "Too Many Requests: retry after 3",
                        "parameters": {"retry_after": 3},
                    },
                ),
            ]
        )
        api = TelegramAPI("12345:SECRET_TOKEN_XYZ")
        api._create_connection = lambda timeout: conn  # type: ignore[method-assign]

        with patch("asyncio.sleep", new_callable=AsyncMock) as mock_sleep:
            msg = await api.send_message(100, "hello")
            self.assertEqual(msg["message_id"], 77)
            mock_sleep.assert_awaited_once()
            self.assertAlmostEqual(mock_sleep.call_args[0][0], 2.2, places=2)

            # Drafts MUST NOT sleep/retry on 429
            with self.assertRaises(TelegramAPIError) as ctx:
                await api.send_message_draft(100, draft_id=5, text="partial")
            self.assertTrue(ctx.exception.is_rate_limit)
            self.assertEqual(ctx.exception.retry_after, 3.0)
            self.assertNotIn("SECRET_TOKEN_XYZ", str(ctx.exception))
            self.assertEqual(mock_sleep.await_count, 1)

        api.close()

    async def test_error_token_redaction(self) -> None:
        secret = "999999:SUPER_SECRET_BOT_TOKEN"
        conn = FakeHTTPSConnection(
            [
                FakeHTTPResponse(
                    status=400,
                    body={
                        "ok": False,
                        "error_code": 400,
                        "description": f"Bad request leaking {secret}",
                    },
                )
            ]
        )
        api = TelegramAPI(secret)
        api._create_connection = lambda timeout: conn  # type: ignore[method-assign]
        with self.assertRaises(TelegramAPIError) as ctx:
            await api.get_me()
        self.assertNotIn(secret, str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))
        api.close()

    async def test_multipart_upload_and_send_document_photo(self) -> None:
        body, ctype = _build_multipart_body(
            {"chat_id": 123, "reply_parameters": {"message_id": 5}, "disable_notification": True},
            {"document": ("report.txt", b"hello bytes", "text/plain")},
        )
        self.assertIn("multipart/form-data; boundary=", ctype)
        self.assertIn(b'name="chat_id"\r\n\r\n123\r\n', body)
        self.assertIn(b'name="disable_notification"\r\n\r\ntrue\r\n', body)
        self.assertIn(b'{"message_id": 5}', body)
        self.assertIn(b'filename="report.txt"', body)
        self.assertIn(b"hello bytes", body)

        conn = FakeHTTPSConnection(
            [
                FakeHTTPResponse(body={"ok": True, "result": {"message_id": 1}}),
                FakeHTTPResponse(body={"ok": True, "result": {"message_id": 2}}),
            ]
        )
        api = TelegramAPI("12345:TOKEN")
        api._create_connection = lambda timeout: conn  # type: ignore[method-assign]

        r1 = await api.send_document(42, ("notes.md", b"# Hi", "text/markdown"), caption="Doc")
        r2 = await api.send_photo(42, ("pic.jpg", b"\xff\xd8\xff", "image/jpeg"), caption="Pic")
        self.assertEqual(r1["message_id"], 1)
        self.assertEqual(r2["message_id"], 2)
        self.assertTrue(conn.requests[0][1].endswith("/sendDocument"))
        self.assertTrue(conn.requests[1][1].endswith("/sendPhoto"))
        api.close()

    async def test_download_file_atomic_and_limits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "sub" / "photo.jpg"
            conn = FakeHTTPSConnection(
                [
                    FakeHTTPResponse(
                        status=200,
                        body=b"JPEGDATA12345",
                        headers={"Content-Length": "13"},
                    ),
                    FakeHTTPResponse(
                        status=200,
                        body=b"X" * 100,
                        headers={"Content-Length": "100"},
                    ),
                ]
            )
            api = TelegramAPI("12345:TOKEN")
            api._create_connection = lambda timeout: conn  # type: ignore[method-assign]

            saved = await api.download_file("photos/file_1.jpg", dest, max_bytes=1024)
            self.assertEqual(saved, dest)
            self.assertEqual(dest.read_bytes(), b"JPEGDATA12345")
            mode = stat.S_IMODE(os.stat(dest).st_mode)
            self.assertEqual(mode, 0o600)

            # Reject path traversal
            with self.assertRaises(ValueError):
                await api.download_file("../etc/passwd", Path(td) / "bad")

            # Reject file exceeding max_bytes without leaving partial file
            too_big = Path(td) / "big.bin"
            with self.assertRaises(ValueError):
                await api.download_file("docs/big.bin", too_big, max_bytes=50)
            self.assertFalse(too_big.exists())
            api.close()

    async def test_all_bot_api_10_5_method_payloads(self) -> None:
        recorded: list[tuple[str, dict[str, Any]]] = []

        async def _fake_call(
            method: str,
            payload: dict[str, Any] | None = None,
            timeout: float = 40.0,
            **kwargs: Any,
        ) -> dict[str, Any]:
            recorded.append((method, dict(payload or {})))
            if method == "getFile":
                return {"ok": True, "result": {"file_id": "f1", "file_path": "a/b.txt"}}
            if method == "createForumTopic":
                return {"ok": True, "result": {"message_thread_id": 55, "name": "Ops"}}
            if method == "answerGuestQuery":
                return {"ok": True, "result": {"inline_message_id": "inl_1"}}
            if method == "getStickerSet":
                return {"ok": True, "result": {"name": "AIActions", "stickers": []}}
            if method in ("sendMessage", "sendRichMessage", "editMessageText"):
                return {"ok": True, "result": {"message_id": 123}}
            return {"ok": True, "result": True}

        api = TelegramAPI("12345:TOKEN")
        api.call = _fake_call  # type: ignore[method-assign]

        await api.set_my_commands(
            [{"command": "status", "description": "Status", "is_ephemeral": True}],
            scope={"type": "all_group_chats"},
        )
        await api.set_chat_menu_button({"type": "commands"})
        await api.send_chat_action(10, "typing", message_thread_id=42)
        await api.set_message_reaction(-1001, 5, [{"type": "emoji", "emoji": "👀"}])
        await api.set_message_reaction(-1001, 5, [])
        await api.send_message_draft(10, draft_id=9, text="", can_stop=True, keep_on_stop=False)
        await api.send_rich_message_draft(
            10,
            draft_id=9,
            rich_message={"html": "<tg-thinking>Checking...</tg-thinking>"},
            message_thread_id=42,
            can_stop=True,
        )
        await api.edit_message_text(
            rich_message={"markdown": "**Updated**"},
            inline_message_id="inl_1",
        )
        await api.get_file("f1")
        topic = await api.create_forum_topic(10, "Home Ops")
        self.assertEqual(topic["message_thread_id"], 55)
        await api.edit_forum_topic(10, 55, name="Renamed")
        await api.delete_forum_topic(10, 55)
        await api.answer_callback_query("cb_1", text="Switched", show_alert=False)
        guest = await api.answer_guest_query("gq_1", {"type": "article", "id": "1"})
        self.assertEqual(guest["inline_message_id"], "inl_1")
        await api.answer_inline_query("iq_1", [], cache_time=0, is_personal=True)
        await api.read_business_message("bc_1", 10, 5)
        ss = await api.get_sticker_set("AIActions")
        self.assertEqual(ss["name"], "AIActions")

        methods = [m for m, _ in recorded]
        self.assertEqual(
            methods,
            [
                "setMyCommands",
                "setChatMenuButton",
                "sendChatAction",
                "setMessageReaction",
                "setMessageReaction",
                "sendMessageDraft",
                "sendRichMessageDraft",
                "editMessageText",
                "getFile",
                "createForumTopic",
                "editForumTopic",
                "deleteForumTopic",
                "answerCallbackQuery",
                "answerGuestQuery",
                "answerInlineQuery",
                "readBusinessMessage",
                "getStickerSet",
            ],
        )
        # Empty draft omits parse_mode
        draft_payload = recorded[5][1]
        self.assertEqual(draft_payload["text"], "")
        self.assertNotIn("parse_mode", draft_payload)
        self.assertTrue(draft_payload["can_stop"])
        # Clear reaction sends explicit empty list
        self.assertEqual(recorded[4][1]["reaction"], [])

    async def test_send_formatted_text_fallback_chain(self) -> None:
        calls: list[tuple[str, dict[str, Any]]] = []

        async def _fake_call(
            method: str,
            payload: dict[str, Any] | None = None,
            timeout: float = 40.0,
            **kwargs: Any,
        ) -> dict[str, Any]:
            p = dict(payload or {})
            calls.append((method, p))
            if method == "sendRichMessage":
                raise TelegramAPIError("sendRichMessage", 400, "Bad Request: invalid rich markup")
            if method == "sendMessage" and p.get("parse_mode") == "HTML":
                raise TelegramAPIError("sendMessage", 400, "Bad Request: can't parse entities")
            return {"ok": True, "result": {"message_id": 500}}

        api = TelegramAPI("12345:TOKEN")
        api.call = _fake_call  # type: ignore[method-assign]

        msgs = await api.send_formatted_text(
            123,
            "| A | B |\n|---|---|\n| 1 | 2 |",
            rich_mode="auto",
            message_thread_id=7,
            reply_parameters={"message_id": 1, "allow_sending_without_reply": True},
            reply_markup={"inline_keyboard": [[{"text": "OK", "callback_data": "ok"}]]},
            ephemeral_message_parameters={"receiver_user_id": 123},
        )
        self.assertEqual(len(msgs), 1)
        self.assertEqual([m for m, _ in calls], ["sendRichMessage", "sendMessage", "sendMessage"])
        # Final plain fallback kept thread, reply_parameters, reply_markup, ephemeral!
        final_payload = calls[2][1]
        self.assertNotIn("parse_mode", final_payload)
        self.assertEqual(final_payload["message_thread_id"], 7)
        self.assertEqual(final_payload["reply_parameters"]["message_id"], 1)
        self.assertIn("reply_markup", final_payload)
        self.assertEqual(final_payload["ephemeral_message_parameters"]["receiver_user_id"], 123)

    async def test_send_formatted_text_auto_mode_routes_plain_to_html_and_table_to_rich(self) -> None:
        calls: list[tuple[str, dict[str, Any]]] = []

        async def _fake_call(
            method: str,
            payload: dict[str, Any] | None = None,
            timeout: float = 40.0,
            **kwargs: Any,
        ) -> dict[str, Any]:
            calls.append((method, dict(payload or {})))
            return {"ok": True, "result": {"message_id": len(calls)}}

        api = TelegramAPI("12345:TOKEN")
        api.call = _fake_call  # type: ignore[method-assign]

        await api.send_formatted_text(10, "Done, **Master Alex**.", rich_mode="auto")
        self.assertEqual(calls[-1][0], "sendMessage")
        self.assertEqual(calls[-1][1]["parse_mode"], "HTML")
        self.assertEqual(calls[-1][1]["text"], "Done, <b>Master Alex</b>.")

        await api.send_formatted_text(10, "# Report\n- [x] Done", rich_mode="auto")
        self.assertEqual(calls[-1][0], "sendRichMessage")
        self.assertIn("# Report", calls[-1][1]["rich_message"]["markdown"])

    async def test_send_formatted_text_does_not_fallback_on_non_400(self) -> None:
        async def _fake_call(
            method: str,
            payload: dict[str, Any] | None = None,
            timeout: float = 40.0,
            **kwargs: Any,
        ) -> dict[str, Any]:
            raise TelegramAPIError(method, 500, "Internal Server Error")

        api = TelegramAPI("12345:TOKEN")
        api.call = _fake_call  # type: ignore[method-assign]
        with self.assertRaises(TelegramAPIError) as ctx:
            await api.send_formatted_text(10, "# Heading", rich_mode="on")
        self.assertEqual(ctx.exception.error_code, 500)

    async def test_pooled_conn_survives_api_error_and_download_non_200_closes_conn(self) -> None:
        conn = FakeHTTPSConnection(
            [
                FakeHTTPResponse(
                    status=400,
                    body={"ok": False, "error_code": 400, "description": "Bad Request"},
                ),
                FakeHTTPResponse(body={"ok": True, "result": {"id": 42}}),
            ],
            conn_id=1,
        )
        dl_err_conn = FakeHTTPSConnection(
            [FakeHTTPResponse(status=404, body=b"Not Found" * 100)],
            conn_id=2,
        )
        api = TelegramAPI("12345:TOKEN")
        created: list[FakeHTTPSConnection] = []
        conns_iter = iter([conn, dl_err_conn])

        def _factory(timeout: float) -> Any:
            c = next(conns_iter)
            created.append(c)
            return c

        api._create_connection = _factory  # type: ignore[method-assign]

        # 1. TelegramAPIError MUST NOT close the pooled keep-alive connection
        with self.assertRaises(TelegramAPIError):
            await api.send_message(10, "bad")
        self.assertFalse(conn.closed)
        me = await api.get_me()
        self.assertEqual(me["id"], 42)
        self.assertEqual(len(conn.requests), 2)
        self.assertEqual(len(created), 1)

        # 2. Non-200 download_file closes the partially read socket instead of pooling it
        api._pool.get_nowait()  # drain conn so download uses dl_err_conn
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(TelegramAPIError):
                await api.download_file("photos/missing.jpg", Path(td) / "x.jpg")
        self.assertTrue(dl_err_conn.closed)
        self.assertTrue(api._pool.empty())
        api.close()

    async def test_abort_poll_and_non_idempotent_fresh_conn_no_retry_and_business_conn(self) -> None:
        # 1. Non-idempotent sendMessage on a brand-new connection does NOT retry on RemoteDisconnected
        fresh_drop = FakeHTTPSConnection(
            [http.client.RemoteDisconnected("server closed mid-send")],
            conn_id=1,
        )
        second_conn = FakeHTTPSConnection(
            [FakeHTTPResponse(body={"ok": True, "result": {"message_id": 99}})],
            conn_id=2,
        )
        api = TelegramAPI("12345:TOKEN")
        conns = iter([fresh_drop, second_conn])
        created: list[FakeHTTPSConnection] = []

        def _factory(timeout: float) -> Any:
            c = next(conns)
            created.append(c)
            return c

        api._create_connection = _factory  # type: ignore[method-assign]
        with self.assertRaises(http.client.RemoteDisconnected):
            await api.send_message(10, "unlock door")
        # Must NOT have created a 2nd connection to duplicate the send!
        self.assertEqual(len(created), 1)

        # 2. Stale POOLED keep-alive connection DOES transparently reconnect once on RemoteDisconnected
        stale_pooled = FakeHTTPSConnection(
            [http.client.RemoteDisconnected("idle timeout")],
            conn_id=3,
        )
        api._pool.put_nowait(stale_pooled)
        res = await api.send_message(10, "hello")
        self.assertEqual(res["message_id"], 99)
        self.assertTrue(stale_pooled.closed)

        # 3. get_business_connection sends exact Bot API payload
        calls: list[tuple[str, dict[str, Any]]] = []

        async def _fake_call(
            method: str,
            payload: dict[str, Any] | None = None,
            timeout: float = 40.0,
            **kwargs: Any,
        ) -> dict[str, Any]:
            calls.append((method, dict(payload or {})))
            return {"ok": True, "result": {"id": "bc_1", "user": {"id": 100}, "is_enabled": True}}

        api.call = _fake_call  # type: ignore[method-assign]
        bc = await api.get_business_connection("bc_1")
        self.assertEqual(bc["id"], "bc_1")
        self.assertEqual(calls[-1], ("getBusinessConnection", {"business_connection_id": "bc_1"}))

        # 4. abort_poll sets _poll_aborted so in-flight RemoteDisconnected NEVER reconnects for attempt=1!
        api_poll = TelegramAPI("12345:TOKEN")
        poll_attempts: list[int] = []

        class _AbortingPollConn(FakeHTTPSConnection):
            def getresponse(self) -> FakeHTTPResponse:
                poll_attempts.append(1)
                api_poll.abort_poll()
                raise http.client.RemoteDisconnected("aborted by SIGTERM")

        api_poll._create_connection = lambda timeout: _AbortingPollConn([], conn_id=9)  # type: ignore[method-assign]
        with self.assertRaises(http.client.RemoteDisconnected):
            await api_poll.get_updates(timeout=30)
        self.assertEqual(len(poll_attempts), 1)
        api_poll.close()
        api.close()

    async def test_long_multichunk_reply_parameters_first_only_markup_last_only(self) -> None:
        calls: list[tuple[str, dict[str, Any]]] = []

        async def _fake_call(
            method: str,
            payload: dict[str, Any] | None = None,
            timeout: float = 40.0,
            **kwargs: Any,
        ) -> dict[str, Any]:
            calls.append((method, dict(payload or {})))
            return {"ok": True, "result": {"message_id": len(calls)}}

        api = TelegramAPI("12345:TOKEN")
        api.call = _fake_call  # type: ignore[method-assign]

        # >4096 UTF-16 via emojis in rich_mode="off" -> multiple HTML chunks
        long_emoji = ("🔥 " * 2500).strip()  # 7500 UTF-16 units
        kb = {"inline_keyboard": [[{"text": "OK", "callback_data": "ok"}]]}
        await api.send_formatted_text(
            10,
            long_emoji,
            rich_mode="off",
            reply_parameters={"message_id": 55},
            reply_markup=kb,
        )
        self.assertGreaterEqual(len(calls), 2)
        for idx, (method, payload) in enumerate(calls):
            self.assertEqual(method, "sendMessage")
            self.assertLessEqual(tg_format.utf16_len(payload["text"]), 4096)
            if idx == 0:
                self.assertIn("reply_parameters", payload)
            else:
                self.assertNotIn("reply_parameters", payload)
            if idx == len(calls) - 1:
                self.assertEqual(payload.get("reply_markup"), kb)
            else:
                self.assertNotIn("reply_markup", payload)

        # >32768 UTF-16 in rich_mode="on" -> multiple sendRichMessage chunks
        calls.clear()
        huge_rich = ("# Section\n\n" + ("word " * 8000)).strip()
        await api.send_formatted_text(
            10,
            huge_rich,
            rich_mode="on",
            reply_parameters={"message_id": 56},
            reply_markup=kb,
        )
        self.assertGreaterEqual(len(calls), 2)
        self.assertIn("reply_parameters", calls[0][1])
        self.assertNotIn("reply_parameters", calls[-1][1])
        self.assertNotIn("reply_markup", calls[0][1])
        self.assertEqual(calls[-1][1].get("reply_markup"), kb)


class TestUTF16AndMarkdownEdgeCases(unittest.TestCase):
    def test_utf16_length_truncation_and_emoji_chunking(self) -> None:
        # Each 🔥 is 1 Python code point but 2 UTF-16 code units!
        emojis_3000 = "🔥" * 3000
        self.assertEqual(len(emojis_3000), 3000)
        self.assertEqual(tg_format.utf16_len(emojis_3000), 6000)
        self.assertTrue(tg_format.needs_rich_message(emojis_3000))

        chunks = tg_format.split_markdown_chunks(emojis_3000, limit=3800)
        self.assertGreaterEqual(len(chunks), 2)
        for c in chunks:
            self.assertLessEqual(tg_format.utf16_len(c), 4096)
            self.assertLessEqual(tg_format.utf16_len(tg_format.markdown_to_telegram_html(c)), 4096)

        # Mixed CJK + emoji + HTML-expanding chars
        mixed = ("你好🔥 <light.living> & $10\n" * 400).strip()
        mchunks = tg_format.split_markdown_chunks(mixed, limit=3800)
        self.assertGreaterEqual(len(mchunks), 2)
        for c in mchunks:
            self.assertLessEqual(tg_format.utf16_len(tg_format.markdown_to_telegram_html(c)), 4096)

        # Plain splitter also obeys UTF-16 limit
        from agy_telegram_bridge.tg_api import _split_plain_chunks

        pchunks = _split_plain_chunks(emojis_3000, limit=4096)
        self.assertEqual(len(pchunks), 2)
        for p in pchunks:
            self.assertLessEqual(tg_format.utf16_len(p), 4096)

    def test_markdown_critic_edge_cases(self) -> None:
        # 2*3*4 must NOT become italic
        self.assertEqual(tg_format.markdown_to_telegram_html("Compute 2*3*4 = 24"), "Compute 2*3*4 = 24")
        # <light.living> escaped in HTML and rich markdown
        self.assertIn("&lt;light.living&gt;", tg_format.markdown_to_telegram_html("Check <light.living>"))
        self.assertIn("&lt;light.living&gt;", tg_format.sanitize_rich_markdown("Check <light.living>"))
        # $10 & $20
        self.assertEqual(tg_format.markdown_to_telegram_html("$10 & $20"), "$10 &amp; $20")
        self.assertEqual(tg_format.sanitize_rich_markdown("$10 & $20"), "\\$10 & \\$20")
        # javascript: URL must NOT be linked
        js_html = tg_format.markdown_to_telegram_html("Click [x](javascript:alert(1)) now")
        self.assertNotIn("<a href", js_html)
        self.assertIn("javascript:alert(1)", js_html)
        # Nested lists
        nested = "- Top\n  - Child\n    - Leaf"
        n_html = tg_format.markdown_to_telegram_html(nested)
        self.assertIn("• Top", n_html)
        self.assertIn("  • Child", n_html)
        self.assertIn("    • Leaf", n_html)
        # Heading with inline code
        self.assertEqual(
            tg_format.markdown_to_telegram_html("## Fix `bot.py`"),
            "<b>Fix <code>bot.py</code></b>",
        )
        # [`file`](file:///a.py#L1) inside list item
        li_html = tg_format.markdown_to_telegram_html("- See [`file`](file:///a.py#L1)")
        self.assertNotIn("file://", li_html)
        self.assertIn("<code>file</code>", li_html)
        # Pipe table in HTML fallback renders cleanly without crashing
        tbl_html = tg_format.markdown_to_telegram_html("| K | V |\n|---|---|\n| AC | 24C |")
        self.assertIn("| AC | 24C |", tbl_html)
        # Crossed *a **b* c** never misnests
        crossed2 = tg_format.markdown_to_telegram_html("*a **b* c**")
        self.assertNotIn("</b></i>", crossed2)
        self.assertNotIn("</i></b>", crossed2)

    def test_safe_tail_preview_unclosed_fence_and_mid_fence_cut(self) -> None:
        # Unclosed fence during streaming gets cleanly closed
        unclosed = "Intro\n```python\ndef f():\n    return 1"
        prev = tg_format.safe_tail_preview(unclosed, 1000)
        self.assertTrue(prev.endswith("\n```"))
        self.assertIn('<pre><code class="language-python">', tg_format.markdown_to_telegram_html(prev))

        # Tail cut in the middle of a huge fenced code block reopens the fence header!
        big_code = "Intro\n```python\n" + "\n".join(f"line_{i} = {i}" for i in range(400)) + "\n```\nEnd."
        prev2 = tg_format.safe_tail_preview(big_code, 300)
        self.assertIn("```python\n", prev2)
        html2 = tg_format.markdown_to_telegram_html(prev2)
        self.assertIn('<pre><code class="language-python">', html2)
        self.assertIn("End.", html2)

    def test_extract_and_strip_outbound_media(self) -> None:
        md = (
            "Here is your banner:\n\n"
            "[[send_photo:banner_640x360.png | **Description** banner]]\n"
            "[[send_document:report.pdf]]\n"
            "[[send_audio:clip.mp3 | Theme]]\n"
            "[[send_voice:note.ogg]]\n"
            "[[send_video:demo.mp4 | Walkthrough]]\n"
            "![Local preview](shot.jpg)\n"
            "![Web image](https://example.com/pic.png)\n"
            "```markdown\n"
            "[[send_photo:inside_code.png]]\n"
            "![Inside code](code.png)\n"
            "```\n"
        )
        cleaned, items = tg_format.extract_outbound_media(md)
        self.assertEqual(
            items,
            [
                ("photo", "banner_640x360.png", "**Description** banner"),
                ("document", "report.pdf", ""),
                ("audio", "clip.mp3", "Theme"),
                ("voice", "note.ogg", ""),
                ("video", "demo.mp4", "Walkthrough"),
                ("photo", "shot.jpg", "Local preview"),
            ],
        )
        self.assertIn("Here is your banner:", cleaned)
        self.assertIn("![Web image](https://example.com/pic.png)", cleaned)
        self.assertIn("[[send_photo:inside_code.png]]", cleaned)
        self.assertNotIn("banner_640x360.png", cleaned)
        self.assertNotIn("shot.jpg", cleaned)

        # Streaming preview strips incomplete trailing directive too
        partial = "Generated image.\n[[send_photo:banner_640"
        self.assertEqual(tg_format.strip_outbound_media_tags(partial), "Generated image.")


class TestOutboundMediaAPI(unittest.IsolatedAsyncioTestCase):
    async def test_send_audio_voice_video_multipart(self) -> None:
        api = TelegramAPI("12345:TOKEN")
        recorded: list[tuple[str, dict[str, Any], list[str]]] = []

        async def _fake_multipart(
            method: str,
            fields: dict[str, Any],
            files: dict[str, tuple[str, bytes, str]],
            timeout: float = 60.0,
        ) -> dict[str, Any]:
            recorded.append((method, fields, list(files.keys())))
            return {"ok": True, "result": {"message_id": 1}}

        api.call_multipart = _fake_multipart  # type: ignore[method-assign]
        await api.send_audio(10, ("a.mp3", b"MP3", "audio/mpeg"), caption="Track")
        await api.send_voice(10, ("v.ogg", b"OGG", "audio/ogg"), message_thread_id=42)
        await api.send_video(10, ("m.mp4", b"MP4", "video/mp4"), caption="Clip")

        self.assertEqual([r[0] for r in recorded], ["sendAudio", "sendVoice", "sendVideo"])
        self.assertEqual([r[2] for r in recorded], [["audio"], ["voice"], ["video"]])
        self.assertEqual(recorded[1][1]["message_thread_id"], 42)
        api.close()


class TestFuzzyWakeWordMatching(unittest.TestCase):
    def test_damerau_levenshtein_operations_and_early_exit(self) -> None:
        dl = tg_format.damerau_levenshtein
        self.assertEqual(dl("helper", "helper"), 0)
        self.assertEqual(dl("", "abc"), 3)
        self.assertEqual(dl("abc", ""), 3)
        # Single deletion / insertion / substitution / adjacent transposition
        for variant in (
            "helpr",
            "hlper",
            "heper",
            "elper",
            "helpe",
            "hellper",
            "helperr",
            "helpet",
            "halper",
            "hepler",
            "hleper",
            "ehlper",
            "helpre",
        ):
            self.assertEqual(dl(variant, "helper"), 1, f"expected dist=1 for {variant!r}")
            self.assertEqual(dl(variant, "helper", max_dist=1), 1, f"early-exit dist=1 for {variant!r}")

        # Distance 2 & 3
        self.assertEqual(dl("help", "helper"), 2)
        self.assertEqual(dl("hlpr", "helper"), 2)
        self.assertEqual(dl("hello", "helper"), 3)
        self.assertEqual(dl("helpful", "helper"), 3)
        # max_dist early exit returns > max_dist
        self.assertGreater(dl("help", "helper", max_dist=1), 1)
        self.assertGreater(dl("hello", "helper", max_dist=2), 2)
        self.assertEqual(dl("hlpr", "helper", max_dist=2), 2)

    def test_parse_wake_words_normalization_and_dedup(self) -> None:
        self.assertEqual(tg_format.parse_wake_words(""), [])
        self.assertEqual(tg_format.parse_wake_words("  , ; \n "), [])
        self.assertEqual(
            tg_format.parse_wake_words(" Helper,  hey   butler ; helper\nSEBAS "),
            ["helper", "hey butler", "sebas"],
        )

    def test_matches_wake_word_fuzzy_typos_and_false_positive_guards(self) -> None:
        mw = tg_format.matches_wake_word
        words = ["helper"]

        # Positive matches at default max_typos=1
        for msg in (
            "helper turn on living room lights",
            "Helper, check AC temperature",
            "hey helpr!",
            "hlper?",
            "Hepler check sensors",
            "hellper turn off fan",
            "helpet status",
            "helper's schedule",
            "elper please check",
        ):
            self.assertEqual(mw(msg, words, max_typos=1), "helper", f"should match: {msg!r}")

        # Negative cases (false-positive guards) at max_typos=1
        for msg in (
            "can you help me with groceries?",
            "hello everyone",
            "that was very helpful",
            "hlpr check this",
            "superhelper is a compound word",
            "check https://example.com/helper/docs",
            "email helper@example.com about it",
            "@helper_bot can you check?",
            "",
        ):
            self.assertIsNone(mw(msg, words, max_typos=1), f"must NOT match: {msg!r}")

        # max_typos=0 requires exact match
        self.assertEqual(mw("Helper!", words, max_typos=0), "helper")
        self.assertIsNone(mw("helpr!", words, max_typos=0))
        self.assertIsNone(mw("hlper!", words, max_typos=0))

        # max_typos=2 permits 2 typos on 6+ char words (e.g. "hlpr") while still rejecting "hello"
        self.assertEqual(mw("hlpr check lights", words, max_typos=2), "helper")
        self.assertIsNone(mw("hello check lights", words, max_typos=2))

    def test_short_words_multiword_phrases_and_cjk(self) -> None:
        mw = tg_format.matches_wake_word
        # <= 3 char wake word: exact match only even when max_typos=2
        self.assertEqual(mw("hey bot check lights", ["bot"], max_typos=2), "bot")
        for non_hit in ("do not do that", "got it", "bat cave", "bit slow"):
            self.assertIsNone(mw(non_hit, ["bot"], max_typos=2), f"short word false hit: {non_hit!r}")

        # 4-5 char wake word: capped at 1 typo even when max_typos=2
        self.assertEqual(mw("sebs check status", ["sebas"], max_typos=2), "sebas")
        self.assertIsNone(mw("seb check status", ["sebas"], max_typos=2))

        # Multi-word wake phrase
        self.assertEqual(mw("Hey, helpr! Lights off", ["hey helper"], max_typos=1), "hey helper")
        self.assertEqual(mw("hey hlper check AC", ["hey helper"], max_typos=1), "hey helper")
        self.assertIsNone(mw("hey help me out", ["hey helper"], max_typos=1))
        self.assertIsNone(mw("hi helper check AC", ["hey helper"], max_typos=1))

        # CJK wake word without whitespace
        self.assertEqual(mw("管家把客厅灯打开", ["管家"], max_typos=1), "管家")
        self.assertIsNone(mw("客厅灯打开", ["管家"], max_typos=1))


if __name__ == "__main__":
    unittest.main()

