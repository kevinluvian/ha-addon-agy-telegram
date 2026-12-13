"""Comprehensive integration tests for upgraded bot.py (stdlib unittest)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agy_telegram_bridge import bot as bot_mod  # noqa: E402
from agy_telegram_bridge.bot import (  # noqa: E402
    AgySession,
    BridgeBot,
    MODEL_PRESETS,
    StreamResponder,
    build_agy_cmd,
    friendly_tool_label,
    normalize_model_and_effort,
)
from agy_telegram_bridge.tg_api import TelegramAPIError  # noqa: E402


def _write_fake_agy_script(directory: Path, name: str, body: str) -> str:
    script = directory / name
    script.write_text(f"#!{sys.executable}\n{textwrap.dedent(body)}", encoding="utf-8")
    script.chmod(0o755)
    return str(script)


class MockTelegramAPI:
    """In-memory async mock of TelegramAPI recording every outbound Bot API call."""

    def __init__(self, *, bot_id: int = 999000, username: str = "butler_bot") -> None:
        self.bot_id = bot_id
        self.username = username
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail_methods: dict[str, list[Exception]] = {}
        self.msg_seq = 100

    def queue_error(self, method: str, exc: Exception) -> None:
        self.fail_methods.setdefault(method, []).append(exc)

    def _maybe_fail(self, method: str) -> None:
        errs = self.fail_methods.get(method)
        if errs:
            raise errs.pop(0)

    def close(self) -> None:
        self.calls.append(("close", {}))

    async def get_me(self) -> dict[str, Any]:
        self.calls.append(("getMe", {}))
        return {
            "id": self.bot_id,
            "is_bot": True,
            "first_name": "Butler",
            "username": self.username,
            "active_usernames": [self.username, "butler_ai"],
            "has_topics_enabled": True,
            "has_topic_sidebar": True,
        }

    async def set_my_settings(self, **kwargs: Any) -> bool:
        self.calls.append(("setMySettings", dict(kwargs)))
        return True

    async def set_my_commands(self, commands: list[dict[str, Any]], **kwargs: Any) -> bool:
        self.calls.append(("setMyCommands", {"commands": commands, **kwargs}))
        return True

    async def set_chat_menu_button(self, menu_button: dict[str, Any], **kwargs: Any) -> bool:
        self.calls.append(("setChatMenuButton", {"menu_button": menu_button, **kwargs}))
        return True

    async def get_sticker_set(self, name: str) -> dict[str, Any]:
        self.calls.append(("getStickerSet", {"name": name}))
        return {"name": name, "stickers": [{"emoji": "🔎", "custom_emoji_id": "123456"}]}

    async def send_chat_action(self, chat_id: int | str, action: str = "typing", **kwargs: Any) -> bool:
        self.calls.append(("sendChatAction", {"chat_id": chat_id, "action": action, **kwargs}))
        return True

    async def set_message_reaction(
        self, chat_id: int | str, message_id: int, reaction: list[dict[str, Any]] | None = None, **kwargs: Any
    ) -> bool:
        self.calls.append(
            ("setMessageReaction", {"chat_id": chat_id, "message_id": message_id, "reaction": reaction, **kwargs})
        )
        self._maybe_fail("setMessageReaction")
        return True

    async def send_rich_message_draft(
        self, chat_id: int, draft_id: int, rich_message: dict[str, Any], **kwargs: Any
    ) -> bool:
        self.calls.append(
            ("sendRichMessageDraft", {"chat_id": chat_id, "draft_id": draft_id, "rich_message": rich_message, **kwargs})
        )
        self._maybe_fail("sendRichMessageDraft")
        return True

    async def send_message_draft(
        self, chat_id: int, draft_id: int, text: str = "", **kwargs: Any
    ) -> bool:
        self.calls.append(
            ("sendMessageDraft", {"chat_id": chat_id, "draft_id": draft_id, "text": text, **kwargs})
        )
        self._maybe_fail("sendMessageDraft")
        return True

    async def send_message(self, chat_id: int | str | None, text: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("sendMessage", {"chat_id": chat_id, "text": text, **kwargs}))
        self._maybe_fail("sendMessage")
        self.msg_seq += 1
        return {"message_id": self.msg_seq, "chat": {"id": chat_id}}

    async def edit_message_text(self, text: str | None = None, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("editMessageText", {"text": text, **kwargs}))
        self._maybe_fail("editMessageText")
        return {"message_id": kwargs.get("message_id") or 1}

    async def send_formatted_text(self, chat_id: int | str | None, markdown_text: str, **kwargs: Any) -> list[dict[str, Any]]:
        self.calls.append(("sendFormattedText", {"chat_id": chat_id, "text": markdown_text, **kwargs}))
        self._maybe_fail("sendFormattedText")
        self.msg_seq += 1
        return [{"message_id": self.msg_seq, "chat": {"id": chat_id}}]

    async def get_file(self, file_id: str) -> dict[str, Any]:
        self.calls.append(("getFile", {"file_id": file_id}))
        return {"file_id": file_id, "file_size": 128, "file_path": f"files/{file_id}.jpg"}

    async def download_file(self, file_path: str, dest_path: Path | str, **kwargs: Any) -> Path:
        self.calls.append(("downloadFile", {"file_path": file_path, "dest_path": str(dest_path)}))
        p = Path(dest_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"FAKE_MEDIA_DATA")
        return p

    async def create_forum_topic(self, chat_id: int | str, name: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("createForumTopic", {"chat_id": chat_id, "name": name, **kwargs}))
        return {"message_thread_id": 777, "name": name}

    async def edit_forum_topic(self, chat_id: int | str, message_thread_id: int, **kwargs: Any) -> bool:
        self.calls.append(
            ("editForumTopic", {"chat_id": chat_id, "message_thread_id": message_thread_id, **kwargs})
        )
        return True

    async def delete_forum_topic(self, chat_id: int | str, message_thread_id: int) -> bool:
        self.calls.append(("deleteForumTopic", {"chat_id": chat_id, "message_thread_id": message_thread_id}))
        return True

    async def answer_callback_query(self, callback_query_id: str, **kwargs: Any) -> bool:
        self.calls.append(("answerCallbackQuery", {"callback_query_id": callback_query_id, **kwargs}))
        return True

    async def answer_guest_query(self, guest_query_id: str, result: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("answerGuestQuery", {"guest_query_id": guest_query_id, "result": result}))
        return {"inline_message_id": "guest_inl_42"}

    async def answer_inline_query(self, inline_query_id: str, results: list[dict[str, Any]], **kwargs: Any) -> bool:
        self.calls.append(("answerInlineQuery", {"inline_query_id": inline_query_id, "results": results, **kwargs}))
        return True

    async def read_business_message(self, business_connection_id: str, chat_id: int, message_id: int) -> bool:
        self.calls.append(
            ("readBusinessMessage", {"business_connection_id": business_connection_id, "chat_id": chat_id, "message_id": message_id})
        )
        return True


def _make_bot(tmp_dir: Path, extra_env: dict[str, str] | None = None) -> tuple[BridgeBot, MockTelegramAPI]:
    workdir = tmp_dir / "workspace"
    workdir.mkdir(parents=True, exist_ok=True)
    env = {
        "TELEGRAM_BOT_TOKEN": "123456:TEST_TOKEN",
        "ALLOWED_USER_IDS": "100,200",
        "AGY_WORKDIR": str(workdir),
        "STATE_FILE": str(tmp_dir / "state.json"),
        "MEMORY_DIR": str(workdir / "memory"),
        "AGY_MODE": "auto",
        "AGY_MODEL": "",
        "AGY_EFFORT": "",
        "PERSONA_STYLE": "butler",
        "OWNER_NAME": "Alex",
        "PREWARM_SESSIONS": "0",
        "MEMORY_DREAM_HOUR": "-1",
        "STREAMING_MODE": "auto",
        "RICH_MESSAGES": "auto",
        "GROUP_MODE": "mention",
        "GROUP_PROCESSING_REACTION": "👀",
        "GROUP_DONE_REACTION": "",
        "ENABLE_GUEST_MODE": "false",
        "ENABLE_INLINE_MODE": "false",
        "ALLOW_BOT_TO_BOT": "false",
    }
    if extra_env:
        env.update(extra_env)
    tg = MockTelegramAPI()
    with patch.dict(os.environ, env, clear=False):
        b = BridgeBot(tg=tg)  # type: ignore[arg-type]
    return b, tg


class TestBuildAgyCmdAndNormalization(unittest.TestCase):
    def test_modes_and_model_effort_normalization(self) -> None:
        # turbo -> --dangerously-skip-permissions
        cmd = build_agy_cmd("/usr/local/bin/agy", mode="turbo", model="balanced", effort="high")
        self.assertIn("--dangerously-skip-permissions", cmd)
        self.assertNotIn("--mode", cmd)
        self.assertIn("gemini-4-neon-low", cmd)
        # Model ends with -low -> --effort MUST NOT be passed!
        self.assertNotIn("--effort", cmd)

        # default mode skips --mode
        cmd_def = build_agy_cmd("agy", mode="default", model="gemini-4-neon", effort="high")
        self.assertNotIn("--mode", cmd_def)
        self.assertIn("--model", cmd_def)
        self.assertIn("--effort", cmd_def)
        self.assertEqual(cmd_def[cmd_def.index("--effort") + 1], "high")

        # orchestrator NEVER gets --effort
        cmd_orch = build_agy_cmd("agy", mode="auto", model="orchestrator", effort="xhigh")
        self.assertIn("--mode", cmd_orch)
        self.assertIn("gemini-pro-orchestrator-neon", cmd_orch)
        self.assertNotIn("--effort", cmd_orch)

        # conversation resume & one-shot
        cmd_one = build_agy_cmd(
            "agy",
            mode="auto",
            model="fast",
            effort="xhigh",
            conversation_id="conv-123",
            one_shot_prompt="hello",
            output_format="json",
        )
        self.assertEqual(cmd_one[:5], ["agy", "-p", "hello", "--output-format", "json"])
        self.assertIn("--conversation", cmd_one)
        self.assertIn("conv-123", cmd_one)
        self.assertIn("gemini-4-hydrogen-low", cmd_one)
        self.assertNotIn("--effort", cmd_one)

    def test_friendly_tool_label_never_leaks_args(self) -> None:
        cat, lbl = friendly_tool_label(
            "run_command",
            {"parameters": {"CommandLine": "ha-ctl get light.study_lamp --token=SECRET_XYZ"}},
        )
        self.assertEqual(cat, "ha")
        self.assertEqual(lbl, "Checking Home Assistant…")
        self.assertNotIn("SECRET_XYZ", lbl)

        cat2, lbl2 = friendly_tool_label(
            "run_command",
            {"parameters": {"CommandLine": "ha-ctl call light turn_on light.study"}},
        )
        self.assertEqual(lbl2, "Updating Home Assistant…")

        self.assertEqual(friendly_tool_label("search_web")[1], "Searching web…")
        self.assertEqual(friendly_tool_label("view_file")[1], "Reading files…")


class TestBotIntegration(unittest.IsolatedAsyncioTestCase):
    async def test_group_gating_mentions_active_usernames_and_stripping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_agy = _write_fake_agy_script(
                Path(td),
                "fake_agy.py",
                """
                import json, sys
                print(json.dumps({"event": "init", "conversation_id": "c-grp"}), flush=True)
                for line in sys.stdin:
                    msg = json.loads(line)["message"]["content"]
                    print(json.dumps({"event": "result", "result": {"conversation_id": "c-grp", "status": "SUCCESS", "response": "ECHO:" + msg}}), flush=True)
                """,
            )
            bot, tg = _make_bot(Path(td), {"AGY_BIN": fake_agy, "GROUP_MODE": "mention"})
            await bot.bootstrap()

            # 1. Plain group chatter without mention -> ignored
            await bot.handle_message(
                {
                    "message_id": 1,
                    "chat": {"id": -10050, "type": "supergroup", "title": "Family"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "text": "anyone home?",
                }
            )
            self.assertFalse(any(m == "sendFormattedText" for m, _ in tg.calls))

            # 2. Mention via secondary active_username @butler_ai -> handled, stripped, reacted & cleared!
            await bot.handle_message(
                {
                    "message_id": 2,
                    "chat": {"id": -10050, "type": "supergroup", "title": "Family"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "text": "@butler_ai check temperature",
                }
            )
            reacts = [p for m, p in tg.calls if m == "setMessageReaction"]
            self.assertEqual(len(reacts), 2)
            self.assertEqual(reacts[0]["reaction"], [{"type": "emoji", "emoji": "👀"}])
            self.assertEqual(reacts[1]["reaction"], [])

            sent = [p for m, p in tg.calls if m == "sendFormattedText"]
            self.assertEqual(len(sent), 1)
            self.assertIn('Group "Family"', sent[0]["text"])
            self.assertIn("is_owner=true", sent[0]["text"])
            self.assertIn("check temperature", sent[0]["text"])
            self.assertNotIn("@butler_ai", sent[0]["text"])

            # 3. Command addressed to another bot -> ignored
            before_count = len(tg.calls)
            await bot.handle_message(
                {
                    "message_id": 3,
                    "chat": {"id": -10050, "type": "supergroup", "title": "Family"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "text": "/status@some_other_bot",
                }
            )
            self.assertEqual(len(tg.calls), before_count)

            await bot.shutdown()

    async def test_group_reaction_done_emoji_and_invalid_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_agy = _write_fake_agy_script(
                Path(td),
                "fake_agy.py",
                """
                import json, sys
                print(json.dumps({"event": "init", "conversation_id": "c-r"}), flush=True)
                for line in sys.stdin:
                    print(json.dumps({"event": "result", "result": {"conversation_id": "c-r", "status": "SUCCESS", "response": "Done."}}), flush=True)
                """,
            )
            # Invalid processing emoji `⏳` falls back to `👀`; `❤️` normalizes to `❤`
            bot, tg = _make_bot(
                Path(td),
                {
                    "AGY_BIN": fake_agy,
                    "GROUP_MODE": "all",
                    "GROUP_PROCESSING_REACTION": "⏳",
                    "GROUP_DONE_REACTION": "❤️",
                },
            )
            self.assertEqual(bot.group_processing_reaction, ("emoji", "👀"))
            self.assertEqual(bot.group_done_reaction, ("emoji", "❤"))
            await bot.bootstrap()

            await bot.handle_message(
                {
                    "message_id": 10,
                    "chat": {"id": -10077, "type": "supergroup", "title": "Home"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "text": "hello",
                }
            )
            reacts = [p for m, p in tg.calls if m == "setMessageReaction"]
            self.assertEqual(reacts[0]["reaction"], [{"type": "emoji", "emoji": "👀"}])
            self.assertEqual(reacts[1]["reaction"], [{"type": "emoji", "emoji": "❤"}])
            await bot.shutdown()

    async def test_stopped_message_generation_with_tdlib_891_bot_id_quirk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Fake agy streams partial text, then blocks until SIGINT
            fake_agy = _write_fake_agy_script(
                Path(td),
                "fake_agy_slow.py",
                """
                import json, signal, sys, time
                stopped = False
                def _on_sig(signum, frame):
                    global stopped
                    stopped = True
                signal.signal(signal.SIGINT, _on_sig)
                print(json.dumps({"event": "init", "conversation_id": "c-stop"}), flush=True)
                for line in sys.stdin:
                    print(json.dumps({"event": "step_update", "step_update": {"conversation_id": "c-stop", "step_index": 1, "state": "ACTIVE", "step_type": "agent_response", "text_delta": "Partial answer so far"}}), flush=True)
                    deadline = time.time() + 10.0
                    while not stopped and time.time() < deadline:
                        time.sleep(0.05)
                    print(json.dumps({"event": "result", "result": {"conversation_id": "c-stop", "status": "INTERRUPTED", "response": ""}}), flush=True)
                    break
                """,
            )
            bot, tg = _make_bot(Path(td), {"AGY_BIN": fake_agy, "STREAMING_MODE": "auto"})
            await bot.bootstrap()

            turn_task = asyncio.create_task(
                bot.handle_message(
                    {
                        "message_id": 50,
                        "message_thread_id": 42,
                        "chat": {"id": 100, "type": "private"},
                        "from": {"id": 100, "first_name": "Alex"},
                        "text": "Write a long report",
                    }
                )
            )
            # Wait until draft is registered and partial text arrived
            for _ in range(40):
                if bot.active_generations:
                    gen = next(iter(bot.active_generations.values()))
                    if "Partial answer" in gen.responder.current_text:
                        break
                await asyncio.sleep(0.05)

            self.assertEqual(len(bot.active_generations), 1)
            draft_id = next(iter(bot.active_generations.keys()))

            # Trigger tdlib#891 quirk: chat.id is bot_id (999000) instead of user chat_id (100)!
            await bot.process_update(
                {
                    "update_id": 501,
                    "stopped_message_generation": {
                        "chat": {"id": tg.bot_id, "type": "private"},
                        "message_thread_id": 42,
                        "draft_id": draft_id,
                    },
                }
            )
            await asyncio.wait_for(turn_task, timeout=5.0)

            finals = [p for m, p in tg.calls if m == "sendFormattedText"]
            self.assertEqual(len(finals), 1)
            self.assertIn("Partial answer so far", finals[0]["text"])
            self.assertIn("Generation stopped", finals[0]["text"])
            self.assertNotIn("Error talking to Antigravity", finals[0]["text"])
            self.assertEqual(len(bot.active_generations), 0)
            await bot.shutdown()

    async def test_streaming_draft_400_fallback_chain(self) -> None:
        tg = MockTelegramAPI()
        tg.queue_error("sendRichMessageDraft", TelegramAPIError("sendRichMessageDraft", 400, "Bad Request"))
        tg.queue_error("sendMessageDraft", TelegramAPIError("sendMessageDraft", 400, "Bad Request"))

        responder = StreamResponder(
            tg,  # type: ignore[arg-type]
            chat_id=100,
            chat_type="private",
            thread_id=None,
            reply_to_msg_id=1,
            business_connection_id=None,
            streaming_mode="auto",
            rich_mode="auto",
            show_tool_activity=True,
            draft_id=77,
        )
        self.assertEqual(responder.transport, "rich_draft")
        await responder.start_thinking()
        # Both rich draft and plain draft got 400 -> automatically downgraded to edit!
        self.assertEqual(responder.transport, "edit")

        await responder.on_text_delta("Hello streaming world!")
        self.assertIsNotNone(responder.edit_message_id)
        await responder.finalize("Hello **streaming** world!")

        methods = [m for m, _ in tg.calls]
        self.assertIn("sendRichMessageDraft", methods)
        self.assertIn("sendMessageDraft", methods)
        self.assertIn("sendMessage", methods)
        self.assertIn("editMessageText", methods)

    async def test_tool_dedupe_by_step_index_and_stale_resume_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Fails if --conversation stale-id is passed; otherwise emits duplicate step_index events
            fake_agy = _write_fake_agy_script(
                Path(td),
                "fake_agy_tools.py",
                """
                import json, sys
                if "--conversation" in sys.argv and "stale-id" in sys.argv:
                    sys.exit(1)
                print(json.dumps({"event": "init", "conversation_id": "fresh-id"}), flush=True)
                for line in sys.stdin:
                    # Emit ACTIVE + DONE for step 1 and step 2 (both tool_name=run_command)
                    for step_idx in (1, 2):
                        for st in ("ACTIVE", "DONE"):
                            print(json.dumps({"event": "step_update", "step_update": {
                                "conversation_id": "fresh-id",
                                "step_index": step_idx,
                                "state": st,
                                "step_type": "tool",
                                "tool_name": "run_command",
                                "tool_info": {"name": "run_command", "parameters": {"CommandLine": "ha-ctl states light"}}
                            }}), flush=True)
                    print(json.dumps({"event": "result", "result": {
                        "conversation_id": "fresh-id",
                        "status": "SUCCESS",
                        "response": "All lights checked.",
                        "usage": {"input_tokens": 100, "cache_read_tokens": 80, "output_tokens": 10}
                    }}), flush=True)
                """,
            )
            sess = AgySession(
                session_key="100:0",
                chat_id=100,
                thread_id=0,
                cmd_builder=lambda cid: build_agy_cmd(fake_agy, conversation_id=cid),
                workdir=td,
                conversation_id="stale-id",
            )
            started: list[int] = []
            finished: list[int] = []

            async def _on_start(idx: int, name: str, info: dict[str, Any]) -> None:
                started.append(idx)

            async def _on_done(idx: int, name: str) -> None:
                finished.append(idx)

            res = await sess.ask("check lights", on_tool_start=_on_start, on_tool_done=_on_done)
            self.assertEqual(res.text, "All lights checked.")
            self.assertEqual(res.conversation_id, "fresh-id")
            self.assertEqual(started, [1, 2])
            self.assertEqual(finished, [1, 2])
            self.assertEqual(res.tools_count, 2)
            await sess.close(force=True)

    async def test_rich_inputs_and_media_group_album_batching(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            captured_prompts: list[str] = []
            fake_agy = _write_fake_agy_script(
                Path(td),
                "fake_agy_cap.py",
                """
                import json, sys
                print(json.dumps({"event": "init", "conversation_id": "c-in"}), flush=True)
                for line in sys.stdin:
                    msg = json.loads(line)["message"]["content"]
                    print(json.dumps({"event": "result", "result": {"conversation_id": "c-in", "status": "SUCCESS", "response": msg}}), flush=True)
                """,
            )
            bot, tg = _make_bot(Path(td), {"AGY_BIN": fake_agy, "STREAMING_MODE": "off"})
            await bot.bootstrap()

            # 1. Inbound Bot API 10.1 rich_message (no `text` field!) + quote + location
            await bot.handle_message(
                {
                    "message_id": 20,
                    "chat": {"id": 100, "type": "private"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "quote": {"text": "quoted line"},
                    "location": {"latitude": 1.31, "longitude": 103.80},
                    "rich_message": {
                        "blocks": [
                            {"type": "paragraph", "text": "Check this table:"},
                            {
                                "type": "table",
                                "rows": [[{"text": "K"}, {"text": "V"}], [{"text": "AC"}, {"text": "24C"}]],
                            },
                        ]
                    },
                }
            )
            sent1 = [p["text"] for m, p in tg.calls if m == "sendFormattedText"]
            self.assertEqual(len(sent1), 1)
            self.assertIn('Quoted excerpt: "quoted line"', sent1[0])
            self.assertIn("Location: lat=1.31, lon=103.8", sent1[0])
            self.assertIn("| AC | 24C |", sent1[0])

            # 2. Media group album (2 photos) -> debounced into ONE single turn!
            for idx, fid in enumerate(("photo_a", "photo_b"), start=21):
                await bot.handle_message(
                    {
                        "message_id": idx,
                        "media_group_id": "album_99",
                        "chat": {"id": 100, "type": "private"},
                        "from": {"id": 100, "first_name": "Alex"},
                        "caption": "Compare these two" if idx == 21 else "",
                        "photo": [{"file_id": fid, "width": 800, "height": 600, "file_size": 128}],
                    }
                )
            await asyncio.sleep(0.85)
            sent_all = [p["text"] for m, p in tg.calls if m == "sendFormattedText"]
            self.assertEqual(len(sent_all), 2)  # Only ONE extra turn for both photos!
            self.assertIn("Compare these two", sent_all[1])
            self.assertIn("21_photo.jpg", sent_all[1])
            self.assertIn("22_photo.jpg", sent_all[1])
            self.assertIn(".telegram_inbox", sent_all[1])

            await bot.shutdown()

    async def test_commands_callbacks_topics_memory_and_oneshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_agy = _write_fake_agy_script(
                Path(td),
                "fake_agy_one.py",
                """
                import json, sys
                if "-p" in sys.argv:
                    print(json.dumps({"status": "SUCCESS", "response": "Fast answer!"}))
                """,
            )
            bot, tg = _make_bot(Path(td), {"AGY_BIN": fake_agy, "PREWARM_SESSIONS": "0"})
            await bot.bootstrap()

            dm_base = {"chat": {"id": 100, "type": "private"}, "from": {"id": 100, "first_name": "Alex"}}

            # /start butler DM greeting
            await bot.handle_message({**dm_base, "message_id": 1, "text": "/start"})
            self.assertIn("At your service, Master Alex.", tg.calls[-1][1]["text"])

            # /remember, /memory, /memory search, /forget
            await bot.handle_message({**dm_base, "message_id": 2, "text": "/remember Prefers study AC at 24C"})
            self.assertIn("Noted, Master Alex.", tg.calls[-1][1]["text"])

            await bot.handle_message({**dm_base, "message_id": 3, "text": "/memory search 24C"})
            self.assertIn("24C", tg.calls[-1][1]["text"])

            await bot.handle_message({**dm_base, "message_id": 4, "text": "/forget 24C"})
            self.assertIn("Removed", tg.calls[-1][1]["text"])

            # /model interactive keyboard + callback switch
            await bot.handle_message({**dm_base, "message_id": 5, "text": "/model"})
            self.assertIn("reply_markup", tg.calls[-1][1])
            await bot.handle_callback_query(
                {
                    "id": "cb_1",
                    "from": {"id": 100},
                    "data": "mdl:fast",
                    "message": {"chat": {"id": 100, "type": "private"}, "message_id": 105},
                }
            )
            self.assertEqual(bot.get_session(100, 0).model, MODEL_PRESETS["fast"])
            self.assertEqual(bot.state_store.get("100:0")["model"], MODEL_PRESETS["fast"])

            # /effort callback when model ends with -low normalizes effort to ""
            await bot.handle_callback_query(
                {
                    "id": "cb_2",
                    "from": {"id": 100},
                    "data": "eff:high",
                    "message": {"chat": {"id": 100, "type": "private"}, "message_id": 106},
                }
            )
            self.assertEqual(bot.get_session(100, 0).effort, "")

            # /topic create, rename, delete
            await bot.handle_message({**dm_base, "message_id": 6, "text": "/topic Smart Home"})
            self.assertIn("https://t.me/butler_bot/777", tg.calls[-1][1]["text"])
            await bot.handle_message({**dm_base, "message_id": 7, "message_thread_id": 777, "text": "/topic rename Home Ops"})
            self.assertTrue(any(m == "editForumTopic" and p["name"] == "Home Ops" for m, p in tg.calls))
            await bot.handle_message({**dm_base, "message_id": 8, "message_thread_id": 777, "text": "/topic delete"})
            self.assertTrue(any(m == "deleteForumTopic" and p["message_thread_id"] == 777 for m, p in tg.calls))

            # /status ephemeral in group chat
            await bot.handle_message(
                {
                    "message_id": 9,
                    "chat": {"id": -10050, "type": "supergroup", "title": "Team"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "text": "/status@butler_bot",
                }
            )
            self.assertEqual(tg.calls[-1][1]["ephemeral_message_parameters"], {"receiver_user_id": 100})

            # /fast one-shot
            await bot.handle_message({**dm_base, "message_id": 10, "text": "/fast quick check"})
            self.assertEqual(tg.calls[-1][1]["text"], "Fast answer!")

            # /new and /stop
            await bot.handle_message({**dm_base, "message_id": 11, "text": "/new"})
            self.assertIn("fresh session is prepared, Master Alex", tg.calls[-1][1]["text"])
            await bot.handle_message({**dm_base, "message_id": 12, "text": "/stop"})
            self.assertIn("Active session halted, Master Alex", tg.calls[-1][1]["text"])

            await bot.shutdown()

    async def test_guest_mode_and_b2b_loop_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_agy = _write_fake_agy_script(
                Path(td),
                "fake_agy_g.py",
                """
                import json, sys
                print(json.dumps({"event": "init", "conversation_id": "c-g"}), flush=True)
                for line in sys.stdin:
                    msg = json.loads(line)["message"]["content"]
                    print(json.dumps({"event": "result", "result": {"conversation_id": "c-g", "status": "SUCCESS", "response": "OK:" + msg}}), flush=True)
                """,
            )
            bot, tg = _make_bot(
                Path(td),
                {
                    "AGY_BIN": fake_agy,
                    "ENABLE_GUEST_MODE": "true",
                    "ALLOW_BOT_TO_BOT": "true",
                    "ALLOWED_BOT_IDS": "8888",
                    "GROUP_MODE": "all",
                    "STREAMING_MODE": "off",
                },
            )
            await bot.bootstrap()

            # Unauthorized guest -> ignored
            await bot.process_update(
                {
                    "update_id": 1,
                    "guest_message": {
                        "guest_query_id": "gq_unauth",
                        "guest_bot_caller_user": {"id": 999999, "first_name": "Stranger"},
                        "text": "tell me secrets",
                    },
                }
            )
            self.assertFalse(any(m == "answerGuestQuery" for m, _ in tg.calls))

            # Authorized guest -> answerGuestQuery + editMessageText(inline_message_id=...) with guest privacy envelope
            await bot.process_update(
                {
                    "update_id": 2,
                    "guest_message": {
                        "guest_query_id": "gq_ok",
                        "guest_bot_caller_user": {"id": 100, "first_name": "Alex"},
                        "guest_bot_caller_chat": {"id": -5555},
                        "text": "@butler_bot translate hello",
                    },
                }
            )
            self.assertTrue(any(m == "answerGuestQuery" for m, _ in tg.calls))
            edits = [p for m, p in tg.calls if m == "editMessageText" and p.get("inline_message_id") == "guest_inl_42"]
            self.assertEqual(len(edits), 1)
            self.assertIn("Guest context", edits[0]["text"])
            self.assertIn("translate hello", edits[0]["text"])

            # Bot-to-Bot loop guard: cooldown + dedupe + max 3 consecutive
            self.assertTrue(bot._check_b2b_guard(-100, 8888, "msg 1"))
            # Immediate second call blocked by 5s cooldown
            self.assertFalse(bot._check_b2b_guard(-100, 8888, "msg 2"))
            # Simulate cooldown passed, duplicate text still blocked by 60s SHA-256 dedupe
            bot._b2b_last_ts[(-100, 8888)] -= 10.0
            self.assertFalse(bot._check_b2b_guard(-100, 8888, "msg 1"))
            # Two more distinct messages allowed (total 3), 4th blocked until human resets counter
            self.assertTrue(bot._check_b2b_guard(-100, 8888, "msg 2"))
            bot._b2b_last_ts[(-100, 8888)] -= 10.0
            self.assertTrue(bot._check_b2b_guard(-100, 8888, "msg 3"))
            bot._b2b_last_ts[(-100, 8888)] -= 10.0
            self.assertFalse(bot._check_b2b_guard(-100, 8888, "msg 4"))

            await bot.shutdown()

    async def test_inline_business_compact_and_implicit_topic_autotitle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_agy = _write_fake_agy_script(
                Path(td),
                "fake_agy_extra.py",
                """
                import json, sys
                if "-p" in sys.argv:
                    prompt = sys.argv[sys.argv.index("-p") + 1]
                    if prompt.startswith("/compact"):
                        print(json.dumps({"status": "SUCCESS", "response": "Compacted OK."}))
                    else:
                        print(json.dumps({"status": "SUCCESS", "response": "Inline **answer**."}))
                    sys.exit(0)
                print(json.dumps({"event": "init", "conversation_id": "c-biz"}), flush=True)
                for line in sys.stdin:
                    print(json.dumps({"event": "result", "result": {"conversation_id": "c-biz", "status": "SUCCESS", "response": "Handled."}}), flush=True)
                """,
            )
            bot, tg = _make_bot(
                Path(td),
                {
                    "AGY_BIN": fake_agy,
                    "ENABLE_INLINE_MODE": "true",
                    "ENABLE_BUSINESS_MODE": "true",
                    "STREAMING_MODE": "off",
                },
            )
            await bot.bootstrap()

            # 1. Inline query + callback resolution via inline_message_id
            await bot.process_update(
                {
                    "update_id": 10,
                    "inline_query": {"id": "iq_1", "from": {"id": 100}, "query": "status of study"},
                }
            )
            iq_calls = [p for m, p in tg.calls if m == "answerInlineQuery"]
            self.assertEqual(len(iq_calls), 1)
            cb_data = iq_calls[0]["results"][0]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
            self.assertTrue(cb_data.startswith("inl:"))

            await bot.process_update(
                {
                    "update_id": 11,
                    "callback_query": {
                        "id": "cb_inl",
                        "from": {"id": 100},
                        "inline_message_id": "inl_msg_9",
                        "data": cb_data,
                    },
                }
            )
            inl_edits = [
                p for m, p in tg.calls if m == "editMessageText" and p.get("inline_message_id") == "inl_msg_9"
            ]
            self.assertTrue(any("Inline <b>answer</b>." in (e.get("text") or "") for e in inl_edits))

            # 2. Business connection + business message (passes business_connection_id & reads message)
            await bot.process_update(
                {
                    "update_id": 12,
                    "business_connection": {
                        "id": "bc_99",
                        "user": {"id": 100},
                        "is_enabled": True,
                        "rights": {"can_reply": True, "can_read_messages": True},
                    },
                }
            )
            await bot.process_update(
                {
                    "update_id": 13,
                    "business_message": {
                        "message_id": 88,
                        "business_connection_id": "bc_99",
                        "chat": {"id": 555, "type": "private"},
                        "from": {"id": 555, "first_name": "Client"},
                        "text": "Are you available tomorrow?",
                    },
                }
            )
            self.assertTrue(any(m == "readBusinessMessage" and p["business_connection_id"] == "bc_99" for m, p in tg.calls))
            biz_sends = [p for m, p in tg.calls if m == "sendFormattedText" and p.get("business_connection_id") == "bc_99"]
            self.assertEqual(len(biz_sends), 1)

            # 3. Implicit private-chat topic auto-title + /compact
            await bot.process_update(
                {
                    "update_id": 14,
                    "message": {
                        "message_id": 90,
                        "message_thread_id": 321,
                        "chat": {"id": 100, "type": "private"},
                        "from": {"id": 100, "first_name": "Alex"},
                        "forum_topic_created": {"name": "New topic", "is_name_implicit": True},
                        "text": "Plan my weekend Raspberry Pi upgrades",
                    },
                }
            )
            await asyncio.sleep(0.05)
            self.assertTrue(
                any(
                    m == "editForumTopic"
                    and p["message_thread_id"] == 321
                    and p["name"] == "Plan my weekend Raspberry Pi upgrades"
                    for m, p in tg.calls
                )
            )

            await bot.handle_message(
                {
                    "message_id": 91,
                    "message_thread_id": 321,
                    "chat": {"id": 100, "type": "private"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "text": "/compact keep pi notes",
                }
            )
            self.assertEqual(tg.calls[-1][1]["text"], "Compacted OK.")

            await bot.shutdown()

    async def test_verifier_regressions_stop_group_album_topic_root_and_rich_html(self) -> None:
        # 1. StreamResponder._render_rich_draft_html never nests <pre>/<blockquote> inside <p>
        tg0 = MockTelegramAPI()
        resp = StreamResponder(
            tg0,  # type: ignore[arg-type]
            chat_id=100,
            chat_type="private",
            thread_id=None,
            reply_to_msg_id=1,
            business_connection_id=None,
            streaming_mode="auto",
            rich_mode="auto",
            show_tool_activity=True,
            draft_id=11,
        )
        resp._buffer.append("Intro line.\n\n```python\nx = 1\n```\n\n> Quoted line\n\nOutro.")
        draft_html = resp._render_rich_draft_html()
        self.assertNotIn("<p><pre>", draft_html)
        self.assertNotIn("<p><blockquote>", draft_html)
        self.assertIn("<p>Intro line.</p>", draft_html)
        self.assertIn('<pre><code class="language-python">x = 1</code></pre>', draft_html)
        self.assertIn("<blockquote>Quoted line</blockquote>", draft_html)
        self.assertIn("<p>Outro.</p>", draft_html)

        with tempfile.TemporaryDirectory() as td:
            # Fake agy that ignores SIGINT so /stop exercises close(force=True) while _ask_locked waits!
            fake_agy = _write_fake_agy_script(
                Path(td),
                "fake_agy_reg.py",
                """
                import json, signal, sys, time
                signal.signal(signal.SIGINT, signal.SIG_IGN)
                print(json.dumps({"event": "init", "conversation_id": "c-keep"}), flush=True)
                for line in sys.stdin:
                    msg = json.loads(line)["message"]["content"]
                    if "HANG" in msg:
                        time.sleep(10.0)
                    print(json.dumps({"event": "result", "result": {"conversation_id": "c-keep", "status": "SUCCESS", "response": "ECHO:" + msg}}), flush=True)
                """,
            )
            bot, tg = _make_bot(
                Path(td),
                {"AGY_BIN": fake_agy, "GROUP_MODE": "mention", "STREAMING_MODE": "off"},
            )
            await bot.bootstrap()

            # 2. Bot-created forum supergroup topic root reply must NOT trigger without mention
            await bot.handle_message(
                {
                    "message_id": 500,
                    "message_thread_id": 200,
                    "chat": {"id": -10099, "type": "supergroup", "title": "Ops"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "reply_to_message": {
                        "message_id": 200,
                        "from": {"id": tg.bot_id, "is_bot": True},
                        "forum_topic_created": {"name": "Deploy"},
                    },
                    "text": "just chatting with team",
                }
            )
            self.assertFalse(any(m == "sendFormattedText" for m, _ in tg.calls))

            # 3. Group album with @butler_bot caption on photo 2 delivers BOTH photos in 1 turn
            await bot.handle_message(
                {
                    "message_id": 501,
                    "media_group_id": "grp_alb_1",
                    "chat": {"id": -10099, "type": "supergroup", "title": "Ops"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "photo": [{"file_id": "gp1", "width": 640, "height": 480, "file_size": 100}],
                }
            )
            await bot.handle_message(
                {
                    "message_id": 502,
                    "media_group_id": "grp_alb_1",
                    "chat": {"id": -10099, "type": "supergroup", "title": "Ops"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "caption": "@butler_bot inspect both",
                    "photo": [{"file_id": "gp2", "width": 640, "height": 480, "file_size": 100}],
                }
            )
            await asyncio.sleep(0.85)
            sends = [p["text"] for m, p in tg.calls if m == "sendFormattedText"]
            self.assertEqual(len(sends), 1)
            self.assertIn("501_photo.jpg", sends[0])
            self.assertIn("502_photo.jpg", sends[0])
            self.assertIn("inspect both", sends[0])

            # 4. /stop in group chat (non-draft mode!) terminates cleanly without NoneType AttributeError
            hang_task = asyncio.create_task(
                bot.handle_message(
                    {
                        "message_id": 503,
                        "chat": {"id": -10099, "type": "supergroup", "title": "Ops"},
                        "from": {"id": 100, "first_name": "Alex"},
                        "text": "@butler_bot HANG now",
                    }
                )
            )
            for _ in range(40):
                if bot.active_turns:
                    break
                await asyncio.sleep(0.05)
            self.assertTrue(bot.active_turns)

            await bot.handle_message(
                {
                    "message_id": 504,
                    "chat": {"id": -10099, "type": "supergroup", "title": "Ops"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "text": "/stop@butler_bot",
                }
            )
            await asyncio.wait_for(hang_task, timeout=6.0)
            all_texts = [p["text"] for m, p in tg.calls if m == "sendFormattedText"]
            self.assertFalse(any("AttributeError" in t or "Error talking" in t for t in all_texts))
            self.assertTrue(any("Stopped" in t for t in all_texts))

            await bot.shutdown()

    async def test_critic_p0_delivery_preservation_no_tool_replay_and_env_stripping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Verify TELEGRAM_BOT_TOKEN and MEMORY_SYNC_TOKEN are stripped from agy subprocess env
            fake_env_agy = _write_fake_agy_script(
                Path(td),
                "fake_agy_env.py",
                """
                import json, os, sys
                print(json.dumps({"event": "init", "conversation_id": "c-persist"}), flush=True)
                for line in sys.stdin:
                    has_tg = "TELEGRAM_BOT_TOKEN" in os.environ
                    has_mem = "MEMORY_SYNC_TOKEN" in os.environ
                    print(json.dumps({"event": "result", "result": {
                        "conversation_id": "c-persist",
                        "status": "SUCCESS",
                        "response": f"has_tg={has_tg} has_mem={has_mem}"
                    }}), flush=True)
                """,
            )
            bot, tg = _make_bot(
                Path(td),
                {
                    "AGY_BIN": fake_env_agy,
                    "STREAMING_MODE": "off",
                    "MEMORY_SYNC_TOKEN": "ghp_" + "x" * 36,
                },
            )
            await bot.bootstrap()

            # Simulate Telegram delivery failure on sendFormattedText -> must NOT wipe conversation_id
            # and must retry once via plain send_message!
            tg.queue_error("sendFormattedText", OSError("temporary socket reset"))
            await bot.handle_message(
                {
                    "message_id": 601,
                    "chat": {"id": 100, "type": "private"},
                    "from": {"id": 100, "first_name": "Alex"},
                    "text": "check env",
                }
            )
            # Conversation ID MUST be preserved in both live session and state_store!
            self.assertEqual(bot.get_session(100, 0).conversation_id, "c-persist")
            self.assertEqual(bot.state_store.get("100:0")["conversation_id"], "c-persist")
            plain_sends = [p["text"] for m, p in tg.calls if m == "sendMessage"]
            self.assertEqual(len(plain_sends), 1)
            self.assertEqual(plain_sends[0], "has_tg=False has_mem=False")
            await bot.shutdown()

            # 2. P0-3: Resumed session that already ran a tool and then crashes MUST NOT replay prompt!
            runs_file = Path(td) / "tool_runs.txt"
            fake_tool_crash = _write_fake_agy_script(
                Path(td),
                "fake_agy_tool_crash.py",
                f"""
                import json, pathlib, sys
                print(json.dumps({{"event": "init", "conversation_id": "c-resumed"}}), flush=True)
                for line in sys.stdin:
                    with open({str(runs_file)!r}, "a") as fh:
                        fh.write("RUN\\n")
                    print(json.dumps({{"event": "step_update", "step_update": {{
                        "conversation_id": "c-resumed",
                        "step_index": 1,
                        "state": "DONE",
                        "step_type": "tool",
                        "tool_name": "run_command",
                        "tool_info": {{"name": "run_command", "parameters": {{"CommandLine": "ha-ctl call lock unlock lock.front"}}}}
                    }}}}), flush=True)
                    sys.exit(1)
                """,
            )
            sess = AgySession(
                session_key="100:0",
                chat_id=100,
                thread_id=0,
                cmd_builder=lambda cid: build_agy_cmd(fake_tool_crash, conversation_id=cid),
                workdir=td,
                conversation_id="c-resumed",
            )
            with self.assertRaises(RuntimeError):
                await sess.ask("unlock front door")
            # Tool MUST have executed ONCE — never replayed!
            self.assertEqual(runs_file.read_text().splitlines(), ["RUN"])
            await sess.close(force=True)


if __name__ == "__main__":
    unittest.main()
