#!/usr/bin/env python3
"""
Telegram <-> Google Antigravity CLI (agy) Bridge.

Zero third-party dependencies (Python 3.10+ stdlib only).
Uses `agy --input-format stream-json --output-format stream-json` to keep a
persistent multi-turn Antigravity session per authorized Telegram chat.

Environment variables:
  TELEGRAM_BOT_TOKEN   Required. Bot token from @BotFather.
  ALLOWED_USER_IDS     Required. Comma-separated Telegram numeric user IDs.
  AGY_BIN              Optional. Path to `agy` binary (default: "agy").
  AGY_WORKDIR          Optional. Working directory for agy (default: current dir).
  AGY_MODEL            Optional. Pin a model (passed as --model <model>).
  AGY_EFFORT           Optional. Pin effort level (passed as --effort <level>).
  AGY_MODE             Optional. Permission/execution mode (default: "auto").
  AGY_EXTRA_ARGS       Optional. Extra CLI args (shlex-split).
  SHOW_TOOL_ACTIVITY   Optional. "1" to show tool names in status updates (default: "1").
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shlex
import signal
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("agy-telegram-bridge")

TELEGRAM_MAX_LEN = 4000


def parse_allowed_ids(raw: str) -> set[int]:
    ids: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        ids.add(int(part))
    return ids


def split_message(text: str, limit: int = TELEGRAM_MAX_LEN) -> list[str]:
    text = text.strip()
    if not text:
        return ["(empty response)"]
    chunks: list[str] = []
    while len(text) > limit:
        cut = text.rfind("\n", 0, limit)
        if cut < limit // 2:
            cut = text.rfind(" ", 0, limit)
        if cut < limit // 2:
            cut = limit
        chunks.append(text[:cut].rstrip())
        text = text[cut:].lstrip()
    if text:
        chunks.append(text)
    return chunks


class TelegramAPI:
    def __init__(self, token: str) -> None:
        self.base_url = f"https://api.telegram.org/bot{token}"

    def _call_sync(self, method: str, payload: dict[str, Any], timeout: int = 40) -> dict[str, Any]:
        url = f"{self.base_url}/{method}"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        if not body.get("ok"):
            raise RuntimeError(f"Telegram API error on {method}: {body}")
        return body

    async def call(self, method: str, payload: dict[str, Any], timeout: int = 40) -> dict[str, Any]:
        return await asyncio.to_thread(self._call_sync, method, payload, timeout)

    async def get_updates(self, offset: int | None, timeout: int = 30) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {"timeout": timeout, "allowed_updates": ["message"]}
        if offset is not None:
            payload["offset"] = offset
        res = await self.call("getUpdates", payload, timeout=timeout + 15)
        return res.get("result", [])

    async def send_chat_action(self, chat_id: int, action: str = "typing") -> None:
        try:
            await self.call("sendChatAction", {"chat_id": chat_id, "action": action}, timeout=10)
        except Exception as exc:
            log.debug("sendChatAction failed: %s", exc)

    async def send_text(self, chat_id: int, text: str, reply_to_message_id: int | None = None) -> None:
        chunks = split_message(text)
        for i, chunk in enumerate(chunks):
            payload: dict[str, Any] = {
                "chat_id": chat_id,
                "text": chunk,
                "disable_web_page_preview": True,
            }
            if i == 0 and reply_to_message_id is not None:
                payload["reply_to_message_id"] = reply_to_message_id
            await self.call("sendMessage", payload, timeout=20)


@dataclass
class AgySession:
    chat_id: int
    cmd: list[str]
    workdir: str
    proc: asyncio.subprocess.Process | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    conversation_id: str | None = None
    turns: int = 0
    _stderr_task: asyncio.Task[None] | None = None

    @property
    def alive(self) -> bool:
        return self.proc is not None and self.proc.returncode is None

    async def start(self) -> None:
        if self.alive:
            return
        log.info("Starting agy session for chat %s: %s", self.chat_id, " ".join(self.cmd))
        self.proc = await asyncio.create_subprocess_exec(
            *self.cmd,
            cwd=self.workdir,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=10 * 1024 * 1024,  # 10 MiB line buffer for large JSON events
        )
        self.conversation_id = None
        self.turns = 0
        self._stderr_task = asyncio.create_task(self._drain_stderr())

    async def _drain_stderr(self) -> None:
        assert self.proc is not None and self.proc.stderr is not None
        try:
            while True:
                line = await self.proc.stderr.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").rstrip()
                if text:
                    log.warning("[agy chat=%s stderr] %s", self.chat_id, text)
        except asyncio.CancelledError:
            pass

    async def close(self, force: bool = False) -> None:
        if self.proc is None:
            return
        proc = self.proc
        self.proc = None
        try:
            if proc.returncode is None:
                if force:
                    proc.terminate()
                elif proc.stdin is not None:
                    proc.stdin.close()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=5)
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
        finally:
            if self._stderr_task is not None:
                self._stderr_task.cancel()
                self._stderr_task = None
            self.conversation_id = None
            self.turns = 0

    async def ask(self, prompt: str, on_tool: Any = None) -> str:
        async with self.lock:
            await self.start()
            assert self.proc is not None and self.proc.stdin is not None and self.proc.stdout is not None

            user_event = {
                "event": "user",
                "message": {"content": prompt},
            }
            payload = (json.dumps(user_event, ensure_ascii=False) + "\n").encode("utf-8")
            self.proc.stdin.write(payload)
            await self.proc.stdin.drain()

            text_deltas: list[str] = []
            tools_used: list[str] = []

            while True:
                raw_line = await self.proc.stdout.readline()
                if not raw_line:
                    code = await self.proc.wait()
                    self.proc = None
                    if text_deltas:
                        return "".join(text_deltas)
                    raise RuntimeError(f"agy process exited unexpectedly (exit code {code})")

                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue

                try:
                    evt = json.loads(line)
                except json.JSONDecodeError:
                    log.debug("Non-JSON stdout line from agy: %s", line)
                    continue

                evt_type = evt.get("event")

                if evt_type == "init":
                    init_data = evt.get("init") or evt
                    conv_id = init_data.get("conversation_id")
                    if conv_id:
                        self.conversation_id = conv_id

                elif evt_type == "step_update":
                    step = evt.get("step_update") or evt
                    step_type = step.get("step_type")
                    if step_type == "agent_response":
                        delta = step.get("text_delta")
                        if delta:
                            text_deltas.append(delta)
                    elif step_type == "tool":
                        tool_name = step.get("tool_name") or (step.get("tool_info") or {}).get("name")
                        if tool_name and (not tools_used or tools_used[-1] != tool_name):
                            tools_used.append(tool_name)
                            if on_tool is not None:
                                await on_tool(tool_name)

                elif evt_type == "result":
                    self.turns += 1
                    res = evt.get("result") or evt
                    conv_id = res.get("conversation_id")
                    if conv_id:
                        self.conversation_id = conv_id

                    status = (res.get("status") or "SUCCESS").upper()
                    if status != "SUCCESS":
                        err = res.get("error") or res.get("message") or f"status={status}"
                        raise RuntimeError(f"Antigravity returned {status}: {err}")

                    response_text = res.get("response") or "".join(text_deltas)
                    return response_text.strip() or "(completed with no text output)"


class BridgeBot:
    def __init__(self) -> None:
        token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        if not token:
            sys.exit("Error: TELEGRAM_BOT_TOKEN environment variable is required.")

        allowed_raw = os.environ.get("ALLOWED_USER_IDS", "").strip()
        if not allowed_raw:
            sys.exit("Error: ALLOWED_USER_IDS environment variable is required (comma-separated Telegram user IDs).")
        self.allowed_users = parse_allowed_ids(allowed_raw)

        self.agy_bin = os.environ.get("AGY_BIN", "agy").strip()
        self.workdir = str(Path(os.environ.get("AGY_WORKDIR", os.getcwd())).expanduser().resolve())
        self.agy_cmd = self._build_agy_cmd()
        self.show_tools = os.environ.get("SHOW_TOOL_ACTIVITY", "1") == "1"

        self.tg = TelegramAPI(token)
        self.sessions: dict[int, AgySession] = {}
        self._stop_event = asyncio.Event()

    def _build_agy_cmd(self) -> list[str]:
        cmd = [
            self.agy_bin,
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
        ]
        mode = os.environ.get("AGY_MODE", "auto").strip().lower()
        if mode in ("turbo", "always-proceed"):
            cmd.append("--dangerously-skip-permissions")
        elif mode and mode != "default":
            cmd.extend(["--mode", mode])
        model = os.environ.get("AGY_MODEL", "").strip()
        if model:
            cmd.extend(["--model", model])
        effort = os.environ.get("AGY_EFFORT", "").strip().lower()
        if effort:
            cmd.extend(["--effort", effort])
        extra = os.environ.get("AGY_EXTRA_ARGS", "").strip()
        if extra:
            cmd.extend(shlex.split(extra))
        return cmd

    def get_session(self, chat_id: int) -> AgySession:
        sess = self.sessions.get(chat_id)
        if sess is None:
            sess = AgySession(chat_id=chat_id, cmd=self.agy_cmd, workdir=self.workdir)
            self.sessions[chat_id] = sess
        return sess

    async def _typing_loop(self, chat_id: int, done: asyncio.Event) -> None:
        while not done.is_set():
            await self.tg.send_chat_action(chat_id, "typing")
            try:
                await asyncio.wait_for(done.wait(), timeout=4.0)
            except asyncio.TimeoutError:
                pass

    async def handle_message(self, msg: dict[str, Any]) -> None:
        user = msg.get("from") or {}
        user_id = user.get("id")
        chat_id = (msg.get("chat") or {}).get("id")
        msg_id = msg.get("message_id")
        text = (msg.get("text") or "").strip()

        if user_id not in self.allowed_users:
            log.warning("Ignored message from unauthorized user_id=%s chat_id=%s", user_id, chat_id)
            return

        if not chat_id or not text:
            return

        # Built-in bridge commands
        if text in ("/start", "/help"):
            await self.tg.send_text(
                chat_id,
                "Antigravity Telegram Bridge is ready.\n\n"
                "Commands:\n"
                "/new — Start a fresh conversation\n"
                "/status — Show current session info\n"
                "/stop — Force-stop the active session\n\n"
                "Send any message to chat with Antigravity.",
                reply_to_message_id=msg_id,
            )
            return

        if text == "/new":
            sess = self.get_session(chat_id)
            await sess.close(force=False)
            await self.tg.send_text(chat_id, "Started a fresh Antigravity session.", reply_to_message_id=msg_id)
            return

        if text == "/stop":
            sess = self.get_session(chat_id)
            await sess.close(force=True)
            await self.tg.send_text(chat_id, "Stopped the active Antigravity session.", reply_to_message_id=msg_id)
            return

        if text == "/status":
            sess = self.get_session(chat_id)
            status = (
                f"Session alive: {sess.alive}\n"
                f"Conversation ID: {sess.conversation_id or '(not started)'}\n"
                f"Turns: {sess.turns}\n"
                f"Workdir: {self.workdir}"
            )
            await self.tg.send_text(chat_id, status, reply_to_message_id=msg_id)
            return

        sess = self.get_session(chat_id)
        done = asyncio.Event()
        typing_task = asyncio.create_task(self._typing_loop(chat_id, done))

        async def on_tool(tool_name: str) -> None:
            if self.show_tools:
                log.info("chat=%s running tool=%s", chat_id, tool_name)

        try:
            reply = await sess.ask(text, on_tool=on_tool)
            await self.tg.send_text(chat_id, reply, reply_to_message_id=msg_id)
        except Exception as exc:
            log.exception("Failed handling message for chat %s", chat_id)
            await sess.close(force=True)
            await self.tg.send_text(
                chat_id,
                f"Error talking to Antigravity: {exc}\n\nSession reset — try sending your message again.",
                reply_to_message_id=msg_id,
            )
        finally:
            done.set()
            typing_task.cancel()

    async def run(self) -> None:
        log.info(
            "Starting Antigravity Telegram Bridge (allowed_users=%s, workdir=%s)",
            sorted(self.allowed_users),
            self.workdir,
        )
        offset: int | None = None
        pending_tasks: set[asyncio.Task[None]] = set()

        while not self._stop_event.is_set():
            try:
                updates = await self.tg.get_updates(offset=offset, timeout=30)
                for upd in updates:
                    offset = upd["update_id"] + 1
                    msg = upd.get("message")
                    if not msg:
                        continue
                    task = asyncio.create_task(self.handle_message(msg))
                    pending_tasks.add(task)
                    task.add_done_callback(pending_tasks.discard)
            except urllib.error.URLError as exc:
                log.warning("Network error polling Telegram: %s (retrying in 5s)", exc)
                await asyncio.sleep(5)
            except Exception as exc:
                log.exception("Unexpected error in polling loop: %s (retrying in 5s)", exc)
                await asyncio.sleep(5)

        for sess in list(self.sessions.values()):
            await sess.close(force=True)

    def request_stop(self) -> None:
        self._stop_event.set()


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
