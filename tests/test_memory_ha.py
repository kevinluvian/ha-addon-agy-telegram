#!/usr/bin/env python3
"""Comprehensive unit & integration tests for memory_sync.py and ha_ctl.py."""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

# Ensure agy_telegram_bridge is importable
REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "agy_telegram_bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

import ha_ctl  # noqa: E402
import memory_sync  # noqa: E402
from memory_sync import (  # noqa: E402
    CORE_HARD_LIMIT_BYTES,
    CORE_SOFT_LIMIT_BYTES,
    MemoryManager,
    SessionStateStore,
    scan_for_secrets,
)


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_AUTHOR_NAME"] = "Test User"
    env["GIT_AUTHOR_EMAIL"] = "test@local"
    env["GIT_COMMITTER_NAME"] = "Test User"
    env["GIT_COMMITTER_EMAIL"] = "test@local"
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {res.stderr or res.stdout}")
    return res


class TestSessionStateStore(unittest.TestCase):
    def test_crud_and_atomic_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "state.json"
            store = SessionStateStore(path)
            self.assertIsNone(store.get("100:0"))
            self.assertEqual(store.all_sessions(), {})
            self.assertIsNone(store.most_recent_key())

            key = SessionStateStore.session_key(100, None)
            self.assertEqual(key, "100:0")
            store.set(key, {"conversation_id": "conv-1", "model": "gemini-4-neon-low", "turns": 2})

            # Reload from disk to verify atomic persistence
            reloaded = SessionStateStore(path)
            entry = reloaded.get("100:0")
            self.assertIsNotNone(entry)
            assert entry is not None
            self.assertEqual(entry["conversation_id"], "conv-1")
            self.assertEqual(entry["model"], "gemini-4-neon-low")
            self.assertEqual(entry["turns"], 2)

            # Record turns & rolling latency averages
            reloaded.record_turn("100:0", latency_ms=1000.0)
            reloaded.record_turn("100:0", latency_ms=2000.0, effort="low")
            updated = reloaded.get("100:0")
            assert updated is not None
            self.assertEqual(updated["turns"], 4)
            self.assertEqual(updated["last_latency_ms"], 2000.0)
            self.assertEqual(updated["avg_latency_ms"], 1500.0)
            self.assertEqual(updated["effort"], "low")

            # Most recent key & max_age_sec filtering
            reloaded.set("200:42", {"conversation_id": "conv-2", "last_active_ts": time.time() - 5000})
            self.assertEqual(reloaded.most_recent_key(), "100:0")
            self.assertEqual(reloaded.most_recent_key(max_age_sec=60), "100:0")

            # Delete
            self.assertTrue(reloaded.delete("100:0"))
            self.assertFalse(reloaded.delete("100:0"))
            self.assertEqual(reloaded.most_recent_key(), "200:42")
            self.assertIsNone(reloaded.most_recent_key(max_age_sec=60))

    def test_corrupt_json_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "state.json"
            path.write_text("{corrupt json!!!", encoding="utf-8")
            store = SessionStateStore(path)
            self.assertEqual(store.all_sessions(), {})
            self.assertTrue((Path(td) / "state.json.corrupt").exists())
            store.set("1:0", {"conversation_id": "recovered"})
            self.assertEqual(SessionStateStore(path).get("1:0")["conversation_id"], "recovered")


class TestSecretScanner(unittest.TestCase):
    def test_detects_all_secret_categories_without_leaking_values(self) -> None:
        samples = [
            ("telegram_bot_token", "token is " + "123456789" + ":" + "ABCDefghIJKLmnopQRSTuvwxYZ1234567890"),
            (
                "jwt_token",
                "Bearer "
                + "eyJ"
                + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                + "eyJ"
                + "pc3MiOiJ0ZXN0MTIzNDU2Nzg5MCJ9."
                + "signature1234567890abcdef",
            ),
            ("github_pat", "ghp" + "_" + "1234567890abcdefghij1234567890abcd"),
            ("github_pat", "github_" + "pat_" + "11ABCDEFG01234567890_abcdefghijklmnopqrstuvwxyz"),
            ("aws_access_key", "AKIA" + "IOSFODNN7EXAMPLE"),
            ("openai_api_key", "sk-" + "proj-" + "abcdefghijklmnopqrstuvwxyz123456"),
            ("google_api_key", "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"),
            ("private_key_block", "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nabc"),
        ]
        for expected_label, sample in samples:
            hits = scan_for_secrets(sample)
            self.assertIn(expected_label, hits, f"Failed to detect {expected_label}")
            for h in hits:
                self.assertNotIn(sample, h)

    def test_extra_runtime_secrets_and_no_false_positives(self) -> None:
        custom_secret = "super_secret_supervisor_value_999"
        self.assertEqual(scan_for_secrets(f"leaked {custom_secret}", [custom_secret]), ["runtime_secret"])

        clean = (
            "- [2026-12-13] Prefers oat latte at 08:30.\n"
            "Entity: light.living_room_main -> on (brightness 80%)\n"
            "URL: https://example.com/docs/guide\n"
            "Time: 12:34:56 UTC\n"
        )
        self.assertEqual(scan_for_secrets(clean, [custom_secret]), [])


class TestMemoryManagerLocal(unittest.TestCase):
    def test_initialize_remember_forget_search_and_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tpl = Path(td) / "protocol_tpl.md"
            tpl.write_text("# Custom Protocol\nRule 1.\n", encoding="utf-8")
            mem_dir = Path(td) / "memory"

            mm = MemoryManager(memory_dir=mem_dir, protocol_template=tpl, extra_secrets=["my_secret_token_xyz"])
            mm.ensure_initialized()

            self.assertTrue((mem_dir / "CORE.md").exists())
            self.assertTrue((mem_dir / "AGENTS.md").exists())
            self.assertTrue((mem_dir / ".gitattributes").exists())
            self.assertTrue((mem_dir / ".agents" / "rules").is_dir())
            self.assertTrue((mem_dir / ".agents" / "skills").is_dir())
            self.assertIn("CORE.md merge=union", (mem_dir / ".gitattributes").read_text(encoding="utf-8"))
            self.assertIn("inbox/*.md merge=union", (mem_dir / ".gitattributes").read_text(encoding="utf-8"))
            self.assertEqual((mem_dir / "PROTOCOL.md").read_text(encoding="utf-8"), "# Custom Protocol\nRule 1.\n")

            # Remember normal fact
            msg = mm.remember("Prefers warm white 2700K lighting after 21:00")
            self.assertIn("Saved to core memory & inbox", msg)
            self.assertIn("2700K", (mem_dir / "CORE.md").read_text(encoding="utf-8"))

            # Duplicate check
            dup_msg = mm.remember("Prefers warm white 2700K lighting after 21:00")
            self.assertIn("Already in core memory", dup_msg)

            # Secret rejection
            fake_tg = "987654321" + ":" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789"
            sec_msg = mm.remember(f"My bot token is {fake_tg}")
            self.assertIn("Refused to save", sec_msg)
            self.assertNotIn("987654321:", (mem_dir / "CORE.md").read_text(encoding="utf-8"))

            sec_msg2 = mm.remember("Runtime secret my_secret_token_xyz")
            self.assertIn("Refused to save", sec_msg2)

            # Topic files & search
            (mem_dir / "topics" / "home.md").write_text(
                "# Home\n- Living room AC default is 24C cool.\n", encoding="utf-8"
            )
            self.assertEqual(mm.list_topics(), ["home.md"])
            hits = mm.search("24C cool")
            self.assertEqual(len(hits), 1)
            self.assertIn("topics/home.md:2:", hits[0])

            # Summary includes byte budget & topics
            summary = mm.get_summary()
            self.assertIn(f"/ {CORE_HARD_LIMIT_BYTES} B", summary)
            self.assertIn("home.md", summary)
            self.assertIn("Local-only", summary)

            # Soft budget overflow (CORE.md stays <= CORE_HARD_LIMIT_BYTES; fact goes to inbox)
            filler = "A" * (CORE_SOFT_LIMIT_BYTES - 50)
            (mem_dir / "CORE.md").write_text(f"# Core Memory\n\n## Quick Notes\n- {filler}\n", encoding="utf-8")
            overflow_msg = mm.remember("Overflow note that should go to inbox only " + "B" * 120)
            self.assertIn("near its budget", overflow_msg)
            self.assertLessEqual(len((mem_dir / "CORE.md").read_bytes()), CORE_HARD_LIMIT_BYTES)
            inbox_hits = mm.search("Overflow note")
            self.assertEqual(len(inbox_hits), 1)
            self.assertTrue(inbox_hits[0].startswith("inbox/"))

            # Forget removes matching lines across CORE, inbox, topics, preserving headings
            mm.remember("Temporary espresso preference")
            count, removed = mm.forget("24C cool")
            self.assertEqual(count, 1)
            self.assertIn("# Home", (mem_dir / "topics" / "home.md").read_text(encoding="utf-8"))
            self.assertNotIn("24C cool", (mem_dir / "topics" / "home.md").read_text(encoding="utf-8"))

            count2, _ = mm.forget("Overflow note")
            self.assertEqual(count2, 1)


class TestMemoryManagerGitSync(unittest.IsolatedAsyncioTestCase):
    async def test_bidirectional_sync_union_merge_conflict_recovery_and_secret_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare_remote = root / "remote.git"
            bare_remote.mkdir()
            _git(bare_remote, "init", "--bare", "-b", "main")

            # Seed remote with an initial commit via helper clone
            seed_dir = root / "seed"
            _git(root, "clone", str(bare_remote), str(seed_dir))
            _git(seed_dir, "checkout", "-B", "main")
            (seed_dir / ".gitattributes").write_text("CORE.md merge=union\ninbox/*.md merge=union\n", encoding="utf-8")
            (seed_dir / "CORE.md").write_text("# Core Memory\n\n## Quick Notes\n- [2026-12-01] Initial remote fact\n", encoding="utf-8")
            (seed_dir / "topics").mkdir()
            (seed_dir / "topics" / "home.md").write_text("# Home\n- AC setpoint: 25C\n", encoding="utf-8")
            _git(seed_dir, "add", "-A")
            _git(seed_dir, "commit", "-m", "init memory")
            _git(seed_dir, "push", "-u", "origin", "main")

            # Pre-existing local memory on Pi BEFORE connecting remote (must be preserved!)
            bot_dir = root / "pi_memory"
            bot_dir.mkdir()
            (bot_dir / "CORE.md").write_text(
                "# Core Memory\n\n## Quick Notes\n- [2026-12-10] Pre-existing local Pi note\n",
                encoding="utf-8",
            )

            fake_pat = "github_" + "pat_" + "11TESTFAKEVALUE000000_abcdefghijklmnopqrstuvwxyz"
            mm = MemoryManager(
                memory_dir=bot_dir,
                repo=str(bare_remote),
                token=fake_pat,
                branch="main",
                sync_interval_sec=300,
            )
            mm.ensure_initialized()

            # Verify token is NEVER written into .git/config
            git_cfg = (bot_dir / ".git" / "config").read_text(encoding="utf-8")
            self.assertNotIn(fake_pat, git_cfg)

            # Verify pre-existing local note was migrated cleanly into inbox/
            migrated_hits = mm.search("Pre-existing local Pi note")
            self.assertTrue(migrated_hits, "Pre-existing local Pi note should be preserved")

            # Sync initial migrated files to remote
            res1 = await mm.sync_now(reason="init")
            self.assertIn("Memory synced", res1)

            # --- Test 1: Concurrent additions to CORE.md (union merge -> BOTH survive, zero markers!) ---
            _git(seed_dir, "pull", "--rebase", "origin", "main")
            seed_core = (seed_dir / "CORE.md").read_text(encoding="utf-8")
            (seed_dir / "CORE.md").write_text(
                seed_core + "- [2026-12-13] Cloud session fact Alpha\n", encoding="utf-8"
            )
            _git(seed_dir, "add", "CORE.md")
            _git(seed_dir, "commit", "-m", "cloud update")
            _git(seed_dir, "push", "origin", "main")

            mm.remember("HA Bot fact Beta")
            res2 = await mm.sync_now(reason="union-test")
            self.assertIn("Memory synced", res2)

            merged_core = (bot_dir / "CORE.md").read_text(encoding="utf-8")
            self.assertIn("Cloud session fact Alpha", merged_core)
            self.assertIn("HA Bot fact Beta", merged_core)
            self.assertNotIn("<<<<<<<", merged_core)

            # --- Test 2: Hard same-line conflict on topics/home.md (no merge=union) ---
            _git(seed_dir, "pull", "--rebase", "origin", "main")
            (seed_dir / "topics" / "home.md").write_text("# Home\n- AC setpoint: 22C (cloud edit)\n", encoding="utf-8")
            _git(seed_dir, "add", "topics/home.md")
            _git(seed_dir, "commit", "-m", "cloud conflicting edit")
            _git(seed_dir, "push", "origin", "main")

            (bot_dir / "topics" / "home.md").write_text("# Home\n- AC setpoint: 24C (bot edit)\n", encoding="utf-8")
            res3 = await mm.sync_now(reason="conflict-test")
            self.assertIn("Memory synced", res3)
            self.assertIn("preserved conflict", res3)

            home_after = (bot_dir / "topics" / "home.md").read_text(encoding="utf-8")
            self.assertNotIn("<<<<<<<", home_after)
            self.assertIn("24C (bot edit)", home_after)

            conflict_files = list((bot_dir / "inbox").glob("conflict-*.md"))
            self.assertTrue(conflict_files, "Remote conflicting side must be saved to inbox/conflict-*.md")
            self.assertIn("22C (cloud edit)", conflict_files[0].read_text(encoding="utf-8"))

            # --- Test 3: Pre-push secret scan blocks push & triggers alert ---
            alerts: list[str] = []

            async def on_alert(msg: str) -> None:
                alerts.append(msg)

            mm._on_alert = on_alert
            fake_tg_tok = "123456789" + ":" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
            (bot_dir / "topics" / "oops.md").write_text(
                f"Accidental token: {fake_tg_tok}\n",
                encoding="utf-8",
            )
            blocked = await mm.sync_now(reason="secret-test")
            self.assertIn("BLOCKED", blocked)
            self.assertEqual(len(alerts), 1)
            self.assertIn("telegram_bot_token", alerts[0])

            # Confirm remote did NOT receive oops.md
            _git(seed_dir, "pull", "--rebase", "origin", "main")
            self.assertFalse((seed_dir / "topics" / "oops.md").exists())

            # Remove oops.md and test debounced schedule_push
            (bot_dir / "topics" / "oops.md").unlink()
            mm.remember("Debounced push fact 1")
            mm.schedule_push(reason="debounced", delay_sec=0.15)
            mm.remember("Debounced push fact 2")
            mm.schedule_push(reason="debounced", delay_sec=0.15)
            await asyncio.sleep(0.45)

            _git(seed_dir, "pull", "--rebase", "origin", "main")
            remote_core = (seed_dir / "CORE.md").read_text(encoding="utf-8")
            self.assertIn("Debounced push fact 1", remote_core)
            self.assertIn("Debounced push fact 2", remote_core)

            await mm.stop()
            # Ensure askpass script cleaned up
            self.assertIsNone(mm._askpass_script)

    async def test_run_dream_now_mocked_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mem_dir = Path(td) / "memory"
            mm = MemoryManager(memory_dir=mem_dir, dream_model="gemini-4-hydrogen-medium")
            mm.ensure_initialized()
            mm.remember("Likes quiet mornings")

            fake_proc = mock.AsyncMock()
            fake_proc.returncode = 0
            fake_proc.communicate.return_value = (
                json.dumps({"status": "SUCCESS", "response": "Consolidated 1 fact into CORE.md."}).encode(),
                b"",
            )

            with mock.patch.dict(
                os.environ,
                {"TELEGRAM_BOT_TOKEN": "dummy_tg_val", "MEMORY_SYNC_TOKEN": "dummy_sync_val"},
                clear=False,
            ):
                with mock.patch("asyncio.create_subprocess_exec", return_value=fake_proc) as mocked_exec:
                    summary = await mm.run_dream_now("/usr/local/bin/agy", td)
                    dream_env = mocked_exec.call_args.kwargs.get("env") or {}
                    self.assertNotIn("TELEGRAM_BOT_TOKEN", dream_env)
                    self.assertNotIn("MEMORY_SYNC_TOKEN", dream_env)

                    await mm._run_conversation_maintenance("/usr/local/bin/agy", td)
                    maint_env = mocked_exec.call_args.kwargs.get("env") or {}
                    self.assertNotIn("TELEGRAM_BOT_TOKEN", maint_env)
                    self.assertNotIn("MEMORY_SYNC_TOKEN", maint_env)

            self.assertIn("Consolidated 1 fact into CORE.md.", summary)
            self.assertIn(f"/{CORE_HARD_LIMIT_BYTES} B", summary)
            first_args = mocked_exec.call_args_list[0].args
            self.assertEqual(first_args[0], "/usr/local/bin/agy")
            self.assertIn("--model", first_args)
            self.assertIn("gemini-4-hydrogen-medium", first_args)
            self.assertIn("--output-format", first_args)
            self.assertIn("json", first_args)
            self.assertIn("--dangerously-skip-permissions", first_args)

    async def test_empty_remote_bootstrap_clean_debounce_and_bg_loops(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            empty_bare = root / "empty.git"
            empty_bare.mkdir()
            _git(empty_bare, "init", "--bare", "-b", "main")

            mem_dir = root / "memory"
            mm = MemoryManager(
                memory_dir=mem_dir,
                repo=str(empty_bare),
                branch="main",
                sync_interval_sec=300,
                dream_hour=4,
            )
            mm.ensure_initialized()
            mm.remember("First fact on brand-new empty repo")

            res = await mm.sync_now(reason="bootstrap")
            self.assertIn("Memory synced", res)

            # Verify pushed to remote main branch
            verify_clone = root / "verify"
            _git(root, "clone", str(empty_bare), str(verify_clone))
            self.assertIn("First fact on brand-new empty repo", (verify_clone / "CORE.md").read_text(encoding="utf-8"))

            # Debounced push on clean repo should NOT invoke sync_now
            with mock.patch.object(mm, "sync_now", wraps=mm.sync_now) as spy:
                mm.schedule_push(reason="noop", delay_sec=0.05)
                await asyncio.sleep(0.15)
                spy.assert_not_called()

            # Start & cleanly stop background loops
            mm.start_background_loops("/usr/local/bin/agy", str(root))
            self.assertEqual(len(mm._bg_tasks), 2)
            await mm.stop()
            self.assertEqual(len(mm._bg_tasks), 0)

    async def test_first_boot_stub_core_offloop_push_and_multicommit_secret_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            empty_bare = root / "empty2.git"
            empty_bare.mkdir()
            _git(empty_bare, "init", "--bare", "-b", "main")

            # Simulate run.sh pre-creating 1-line `# Core Memory` stub + .agents dirs before clone
            mem_dir = root / "memory"
            (mem_dir / ".agents" / "rules").mkdir(parents=True)
            (mem_dir / ".agents" / "skills").mkdir(parents=True)
            (mem_dir / "CORE.md").write_text("# Core Memory\n", encoding="utf-8")

            mm = MemoryManager(memory_dir=mem_dir, repo=str(empty_bare), branch="main")
            mm.ensure_initialized()

            # .agents/{rules,skills} must exist after clone and stub CORE.md upgraded to DEFAULT_CORE_MD
            self.assertTrue((mem_dir / ".agents" / "rules").is_dir())
            self.assertTrue((mem_dir / ".agents" / "skills").is_dir())
            core_text = (mem_dir / "CORE.md").read_text(encoding="utf-8")
            self.assertIn("## Owner & Preferences", core_text)
            self.assertIn("## Quick Notes", core_text)

            # Multi-commit initial push where commit 1 has a secret and commit 2 removes it MUST be blocked
            fake_pat = "ghp" + "_" + "1234567890abcdefghij1234567890abcd"
            secret_file = mem_dir / "topics" / "leaked.md"
            secret_file.write_text(f"token={fake_pat}\n", encoding="utf-8")
            _git(mem_dir, "add", "-A")
            _git(mem_dir, "commit", "-m", "commit 1 with secret")
            secret_file.unlink()
            _git(mem_dir, "add", "-A")
            _git(mem_dir, "commit", "-m", "commit 2 removes secret")

            blocked = await mm.sync_now(reason="initial-multicommit")
            self.assertIn("BLOCKED push", blocked)
            self.assertIn("github_pat", blocked)

            # Reset to clean repo on a second empty remote to verify off-loop asyncio.to_thread push scheduling
            clean_bare = root / "clean.git"
            clean_bare.mkdir()
            _git(clean_bare, "init", "--bare", "-b", "main")
            mem_dir2 = root / "memory2"
            mm2 = MemoryManager(memory_dir=mem_dir2, repo=str(clean_bare), branch="main", dream_hour=-1)
            mm2.ensure_initialized()
            mm2.start_background_loops("/usr/local/bin/agy", str(root))

            scheduled = asyncio.Event()
            orig_schedule = mm2.schedule_push

            def _wrapped_schedule(reason: str = "turn", delay_sec: float = 8.0) -> None:
                orig_schedule(reason=reason, delay_sec=0.05)
                scheduled.set()

            with mock.patch.object(mm2, "schedule_push", side_effect=_wrapped_schedule):
                await asyncio.to_thread(mm2.remember, "Saved from worker thread")
                await asyncio.wait_for(scheduled.wait(), timeout=2.0)

            await asyncio.sleep(0.35)
            verify = root / "verify_offloop"
            _git(root, "clone", str(clean_bare), str(verify))
            self.assertIn("Saved from worker thread", (verify / "CORE.md").read_text(encoding="utf-8"))
            await mm2.stop()


class _MockHAHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    expected_token = "test_supervisor_token_secret_123"
    connection_ids: set[int] = set()
    states_map: dict[str, dict] = {}
    last_service_call: tuple[str, dict] | None = None

    def log_message(self, format: str, *args: object) -> None:
        return  # Keep test output clean

    def _send_bytes(self, code: int, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if auth != f"Bearer {self.expected_token}":
            self._send_bytes(401, b"401: Unauthorized", "text/plain")
            return False
        return True

    def do_GET(self) -> None:  # noqa: N802
        self.connection_ids.add(id(self.connection))
        if not self._check_auth():
            return
        if self.path == "/api/":
            self._send_bytes(200, json.dumps({"message": "API running."}).encode())
        elif self.path == "/api/config":
            self._send_bytes(
                200,
                json.dumps({
                    "location_name": "Test Home",
                    "version": "2026.12.1",
                    "time_zone": "UTC",
                    "unit_system": {"temperature": "C"},
                    "state": "RUNNING",
                    "internal_ignored": "x",
                }).encode(),
            )
        elif self.path == "/api/states":
            self._send_bytes(200, json.dumps(list(self.states_map.values())).encode())
        elif self.path.startswith("/api/states/"):
            eid = self.path[len("/api/states/"):]
            if eid in self.states_map:
                self._send_bytes(200, json.dumps(self.states_map[eid]).encode())
            else:
                self._send_bytes(404, b'{"message":"Entity not found."}')
        elif self.path == "/api/services":
            self._send_bytes(
                200,
                json.dumps([
                    {
                        "domain": "light",
                        "services": {
                            "turn_on": {
                                "description": "Turn on one or more lights.",
                                "fields": {"brightness_pct": {}, "kelvin": {}},
                            }
                        },
                    }
                ]).encode(),
            )
        elif self.path == "/api/error_log":
            fake_tg = "123456789" + ":" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
            log_text = (
                "2026-12-13 ERROR line 1\n"
                f"2026-12-13 ERROR leaked {self.expected_token} and {fake_tg}\n"
                "2026-12-13 WARNING line 3\n"
            )
            self._send_bytes(200, log_text.encode(), "text/plain")
        else:
            self._send_bytes(404, b"Not Found", "text/plain")

    def do_POST(self) -> None:  # noqa: N802
        self.connection_ids.add(id(self.connection))
        if not self._check_auth():
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        payload = json.loads(raw.decode("utf-8"))

        if self.path == "/api/template":
            self._send_bytes(200, b"Living Room: light.living_main, climate.living_ac\n", "text/plain")
        elif self.path.startswith("/api/services/"):
            self.__class__.last_service_call = (self.path, payload)
            if self.path.endswith("?return_response"):
                self._send_bytes(200, json.dumps({"service_response": {"forecast": "sunny"}}).encode())
                return
            eid = payload.get("entity_id")
            if isinstance(eid, str) and eid in self.states_map:
                if "turn_on" in self.path:
                    self.states_map[eid]["state"] = "on"
                    if "brightness_pct" in payload:
                        self.states_map[eid]["attributes"]["brightness"] = round(payload["brightness_pct"] * 255 / 100)
                elif "turn_off" in self.path:
                    self.states_map[eid]["state"] = "off"
                self._send_bytes(200, json.dumps([self.states_map[eid]]).encode())
            else:
                self._send_bytes(200, b"[]")
        else:
            self._send_bytes(404, b"Not Found", "text/plain")


class TestHACtl(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHAHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}/api"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _MockHAHandler.connection_ids.clear()
        _MockHAHandler.last_service_call = None
        _MockHAHandler.states_map = {
            "light.living_main": {
                "entity_id": "light.living_main",
                "state": "off",
                "last_changed": "2026-12-13T10:00:00Z",
                "attributes": {"friendly_name": "Living Room Main", "brightness": 128},
            },
            "climate.living_ac": {
                "entity_id": "climate.living_ac",
                "state": "cool",
                "last_changed": "2026-12-13T10:00:00Z",
                "attributes": {"friendly_name": "Living AC", "temperature": 24, "current_temperature": 25.5},
            },
            "select.wall_switch_operation_mode": {
                "entity_id": "select.wall_switch_operation_mode",
                "state": "decoupled",
                "last_changed": "2026-12-13T10:00:00Z",
                "attributes": {"friendly_name": "Wall Switch Mode"},
            },
        }

    def test_all_subcommands_and_keepalive_reuse(self) -> None:
        tok = _MockHAHandler.expected_token

        code, out, err = ha_ctl.run_cli(["status"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        self.assertIn("API running", out)

        code, out, err = ha_ctl.run_cli(["config"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        cfg = json.loads(out)
        self.assertEqual(cfg["location_name"], "Test Home")
        self.assertNotIn("internal_ignored", cfg)

        code, out, err = ha_ctl.run_cli(["states", "light"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        self.assertIn("light.living_main", out)
        self.assertNotIn("climate.living_ac", out)

        code, out, err = ha_ctl.run_cli(["search", "living", "ac"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        self.assertIn("climate.living_ac", out)
        self.assertIn("target=24", out)

        code, out, err = ha_ctl.run_cli(["get", "light.living_main"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["entity_id"], "light.living_main")

        code, out, err = ha_ctl.run_cli(["areas"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        self.assertIn("Living Room:", out)

        code, out, err = ha_ctl.run_cli(["modes"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        self.assertIn("select.wall_switch_operation_mode\tdecoupled", out)

        # Call executes service POST + verifies state GET on the SAME persistent keep-alive TCP connection!
        _MockHAHandler.connection_ids.clear()
        code, out, err = ha_ctl.run_cli(
            ["call", "light", "turn_on", "light.living_main", '{"brightness_pct": 80}'],
            base_url=self.base_url,
            token=tok,
        )
        self.assertEqual(code, 0, err)
        self.assertIn("OK light.turn_on", out)
        self.assertIn("light.living_main\ton (brightness=80%)", out)
        self.assertEqual(len(_MockHAHandler.connection_ids), 1, "POST + GET verify must reuse keep-alive socket")

        # Call with --return-response
        code, out, err = ha_ctl.run_cli(
            ["call", "weather", "get_forecasts", "-", '{"type": "daily"}', "--return-response"],
            base_url=self.base_url,
            token=tok,
        )
        self.assertEqual(code, 0, err)
        self.assertIn("sunny", out)

        # Services
        code, out, err = ha_ctl.run_cli(["services", "light"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        self.assertIn("light.turn_on [brightness_pct, kelvin]", out)

        # Errors redacts tokens
        code, out, err = ha_ctl.run_cli(["errors", "5"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        self.assertNotIn(tok, out)
        self.assertNotIn("123456789:", out)
        self.assertIn("[REDACTED]", out)

    def test_error_handling_and_usage(self) -> None:
        # Missing token
        with mock.patch.dict(os.environ, {}, clear=True):
            code, _, err = ha_ctl.run_cli(["status"], base_url=self.base_url, token="")
            self.assertEqual(code, 1)
            self.assertIn("SUPERVISOR_TOKEN", err)

        # Bad auth -> HTTP 401 without echoing token
        bad_tok = "wrong_secret_token_abc123"
        code, _, err = ha_ctl.run_cli(["status"], base_url=self.base_url, token=bad_tok)
        self.assertEqual(code, 1)
        self.assertIn("401", err)
        self.assertNotIn(bad_tok, err)

        # Bad arguments
        code, _, err = ha_ctl.run_cli(["search"], base_url=self.base_url, token=_MockHAHandler.expected_token)
        self.assertEqual(code, 2)
        self.assertIn("Usage:", err)

        code, out, _ = ha_ctl.run_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("ha-ctl", out)

    def test_reconnect_on_remote_disconnected_and_multi_entity_call(self) -> None:
        tok = _MockHAHandler.expected_token
        with ha_ctl.HAClient(base_url=self.base_url, token=tok) as client:
            first = client.request("GET", "/")
            self.assertEqual(first["message"], "API running.")
            # Simulate dropped idle socket by closing underlying socket while keeping _conn reference
            assert client._conn is not None
            client._conn.close()
            # Force RemoteDisconnected on next request, then transparent reconnect succeeds
            with mock.patch.object(
                client._conn, "request", side_effect=ha_ctl.http.client.RemoteDisconnected("closed")
            ):
                second = client.request("GET", "/")
            self.assertEqual(second["message"], "API running.")

        # Multi-entity comma-separated call verifies both targets
        code, out, err = ha_ctl.run_cli(
            ["call", "homeassistant", "turn_off", "light.living_main,climate.living_ac"],
            base_url=self.base_url,
            token=tok,
        )
        self.assertEqual(code, 0, err)
        self.assertIn("light.living_main", out)
        self.assertIn("climate.living_ac", out)

        # Outer exception redacts HA_TOKEN env var too
        secret_ha_tok = "env_ha_token_secret_987654"
        with mock.patch.dict(os.environ, {"HA_TOKEN": secret_ha_tok}, clear=False):
            with mock.patch.object(ha_ctl.HAClient, "request", side_effect=RuntimeError(f"boom {secret_ha_tok}")):
                code, _, err = ha_ctl.run_cli(["status"], base_url=self.base_url)
        self.assertEqual(code, 1)
        self.assertNotIn(secret_ha_tok, err)
        self.assertIn("[REDACTED]", err)


if __name__ == "__main__":
    unittest.main()
