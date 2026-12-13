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
from datetime import datetime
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

    def test_concurrent_threads_missing_parent_legacy_chats_and_readonly_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Missing deeply nested parent dir auto-created + 10 concurrent threads writing
            nested = Path(td) / "a" / "b" / "c" / "state.json"
            store = SessionStateStore(nested)
            errors: list[Exception] = []

            def _worker(idx: int) -> None:
                try:
                    for step in range(5):
                        store.record_turn(f"{idx}:0", conversation_id=f"c-{idx}", latency_ms=100.0 + step)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)
            self.assertEqual(errors, [])
            reloaded = SessionStateStore(nested)
            self.assertEqual(len(reloaded.all_sessions()), 10)
            for i in range(10):
                self.assertEqual(reloaded.get(f"{i}:0")["turns"], 5)

            # 2. Legacy "chats" JSON key loads cleanly
            legacy_path = Path(td) / "legacy.json"
            legacy_path.write_text(
                json.dumps({"version": 1, "chats": {"42:0": {"conversation_id": "legacy-id", "turns": 3}}}),
                encoding="utf-8",
            )
            legacy_store = SessionStateStore(legacy_path)
            self.assertEqual(legacy_store.get("42:0")["conversation_id"], "legacy-id")

            # 3. Read-only filesystem OSError during save keeps in-memory state & does NOT crash
            with mock.patch("memory_sync._atomic_write_text", side_effect=OSError("Read-only file system")):
                saved = legacy_store.set("99:0", {"conversation_id": "in-mem-only"})
            self.assertEqual(saved["conversation_id"], "in-mem-only")
            self.assertEqual(legacy_store.get("99:0")["conversation_id"], "in-mem-only")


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

    def test_false_positive_corpus(self) -> None:
        corpus = "\n".join([
            "UUID: 9ec58bfd-4d67-4f5e-83a5-9d907e9c6b1f",
            "SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "Thumbnail base64: iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk",
            "Compact timestamp: 20261213:14:30:00Z",
            "HA entity: sensor.0x0011223344556677_linkquality",
            "Switch mode: select.wall_switch_operation_mode=decoupled",
            "Short numeric ratio: 123456789:short",
        ])
        self.assertEqual(scan_for_secrets(corpus), [])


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

    def test_remember_dedup_regression_html_comments_multiline_and_utf8_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mm = MemoryManager(memory_dir=Path(td) / "memory")
            mm.ensure_initialized()

            # Whitespace-only & empty rejected
            self.assertIn("Nothing to remember", mm.remember("   \n\t  "))

            # Substring-dedup regression: "I like tea" MUST NOT be skipped when "I like tea with milk" exists
            r1 = mm.remember("I like tea with milk")
            self.assertIn("Saved to core memory", r1)
            r2 = mm.remember("I like tea")
            self.assertIn("Saved to core memory", r2)
            r3 = mm.remember("I like tea")
            self.assertIn("Already in core memory", r3)

            # Multiline collapsed cleanly; HTML comment text saved & forgettable
            r4 = mm.remember("Line one\nLine two <!-- custom tag -->")
            self.assertIn("Saved to core memory", r4)
            core = mm.core_path.read_text(encoding="utf-8")
            self.assertIn("Line one Line two <!-- custom tag -->", core)
            cnt, _ = mm.forget("custom tag")
            self.assertGreaterEqual(cnt, 1)

            # Multibyte UTF-8 exact byte boundaries (2799 / 2800 / 3000 bytes)
            # Each emoji '🔥' is 4 UTF-8 bytes
            mm.core_path.write_text("# Core Memory\n\n## Quick Notes\n", encoding="utf-8")
            base_len = len(mm.core_path.read_bytes())
            # Fill so exact next bullet hits 2800 bytes
            prefix = f"- [{datetime.now().strftime('%Y-%m-%d')}] "
            target_fact_bytes = CORE_SOFT_LIMIT_BYTES - base_len - len(prefix.encode("utf-8")) - 1  # -1 for '\n'
            # Make fact using 4-byte emoji + ASCII pad to hit exact 2800 B
            emojis = "🔥" * (target_fact_bytes // 4)
            pad = "x" * (target_fact_bytes % 4)
            exact_res = mm.remember(emojis + pad)
            self.assertIn("Saved to core memory", exact_res)
            self.assertEqual(len(mm.core_path.read_bytes()), CORE_SOFT_LIMIT_BYTES)

            # Next 1-emoji fact pushes over 2800 B -> routed cleanly to inbox only, CORE stays <= 3000 B
            over_res = mm.remember("🌸 extra multibyte")
            self.assertIn("near its budget", over_res)
            self.assertLessEqual(len(mm.core_path.read_bytes()), CORE_HARD_LIMIT_BYTES)

    def test_forget_safety_metacharacters_dry_run_tables_prose_and_archive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mm = MemoryManager(memory_dir=Path(td) / "memory")
            mm.ensure_initialized()

            mm.remember("Pattern [a-z] and (test) with * wildcard")
            (mm.topics_dir / "home.md").write_text(
                "# Home Devices\n"
                "Prose note mentioning living room light should never be deleted.\n\n"
                "| Room | Entity |\n"
                "| --- | --- |\n"
                "| Living | light.living_main |\n"
                "- [2026-12-10] Living bulb flickers at 10%\n",
                encoding="utf-8",
            )
            (mm.archive_dir / "2026-11.md").write_text(
                "# Archive 2026-11\n- [2026-11-05] Old living bulb note\n",
                encoding="utf-8",
            )

            # 1. Regex metacharacters treated literally without crashing
            for literal in ("[a-z]", "(test)", "*"):
                cnt, preview = mm.forget(literal, dry_run=True)
                self.assertGreaterEqual(cnt, 1, f"Failed literal preview for {literal}")
                self.assertTrue(any(literal in line for line in preview))
            # Dry-run MUST NOT modify files!
            self.assertIn("[a-z]", mm.core_path.read_text(encoding="utf-8"))

            # 2. Short keyword (<3 chars) refused on real forget() unless force=True, but dry_run previews
            cnt_short_real, _ = mm.forget("li")
            self.assertEqual(cnt_short_real, 0)
            cnt_short_preview, _ = mm.forget("li", dry_run=True)
            self.assertGreater(cnt_short_preview, 0)

            # 3. Topics table rows, separator rows, headings & prose are PROTECTED while bullets + archive are removed
            cnt_living, removed = mm.forget("living")
            self.assertEqual(cnt_living, 2)  # 1 bullet in topics/home.md + 1 bullet in archive/2026-11.md
            home_txt = (mm.topics_dir / "home.md").read_text(encoding="utf-8")
            self.assertIn("# Home Devices", home_txt)
            self.assertIn("Prose note mentioning living room light", home_txt)
            self.assertIn("| Living | light.living_main |", home_txt)
            self.assertIn("| --- | --- |", home_txt)
            self.assertNotIn("Living bulb flickers", home_txt)
            self.assertNotIn("Old living bulb note", (mm.archive_dir / "2026-11.md").read_text(encoding="utf-8"))

            # 4. Literal metacharacter real removal works
            cnt_meta, _ = mm.forget("[a-z]")
            self.assertGreaterEqual(cnt_meta, 1)
            self.assertNotIn("[a-z]", mm.core_path.read_text(encoding="utf-8"))

    def test_normalize_repo_url_strips_embedded_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            embedded_pw = "secret_inline_pw_999"
            synthetic_url = "https://" + "botuser" + ":" + embedded_pw + "@" + "github.com/example/private-mem.git"
            mm = MemoryManager(
                memory_dir=Path(td) / "mem",
                repo=synthetic_url,
            )
            self.assertEqual(mm.repo_url, "https://github.com/example/private-mem.git")
            self.assertNotIn(embedded_pw, mm.repo_url)
            self.assertNotIn(embedded_pw, mm.repo)
            self.assertNotIn(embedded_pw, mm.get_summary())
            self.assertIn(embedded_pw, mm._extra_secrets)

            # Username-only PAT URL syntax (https://<PAT>@github.com/u/r.git)
            inline_pat = "ghp" + "_" + "1234567890abcdefghij1234567890abcd"
            pat_only_url = "https://" + inline_pat + "@" + "github.com/example/private-mem.git"
            mm2 = MemoryManager(
                memory_dir=Path(td) / "mem2",
                repo=pat_only_url,
            )
            self.assertEqual(mm2.repo_url, "https://github.com/example/private-mem.git")
            self.assertEqual(mm2.repo, "https://github.com/example/private-mem.git")
            self.assertNotIn(inline_pat, mm2.repo)
            self.assertNotIn(inline_pat, mm2.get_summary())
            self.assertIn(inline_pat, mm2._extra_secrets)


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

    async def test_stale_index_lock_interrupted_rebase_and_conflict_marker_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "remote.git"
            bare.mkdir()
            _git(bare, "init", "--bare", "-b", "main")

            mm = MemoryManager(memory_dir=root / "mem", repo=str(bare), branch="main")
            mm.ensure_initialized()
            mm.remember("Base fact")
            self.assertIn("Memory synced", await mm.sync_now(reason="init"))

            # 1. Stale .git/index.lock (>60s) is automatically cleaned and sync succeeds
            lock_file = mm.memory_dir / ".git" / "index.lock"
            lock_file.write_text("stale", encoding="utf-8")
            old_ts = time.time() - 120.0
            os.utime(lock_file, (old_ts, old_ts))
            mm.remember("After stale lock recovery")
            res_stale = await mm.sync_now(reason="stale-lock")
            self.assertIn("Memory synced", res_stale)
            self.assertFalse(lock_file.exists())

            # 2. Fresh .git/index.lock (<60s) is NOT prematurely removed
            lock_file.write_text("active", encoding="utf-8")
            mm._recover_interrupted_git_state()
            self.assertTrue(lock_file.exists())
            lock_file.unlink()

            # 3. Real interrupted rebase (.git/rebase-merge) is aborted & recovered cleanly
            peer = root / "peer"
            _git(root, "clone", str(bare), str(peer))
            (peer / "topics").mkdir(exist_ok=True)
            (peer / "topics" / "note.md").write_text("# Note\n- Value: remote-1\n", encoding="utf-8")
            _git(peer, "add", "-A")
            _git(peer, "commit", "-m", "peer adds note")
            _git(peer, "push", "origin", "main")

            # Sync note down first, then diverge on the same line
            await mm.sync_now(reason="get-note")
            (peer / "topics" / "note.md").write_text("# Note\n- Value: remote-2\n", encoding="utf-8")
            _git(peer, "add", "-A")
            _git(peer, "commit", "-m", "peer edits note")
            _git(peer, "push", "origin", "main")

            (mm.memory_dir / "topics" / "note.md").write_text("# Note\n- Value: local-2\n", encoding="utf-8")
            _git(mm.memory_dir, "add", "-A")
            _git(mm.memory_dir, "commit", "-m", "local edits note")
            _git(mm.memory_dir, "fetch", "origin", "main")
            # Intentionally start a failing rebase and leave it interrupted!
            bad_rebase = subprocess.run(
                ["git", "rebase", "origin/main"],
                cwd=str(mm.memory_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_rebase.returncode, 0)
            self.assertTrue((mm.memory_dir / ".git" / "rebase-merge").exists())

            # Next sync_now recovers from interrupted rebase, merges safely, zero conflict markers anywhere!
            res_rec = await mm.sync_now(reason="recover-rebase")
            self.assertIn("Memory synced", res_rec)
            self.assertFalse((mm.memory_dir / ".git" / "rebase-merge").exists())
            for md_file in mm.memory_dir.rglob("*.md"):
                if ".git" in md_file.parts:
                    continue
                self.assertNotIn("<<<<<<<", md_file.read_text(encoding="utf-8"), f"Conflict marker in {md_file}")

            # 4. Raw conflict markers left in a dirty file must NEVER be committed/pushed
            (mm.memory_dir / "topics" / "broken.md").write_text(
                "<<<<<<< HEAD\nlocal\n=======\nremote\n>>>>>>> origin/main\n", encoding="utf-8"
            )
            blocked = await mm.sync_now(reason="marker-guard")
            self.assertIn("BLOCKED sync: unresolved conflict markers", blocked)
            await mm.stop()

    async def test_modify_delete_conflict_preserves_remote_content(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "remote.git"
            bare.mkdir()
            _git(bare, "init", "--bare", "-b", "main")

            mm = MemoryManager(memory_dir=root / "mem", repo=str(bare), branch="main")
            mm.ensure_initialized()
            (mm.topics_dir / "ephemeral.md").write_text("# Ephemeral\n- Old entry\n", encoding="utf-8")
            await mm.sync_now(reason="seed")

            # Peer modifies topics/ephemeral.md and pushes
            peer = root / "peer"
            _git(root, "clone", str(bare), str(peer))
            (peer / "topics" / "ephemeral.md").write_text(
                "# Ephemeral\n- Important remote update\n", encoding="utf-8"
            )
            _git(peer, "add", "-A")
            _git(peer, "commit", "-m", "peer updates ephemeral")
            _git(peer, "push", "origin", "main")

            # Local deletes topics/ephemeral.md
            (mm.topics_dir / "ephemeral.md").unlink()
            res = await mm.sync_now(reason="mod-del")
            self.assertIn("Memory synced", res)
            self.assertFalse((mm.topics_dir / "ephemeral.md").exists())

            backups = list(mm.inbox_dir.glob("conflict-*ephemeral*.md"))
            self.assertTrue(backups, "Remote modified version must be saved in inbox/conflict-*.md")
            self.assertIn("Important remote update", backups[0].read_text(encoding="utf-8"))
            await mm.stop()

    async def test_offline_failure_backoff_recovery_and_alert_dedupe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "remote.git"
            bare_offline = root / "remote_offline.git"
            bare.mkdir()
            _git(bare, "init", "--bare", "-b", "main")

            alerts: list[str] = []

            async def on_alert(msg: str) -> None:
                alerts.append(msg)

            mm = MemoryManager(memory_dir=root / "mem", repo=str(bare), branch="main")
            mm._on_alert = on_alert
            mm.ensure_initialized()
            mm.remember("Initial online fact")
            self.assertIn("Memory synced", await mm.sync_now(reason="init"))

            # Simulate offline remote (rename remote away)
            os.replace(bare, bare_offline)
            mm.remember("Offline fact queued locally")
            fail_res = await mm.sync_now(reason="offline")
            self.assertIn("failed", fail_res.lower())
            self.assertEqual(mm._consecutive_sync_failures, 1)
            self.assertGreater(mm._next_retry_ts, time.time())

            # Bring remote back online -> next sync pushes cleanly and clears failure backoff
            os.replace(bare_offline, bare)
            ok_res = await mm.sync_now(reason="recovered")
            self.assertIn("Memory synced", ok_res)
            self.assertEqual(mm._consecutive_sync_failures, 0)
            self.assertEqual(mm._next_retry_ts, 0.0)

            # Secret-block alert deduplication: 3 consecutive blocked syncs -> ONLY 1 alert!
            fake_tok = "123456789" + ":" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
            oops = mm.topics_dir / "bad_secret.md"
            oops.write_text(f"leaked {fake_tok}\n", encoding="utf-8")
            for _ in range(3):
                r = await mm.sync_now(reason="periodic")
                self.assertIn("BLOCKED", r)
            self.assertEqual(len(alerts), 1, "Identical secret block must alert only once until resolved")
            self.assertIn("/forget", alerts[0])

            # Resolve secret -> clean sync resets dedupe -> new secret alerts again!
            oops.unlink()
            self.assertIn("already up to date", (await mm.sync_now(reason="clean")).lower())

            oops2 = mm.topics_dir / "bad_secret_2.md"
            oops2.write_text(f"leaked again {fake_tok}\n", encoding="utf-8")
            self.assertIn("BLOCKED", await mm.sync_now(reason="second-incident"))
            self.assertEqual(len(alerts), 2)
            await mm.stop()

    async def test_clone_crash_safety_restores_original_memory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "remote.git"
            bare.mkdir()
            _git(bare, "init", "--bare", "-b", "main")

            mem_dir = root / "mem"
            mem_dir.mkdir()
            (mem_dir / "CORE.md").write_text("# Core Memory\n- Precious local note\n", encoding="utf-8")

            mm = MemoryManager(memory_dir=mem_dir, repo=str(bare), branch="main")
            with mock.patch("memory_sync.shutil.move", side_effect=OSError("simulated disk error")):
                with self.assertRaises(OSError):
                    mm._attach_or_clone_remote()

            # Original memory_dir & CORE.md must be completely intact!
            self.assertTrue((mem_dir / "CORE.md").exists())
            self.assertIn("Precious local note", (mem_dir / "CORE.md").read_text(encoding="utf-8"))
            await mm.stop()

    async def test_dream_lifecycle_busy_empty_failure_mode_timeout_and_sync_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mem_dir = root / "mem"
            now_hour = datetime.now().hour
            mm = MemoryManager(
                memory_dir=mem_dir,
                dream_hour=now_hour,
                dream_model="gemini-4-hydrogen-medium",
                agy_mode="auto",
            )
            mm.ensure_initialized()

            # 1. Skipped when busy
            mm._is_busy = lambda: True
            mm.remember("Pending fact")
            with mock.patch.object(mm, "run_dream_now", new_callable=mock.AsyncMock) as mock_dream:
                await mm._maybe_run_scheduled_maintenance("/usr/local/bin/agy", str(root))
                mock_dream.assert_not_called()

            # 2. Skipped when inbox is empty & CORE under cap (marks today so won't re-run)
            mm._is_busy = lambda: False
            mm.forget("Pending fact")
            with mock.patch.object(mm, "run_dream_now", new_callable=mock.AsyncMock) as mock_dream:
                await mm._maybe_run_scheduled_maintenance("/usr/local/bin/agy", str(root))
                mock_dream.assert_not_called()
            self.assertEqual(mm._last_dream_date, datetime.now().strftime("%Y-%m-%d"))

            # 3. Failed dream still marks attempt date so second check in same hour won't hammer CPU
            mm._last_dream_date = ""
            mm.remember("Another pending fact")
            fail_proc = mock.AsyncMock()
            fail_proc.returncode = 1
            fail_proc.communicate.return_value = (b"", b"model quota error")
            with mock.patch("asyncio.create_subprocess_exec", return_value=fail_proc) as mocked_exec:
                await mm._maybe_run_scheduled_maintenance("/usr/local/bin/agy", str(root))
                # agy_mode="auto" must pass --mode auto, NOT --dangerously-skip-permissions
                cmd_args = mocked_exec.call_args.args
                self.assertIn("--mode", cmd_args)
                self.assertIn("auto", cmd_args)
                self.assertNotIn("--dangerously-skip-permissions", cmd_args)
                # Second call in the same day must NOT re-attempt
                await mm._maybe_run_scheduled_maintenance("/usr/local/bin/agy", str(root))
                self.assertEqual(mocked_exec.call_count, 1)

            # 4. Timeout kills subprocess cleanly and resets _dreaming=False
            timeout_proc = mock.AsyncMock()
            timeout_proc.communicate = mock.AsyncMock(side_effect=asyncio.TimeoutError())
            timeout_proc.kill = mock.Mock()
            timeout_proc.wait = mock.AsyncMock(return_value=-9)
            with mock.patch("asyncio.create_subprocess_exec", return_value=timeout_proc):
                res = await mm.run_dream_now("/usr/local/bin/agy", str(root), timeout_sec=1)
            self.assertIn("timed out", res)
            timeout_proc.kill.assert_called_once()
            timeout_proc.wait.assert_awaited_once()
            self.assertFalse(mm._dreaming)

            # 5. Debounced schedule_push skips while _dreaming is True
            bare = root / "dream_sync.git"
            bare.mkdir()
            _git(bare, "init", "--bare", "-b", "main")
            mm_sync = MemoryManager(memory_dir=root / "mem_sync", repo=str(bare), branch="main")
            mm_sync.ensure_initialized()
            mm_sync.remember("Fact during dream")
            mm_sync._dreaming = True
            with mock.patch.object(mm_sync, "sync_now", new_callable=mock.AsyncMock) as spy:
                mm_sync.schedule_push(reason="during-dream", delay_sec=0.05)
                await asyncio.sleep(0.15)
                spy.assert_not_called()
            mm_sync._dreaming = False
            await mm_sync.stop()

    async def test_offloop_memory_ops_do_not_block_event_loop_while_git_lock_held(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mm = MemoryManager(memory_dir=Path(td) / "mem")
            mm.ensure_initialized()

            lock_acquired = threading.Event()
            release_lock = threading.Event()

            def _hold_git_lock() -> None:
                with mm._git_lock:
                    lock_acquired.set()
                    release_lock.wait(timeout=2.0)

            holder = threading.Thread(target=_hold_git_lock, daemon=True)
            holder.start()
            self.assertTrue(lock_acquired.wait(timeout=1.0))

            max_lag_ms = 0.0
            stop_probe = asyncio.Event()

            async def _lag_probe() -> None:
                nonlocal max_lag_ms
                interval = 0.02
                while not stop_probe.is_set():
                    t0 = time.monotonic()
                    await asyncio.sleep(interval)
                    lag = (time.monotonic() - t0 - interval) * 1000.0
                    if lag > max_lag_ms:
                        max_lag_ms = lag

            probe_task = asyncio.create_task(_lag_probe())
            remember_task = asyncio.create_task(asyncio.to_thread(mm.remember, "Non-blocking fact"))
            await asyncio.sleep(0.25)
            release_lock.set()
            res = await remember_task
            stop_probe.set()
            await probe_task
            holder.join(timeout=1.0)

            self.assertIn("Saved to core memory", res)
            self.assertLess(max_lag_ms, 100.0, f"Event loop blocked for {max_lag_ms:.1f}ms while _git_lock held!")


class _MockHAHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    expected_token = "test_supervisor_token_secret_123"
    connection_ids: set[int] = set()
    states_map: dict[str, dict] = {}
    last_service_call: tuple[str, dict] | None = None
    request_log: list[tuple[str, str]] = []
    override_status: int | None = None
    override_body: bytes | None = None
    empty_service_response: bool = False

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
        self.request_log.append(("GET", self.path))
        if self.override_status is not None:
            self._send_bytes(self.override_status, self.override_body or b"error", "text/html")
            return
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
        self.request_log.append(("POST", self.path))
        if self.override_status is not None:
            self._send_bytes(self.override_status, self.override_body or b"error", "text/html")
            return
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
                if self.empty_service_response:
                    self._send_bytes(200, b"[]")
                else:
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
        _MockHAHandler.request_log.clear()
        _MockHAHandler.last_service_call = None
        _MockHAHandler.override_status = None
        _MockHAHandler.override_body = None
        _MockHAHandler.empty_service_response = False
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
            # Force RemoteDisconnected on GET -> transparent single reconnect succeeds
            with mock.patch.object(
                client._conn, "request", side_effect=ha_ctl.http.client.RemoteDisconnected("closed")
            ):
                second = client.request("GET", "/")
            self.assertEqual(second["message"], "API running.")

        # Multi-entity comma-separated call verifies both targets
        code, out, err = ha_ctl.run_cli(
            ["call", "homeassistant", "turn_off", "light.living_main,climate.living_ac", "--no-wait"],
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

    def test_post_never_retried_and_restart_no_verify(self) -> None:
        tok = _MockHAHandler.expected_token
        # POST must NEVER be retried on RemoteDisconnected (prevents duplicate toggle/lock/restart!)
        with ha_ctl.HAClient(base_url=self.base_url, token=tok) as client:
            client._connect()
            assert client._conn is not None
            post_calls = 0

            def _boom(*_args: object, **_kwargs: object) -> None:
                nonlocal post_calls
                post_calls += 1
                raise ha_ctl.http.client.RemoteDisconnected("dropped mid-POST")

            with mock.patch.object(client._conn, "request", side_effect=_boom):
                with self.assertRaises(RuntimeError):
                    client.request("POST", "/services/light/toggle", {"entity_id": "light.living_main"})
            self.assertEqual(post_calls, 1, "Non-idempotent POST must never be retried!")

        # homeassistant.restart -: exactly 1 POST, 0 GET verifies
        _MockHAHandler.request_log.clear()
        code, out, err = ha_ctl.run_cli(
            ["call", "homeassistant", "restart", "-"],
            base_url=self.base_url,
            token=tok,
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "OK homeassistant.restart")
        self.assertEqual(_MockHAHandler.request_log, [("POST", "/api/services/homeassistant/restart")])

        # --no-verify skips GET verification
        _MockHAHandler.request_log.clear()
        code, out, err = ha_ctl.run_cli(
            ["call", "light", "turn_on", "light.living_main", "--no-verify"],
            base_url=self.base_url,
            token=tok,
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "OK light.turn_on")
        self.assertEqual(_MockHAHandler.request_log, [("POST", "/api/services/light/turn_on")])

    def test_settle_wait_async_zigbee_and_explicit_wait_flags(self) -> None:
        tok = _MockHAHandler.expected_token
        # Async Zigbee/Wi-Fi device: POST returns [] -> default call sleeps 0.35s then reads back fresh state
        _MockHAHandler.empty_service_response = True
        with mock.patch("ha_ctl.time.sleep") as mock_sleep:
            code, out, err = ha_ctl.run_cli(
                ["call", "light", "turn_on", "light.living_main"],
                base_url=self.base_url,
                token=tok,
            )
            self.assertEqual(code, 0, err)
            self.assertIn("light.living_main\ton", out)
            mock_sleep.assert_called_once_with(ha_ctl.DEFAULT_CALL_WAIT_SEC)

        # --no-wait skips sleep even when service_resp is empty
        with mock.patch("ha_ctl.time.sleep") as mock_sleep:
            code, out, err = ha_ctl.run_cli(
                ["call", "light", "turn_off", "light.living_main", "--no-wait"],
                base_url=self.base_url,
                token=tok,
            )
            self.assertEqual(code, 0, err)
            self.assertIn("light.living_main\toff", out)
            mock_sleep.assert_not_called()

        # --wait 0 skips sleep
        with mock.patch("ha_ctl.time.sleep") as mock_sleep:
            code, _, err = ha_ctl.run_cli(
                ["call", "light", "turn_on", "light.living_main", "--wait", "0"],
                base_url=self.base_url,
                token=tok,
            )
            self.assertEqual(code, 0, err)
            mock_sleep.assert_not_called()

        # Explicit --wait 0.15 sleeps even when service_resp already includes the entity
        _MockHAHandler.empty_service_response = False
        with mock.patch("ha_ctl.time.sleep") as mock_sleep:
            code, _, err = ha_ctl.run_cli(
                ["call", "light", "turn_on", "light.living_main", "--wait=0.15"],
                base_url=self.base_url,
                token=tok,
            )
            self.assertEqual(code, 0, err)
            mock_sleep.assert_called_once_with(0.15)

    def test_camera_attribute_redaction_and_states_cap(self) -> None:
        tok = _MockHAHandler.expected_token
        _MockHAHandler.states_map["camera.front_door"] = {
            "entity_id": "camera.front_door",
            "state": "streaming",
            "last_changed": "2026-12-13T10:00:00Z",
            "attributes": {
                "friendly_name": "Front Door Camera",
                "access_token": "cam_secret_access_tok_9999",
                "entity_picture": "/api/camera_proxy/camera.front_door?token=pic_secret_8888&width=640",
                "stream_password": "cam_password_7777",
                "nested": {"api_key": "nested_key_6666"},
            },
        }
        code, out, err = ha_ctl.run_cli(["get", "camera.front_door"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        self.assertNotIn("cam_secret_access_tok_9999", out)
        self.assertNotIn("pic_secret_8888", out)
        self.assertNotIn("cam_password_7777", out)
        self.assertNotIn("nested_key_6666", out)
        parsed = json.loads(out)
        self.assertEqual(parsed["attributes"]["access_token"], "[REDACTED]")
        self.assertIn("token=[REDACTED]", parsed["attributes"]["entity_picture"])
        self.assertEqual(parsed["attributes"]["stream_password"], "[REDACTED]")
        self.assertEqual(parsed["attributes"]["nested"]["api_key"], "[REDACTED]")

        # States cap at 300 by default, customizable via --limit
        for idx in range(320):
            eid = f"sensor.bulk_{idx:03d}"
            _MockHAHandler.states_map[eid] = {
                "entity_id": eid,
                "state": str(idx),
                "attributes": {"friendly_name": f"Bulk {idx}"},
            }
        code, out, err = ha_ctl.run_cli(["states"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 301)  # 300 entities + truncation notice
        self.assertIn("showing 300 of", lines[-1])

        code, out5, err = ha_ctl.run_cli(["states", "sensor", "--limit", "5"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        self.assertEqual(len(out5.strip().splitlines()), 6)

        code, out_all, err = ha_ctl.run_cli(["states", "sensor", "--limit=0"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 0, err)
        self.assertEqual(len(out_all.strip().splitlines()), 320)

    def test_502_503_non_json_200_bad_json_domain_dash_and_errors_args(self) -> None:
        tok = _MockHAHandler.expected_token

        # 502 / 503 during HA Core restart -> friendly message
        for bad_code in (502, 503):
            _MockHAHandler.override_status = bad_code
            _MockHAHandler.override_body = b"<html>502 Bad Gateway</html>"
            code, _, err = ha_ctl.run_cli(["status"], base_url=self.base_url, token=tok)
            self.assertEqual(code, 1)
            self.assertIn("restarting", err.lower())

        # HTTP 200 with non-JSON body
        _MockHAHandler.override_status = 200
        _MockHAHandler.override_body = b"<html>Unexpected HTML</html>"
        code, _, err = ha_ctl.run_cli(["status"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 1)
        self.assertIn("non-JSON", err)

        _MockHAHandler.override_status = None
        _MockHAHandler.override_body = None

        # Bad JSON extra & non-object JSON extra
        code, _, err = ha_ctl.run_cli(["call", "light", "turn_on", "light.living_main", "{bad"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 1)
        self.assertIn("Invalid json_extra", err)

        code, _, err = ha_ctl.run_cli(["call", "light", "turn_on", "light.living_main", "[1,2]"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 1)
        self.assertIn("JSON object", err)

        # Domain-wide '-' with entity_id list inside json_extra
        code, out, err = ha_ctl.run_cli(
            ["call", "light", "turn_on", "-", '{"entity_id": ["light.living_main"]}', "--no-wait"],
            base_url=self.base_url,
            token=tok,
        )
        self.assertEqual(code, 0, err)
        self.assertIn("light.living_main", out)

        # Non-integer `errors abc` & invalid `--wait nope` -> exit 2
        code, _, err = ha_ctl.run_cli(["errors", "abc"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 2)
        self.assertIn("Usage:", err)

        code, _, err = ha_ctl.run_cli(["call", "light", "turn_on", "light.living_main", "--wait", "nope"], base_url=self.base_url, token=tok)
        self.assertEqual(code, 2)
        self.assertIn("--wait", err)


if __name__ == "__main__":
    unittest.main()
