#!/usr/bin/env python3
"""End-to-end packaging, config.yaml, Dockerfile, run.sh, ttyd index, and privacy tests.

Stdlib-only Python 3.11+ unittest suite — zero external dependencies.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
ADDON_DIR = REPO_ROOT / "agy_telegram_bridge"
CONFIG_YAML = ADDON_DIR / "config.yaml"
RUN_SH = ADDON_DIR / "run.sh"
DOCKERFILE = ADDON_DIR / "Dockerfile"
HA_SKILL = ADDON_DIR / "home_assistant_skill.md"
MEDIA_SKILL = ADDON_DIR / "media_skill.md"
MEMORY_PROTOCOL = ADDON_DIR / "memory_protocol.md"
BUTLER_MD = ADDON_DIR / "personas" / "butler.md"
NEUTRAL_MD = ADDON_DIR / "personas" / "neutral.md"
BUILD_TTYD_PY = ADDON_DIR / "build_ttyd_index.py"
README_MD = REPO_ROOT / "README.md"


def parse_simple_config_yaml(text: str) -> dict[str, Any]:
    """Minimal stdlib YAML parser tailored to HA add-on config.yaml structure."""
    root: dict[str, Any] = {}
    current_section: str | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if "\t" in raw:
            raise AssertionError(f"Tab indentation found on line {lineno}")
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()

        if indent == 0:
            if ":" not in stripped:
                raise AssertionError(f"Missing ':' on line {lineno}: {raw!r}")
            key, val = stripped.split(":", 1)
            key = key.strip()
            val = val.strip()
            if val == "":
                root[key] = {}
                current_section = key
            else:
                root[key] = _parse_scalar(val)
                current_section = None
        elif indent == 2:
            if current_section is None:
                raise AssertionError(f"Unexpected indent on line {lineno}: {raw!r}")
            if stripped.startswith("- "):
                if isinstance(root[current_section], dict) and not root[current_section]:
                    root[current_section] = []
                assert isinstance(root[current_section], list)
                root[current_section].append(_parse_scalar(stripped[2:].strip()))
            else:
                if ":" not in stripped:
                    raise AssertionError(f"Missing ':' on line {lineno}: {raw!r}")
                key, val = stripped.split(":", 1)
                assert isinstance(root[current_section], dict)
                root[current_section][key.strip()] = _parse_scalar(val.strip())
        else:
            raise AssertionError(f"Unexpected indent {indent} on line {lineno}: {raw!r}")
    return root


def _parse_scalar(val: str) -> Any:
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith('"') and val.endswith('"'):
        return json.loads(val)
    if val.startswith("'") and val.endswith("'"):
        return val[1:-1]
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def load_build_ttyd_module():
    spec = importlib.util.spec_from_file_location("build_ttyd_index", BUILD_TTYD_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestConfigYamlAndParity(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg_text = CONFIG_YAML.read_text(encoding="utf-8")
        self.cfg = parse_simple_config_yaml(self.cfg_text)
        self.run_text = RUN_SH.read_text(encoding="utf-8")

    def test_config_yaml_metadata_and_shutdown_timeout(self) -> None:
        self.assertEqual(self.cfg["version"], "2.3.1")
        self.assertEqual(self.cfg["slug"], "agy_telegram_bridge")
        self.assertEqual(self.cfg["arch"], ["aarch64", "amd64"])
        self.assertTrue(self.cfg["homeassistant_api"])
        self.assertTrue(self.cfg["ingress"])
        self.assertEqual(self.cfg["ingress_port"], 8099)
        # Audit P1 #9: give Supervisor >= 30s for clean shutdown before SIGKILL
        self.assertGreaterEqual(self.cfg.get("timeout", 0), 30)

    def test_options_and_schema_1_to_1_and_valid_ha_primitives(self) -> None:
        options = self.cfg["options"]
        schema = self.cfg["schema"]
        self.assertEqual(set(options.keys()), set(schema.keys()))
        self.assertGreaterEqual(len(options), 44)

        for key, spec in schema.items():
            default = options[key]
            self.assertIsInstance(spec, str, f"Schema for {key} must be string")
            if spec in ("str", "str?", "password", "password?"):
                self.assertIsInstance(default, str, f"{key} default must be str")
            elif spec == "bool":
                self.assertIsInstance(default, bool, f"{key} default must be bool")
            elif spec.startswith("list(") and (spec.endswith(")") or spec.endswith(")?")):
                inner = spec[:-1] if spec.endswith("?") else spec
                choices = inner[5:-1].split("|")
                self.assertIn(default, choices, f"{key}={default!r} not in {choices}")
            elif re.fullmatch(r"int\(-?\d+,-?\d+\)", spec):
                lo, hi = (int(x) for x in spec[4:-1].split(","))
                self.assertIsInstance(default, int)
                self.assertNotIsInstance(default, bool)
                self.assertTrue(lo <= default <= hi, f"{key}={default} outside [{lo},{hi}]")
            else:
                self.fail(f"Unsupported HA Supervisor schema primitive for {key}: {spec!r}")

    def test_backward_compatibility_v1_0_4_and_v2_0_0_options(self) -> None:
        options = self.cfg["options"]
        schema = self.cfg["schema"]

        v1_0_4_keys = {
            "telegram_bot_token",
            "allowed_user_ids",
            "agy_mode",
            "agy_model",
            "agy_effort",
            "enable_ha_skill",
            "log_level",
        }
        v2_0_0_keys = v1_0_4_keys | {
            "persona_style",
            "owner_name",
            "streaming_mode",
            "rich_messages",
            "show_tool_activity",
            "group_mode",
            "allowed_group_ids",
            "group_processing_reaction",
            "group_done_reaction",
            "enable_private_topics",
            "enable_guest_mode",
            "enable_inline_mode",
            "enable_business_mode",
            "allow_bot_to_bot",
            "allowed_bot_ids",
            "auto_configure_bot_settings",
            "prewarm_sessions",
            "max_live_sessions",
            "session_idle_timeout_min",
            "memory_sync_repo",
            "memory_sync_token",
            "memory_sync_branch",
            "memory_sync_interval_sec",
            "memory_dream_hour",
            "memory_dream_model",
        }
        self.assertTrue(v1_0_4_keys.issubset(options.keys()))
        self.assertTrue(v2_0_0_keys.issubset(options.keys()))
        self.assertIn("turn_timeout_sec", options)
        self.assertIn("group_wake_words", options)
        self.assertIn("group_wake_word_max_typos", options)
        self.assertIn("wake_word", schema["group_mode"])
        for vk in (
            "ha_external_url",
            "bws_access_token",
            "bws_project_id",
            "bws_server_url",
            "chromium_cdp_url",
            "chromium_addon_slug",
            "voice_stt_backend",
            "voice_stt_engine",
            "voice_stt_language",
            "voice_stt_wyoming_host",
        ):
            self.assertIn(vk, options)
            self.assertIn(vk, schema)
        self.assertEqual(options["voice_stt_backend"], "auto")
        for stt_mode in ("auto", "ha_stt", "wyoming", "off"):
            self.assertIn(stt_mode, schema["voice_stt_backend"])
        # Ensure existing v1.0.4 agy_mode choices remain valid
        for mode in ("auto", "turbo", "accept-edits", "plan", "default"):
            self.assertIn(mode, schema["agy_mode"])

    def test_config_options_match_run_sh_read_opt_1_to_1(self) -> None:
        options = set(self.cfg["options"].keys())
        read_opt_keys = set(re.findall(r"read_opt\s+([a-z0-9_]+)\s+", self.run_text))
        self.assertEqual(
            options,
            read_opt_keys,
            f"config.yaml vs run.sh read_opt mismatch: only_cfg={options - read_opt_keys}, only_run={read_opt_keys - options}",
        )

    def test_run_sh_exports_are_wired_to_python_runtime(self) -> None:
        exported = set(re.findall(r"^export\s+([A-Z0-9_]+)=", self.run_text, re.MULTILINE))
        system_vars = {"HOME", "PATH", "AGY_CLI_DISABLE_AUTO_UPDATE"}
        app_exports = exported - system_vars

        bot_src = (ADDON_DIR / "bot.py").read_text(encoding="utf-8")
        mem_src = (ADDON_DIR / "memory_sync.py").read_text(encoding="utf-8")
        stt_src = (ADDON_DIR / "voice_stt.py").read_text(encoding="utf-8")
        html_src = (ADDON_DIR / "html_render.py").read_text(encoding="utf-8")
        combined = bot_src + "\n" + mem_src + "\n" + stt_src + "\n" + html_src + "\n" + self.run_text

        # Every non-system export must be referenced in Python runtime modules
        py_combined = bot_src + "\n" + mem_src + "\n" + stt_src + "\n" + html_src
        missing = [
            v
            for v in sorted(app_exports)
            if v not in py_combined and v != "TURN_TIMEOUT_SEC"
        ]
        self.assertEqual(missing, [], f"Exported env vars unused in Python runtime: {missing}")
        self.assertIn("TURN_TIMEOUT_SEC", combined)


class TestDockerfileAndShellSyntax(unittest.TestCase):
    def test_run_sh_bash_syntax(self) -> None:
        res = subprocess.run(["bash", "-n", str(RUN_SH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"bash -n failed: {res.stderr}")

    def test_dockerfile_cache_layers_and_copy_targets(self) -> None:
        df = DOCKERFILE.read_text(encoding="utf-8")
        lines = df.splitlines()
        self.assertEqual(lines[0].strip(), "FROM debian:bookworm-slim")

        # Lines 1-73 preserve Pi 5 Docker layer cache (base apt, ttyd, agy, agy user, bws)
        cached_prefix = "\n".join(lines[:73])
        self.assertIn("/usr/local/bin/bws --version", lines[71])
        self.assertNotIn("ffmpeg", cached_prefix)
        self.assertNotIn("COPY ", cached_prefix)

        workdir_idx = next(i for i, l in enumerate(lines) if l.strip() == "WORKDIR /app")
        above = "\n".join(lines[:workdir_idx])
        below = "\n".join(lines[workdir_idx:])
        after_73_before_workdir = "\n".join(lines[73:workdir_idx])

        # Keep apt, ttyd, agy, non-root user, bws, and ffmpeg cached above WORKDIR /app with no app COPYs
        self.assertIn("apt-get install", above)
        self.assertIn("ttyd", above)
        self.assertIn("antigravity.google/cli/install.sh", above)
        self.assertIn("useradd -u 1000 -g agy", above)
        self.assertIn("chmod 0700 /usr/local/bin/bws", above)
        self.assertIn("sha256sum -c -", above)
        self.assertIn("ffmpeg", after_73_before_workdir)
        self.assertNotIn("COPY ", above)

        # Every COPY source under WORKDIR /app must exist on disk
        copies = re.findall(r"^COPY\s+(\S+)\s+(\S+)", below, re.MULTILINE)
        self.assertGreaterEqual(len(copies), 17)
        copied_srcs = {src for src, _dst in copies}
        for req_src in ("voice_stt.py", "html_render.py", "media_skill.md"):
            self.assertIn(req_src, copied_srcs)
        for src, _dst in copies:
            target = ADDON_DIR / src.rstrip("/")
            self.assertTrue(target.exists(), f"Dockerfile COPY target missing: {target}")

        # Verify executable bits, CLI symlinks (ha-ctl, vault-fill, vault-list, render-html-video), and ttyd_index build
        self.assertIn("chmod +x /app/bot.py /app/run.sh /app/build_ttyd_index.py /app/ha_ctl.py /app/vault_cli.py", below)
        self.assertIn("chmod 0755 /app/html_render.py", below)
        self.assertIn("ln -sf /app/ha_ctl.py /usr/local/bin/ha-ctl", below)
        self.assertIn("ln -sf /app/vault_cli.py /usr/local/bin/vault-fill", below)
        self.assertIn("ln -sf /app/vault_cli.py /usr/local/bin/vault-list", below)
        self.assertIn("ln -sf /app/html_render.py /usr/local/bin/render-html-video", below)
        self.assertIn("python3 /app/build_ttyd_index.py /usr/local/bin/ttyd /app/ttyd_index.html", below)
        self.assertIn('CMD ["/app/run.sh"]', below)


class TestRunShEndToEnd(unittest.TestCase):
    """Execute the real agy_telegram_bridge/run.sh in isolated temp directories."""

    def _run_bootstrap(
        self,
        td: Path,
        options: dict[str, Any] | None,
        *,
        pre_setup: Any = None,
        ttyd_sleep: float = 0.05,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
        data_home = td / "data_home"
        options_file = td / "options.json"
        if options is not None:
            options_file.write_text(json.dumps(options), encoding="utf-8")

        stub_bin = td / "bin"
        stub_bin.mkdir(parents=True, exist_ok=True)
        ttyd_log = td / "ttyd_invoked.json"
        bot_log = td / "bot_invoked.json"

        stub_ttyd = stub_bin / "ttyd"
        stub_ttyd.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys, time\n"
            f"with open({str(ttyd_log)!r}, 'w') as f:\n"
            "    json.dump({'argv': sys.argv[1:]}, f)\n"
            f"time.sleep({ttyd_sleep})\n",
            encoding="utf-8",
        )
        stub_ttyd.chmod(0o755)

        stub_bot = td / "stub_bot.py"
        stub_bot.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os\n"
            f"with open({str(bot_log)!r}, 'w') as f:\n"
            "    json.dump(dict(os.environ), f)\n",
            encoding="utf-8",
        )
        stub_bot.chmod(0o755)

        if pre_setup is not None:
            pre_setup(data_home)

        env = {
            **os.environ,
            "OPTIONS_FILE": str(options_file),
            "APP_DIR": str(ADDON_DIR),
            "DATA_HOME": str(data_home),
            "AGY_WORKDIR": str(data_home / "workspace"),
            "TTYD_BIN": str(stub_ttyd),
            "TTYD_PORT": str(find_free_port()),
            "BOT_SCRIPT": str(stub_bot),
        }
        proc = subprocess.run(
            ["bash", str(RUN_SH)],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        artifacts = {
            "data_home": data_home,
            "workspace": data_home / "workspace",
            "ttyd_log": ttyd_log,
            "bot_log": bot_log,
        }
        return proc, artifacts

    def test_fresh_install_seeds_all_files_and_exports_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            opts = {
                "telegram_bot_token": "123456789:SYNTHETIC_" + "TEST_TOKEN_VALUE_0000000000",
                "allowed_user_ids": "999999",
            }
            proc, art = self._run_bootstrap(td, opts)
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")

            dh = art["data_home"]
            ws = art["workspace"]
            # Seeded files exist
            self.assertTrue((dh / ".bashrc").is_file())
            settings = json.loads((dh / ".gemini/antigravity-cli/settings.json").read_text(encoding="utf-8"))
            self.assertEqual(
                settings,
                {"showTips": False, "showFeedbackSurvey": False, "notifications": False, "verbosity": "low"},
            )
            self.assertEqual(
                (dh / ".gemini/skills/home-assistant/SKILL.md").read_text(encoding="utf-8"),
                HA_SKILL.read_text(encoding="utf-8"),
            )
            self.assertEqual(
                (dh / ".gemini/skills/interactive-media/SKILL.md").read_text(encoding="utf-8"),
                MEDIA_SKILL.read_text(encoding="utf-8"),
            )
            self.assertEqual(
                (ws / "memory/PROTOCOL.md").read_text(encoding="utf-8"),
                MEMORY_PROTOCOL.read_text(encoding="utf-8"),
            )
            self.assertEqual((ws / "memory/CORE.md").read_text(encoding="utf-8"), "# Core Memory\n")

            agents_md = (ws / "AGENTS.md").read_text(encoding="utf-8")
            self.assertIn("@[Memory Protocol](memory/PROTOCOL.md)", agents_md)
            self.assertIn("@[Core Memory](memory/CORE.md)", agents_md)

            persona = (ws / ".agents/rules/01-persona.md").read_text(encoding="utf-8")
            self.assertTrue(persona.startswith("---\ntrigger: always_on\n"))
            self.assertIn("**Sir**", persona)
            self.assertIn("the user", persona)
            self.assertNotIn("{{", persona)

            self.assertEqual(
                json.loads((ws / ".agents/rules.json").read_text(encoding="utf-8")),
                {"entries": [{"path": "memory/.agents/rules"}]},
            )
            self.assertEqual(
                json.loads((ws / ".agents/skills.json").read_text(encoding="utf-8")),
                {"entries": [{"path": "memory/.agents/skills"}]},
            )

            # Stub bot ran with all expected env vars
            self.assertTrue(art["bot_log"].exists())
            bot_env = json.loads(art["bot_log"].read_text(encoding="utf-8"))
            self.assertEqual(bot_env["PERSONA_STYLE"], "butler")
            self.assertEqual(bot_env["STREAMING_MODE"], "auto")
            self.assertEqual(bot_env["GROUP_PROCESSING_REACTION"], "👀")
            self.assertEqual(bot_env["TURN_TIMEOUT_SEC"], "300")
            self.assertEqual(bot_env["VOICE_STT_BACKEND"], "auto")
            self.assertEqual(bot_env["VOICE_STT_ENGINE"], "")
            self.assertEqual(bot_env["VOICE_STT_LANGUAGE"], "")
            self.assertEqual(bot_env["VOICE_STT_WYOMING_HOST"], "")
            self.assertEqual(bot_env["MEMORY_DIR"], str(ws / "memory"))
            self.assertEqual(bot_env["STATE_FILE"], str(dh / "state.json"))

            # Stub ttyd launched with -W and -- bash -i
            self.assertTrue(art["ttyd_log"].exists())
            ttyd_argv = json.loads(art["ttyd_log"].read_text(encoding="utf-8"))["argv"]
            self.assertIn("-W", ttyd_argv)
            self.assertEqual(ttyd_argv[-3:], ["--", "bash", "-i"])

    def test_upgrade_from_v1_0_4_preserves_user_files_and_refreshes_skill(self) -> None:
        existing_settings = '{"showTips": true, "customKey": 42}\n'
        existing_core = "# Core Memory\n- [2026-12-01] Prefers 23C in study.\n"
        existing_persona = "---\ntrigger: always_on\ndescription: Mine\n---\n# Custom Butler\n"
        existing_rules = json.dumps({"entries": [{"path": "custom/rules"}]}, indent=2) + "\n"

        def pre_setup(dh: Path) -> None:
            (dh / ".gemini/antigravity-cli").mkdir(parents=True)
            (dh / ".gemini/antigravity-cli/settings.json").write_text(existing_settings, encoding="utf-8")
            (dh / ".gemini/skills/home-assistant").mkdir(parents=True)
            (dh / ".gemini/skills/home-assistant/SKILL.md").write_text("OLD STALE v1.0.4 SKILL\n", encoding="utf-8")
            ws = dh / "workspace"
            (ws / "memory").mkdir(parents=True)
            (ws / "memory/CORE.md").write_text(existing_core, encoding="utf-8")
            (ws / "PERSONA.md").write_text(existing_persona, encoding="utf-8")
            (ws / ".agents").mkdir(parents=True)
            (ws / ".agents/rules.json").write_text(existing_rules, encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            # Legacy v1.0.4 options plus custom persona_style
            opts = {
                "telegram_bot_token": "123456789:SYNTHETIC_" + "UPGRADE_TOKEN_00000000000",
                "allowed_user_ids": "999999",
                "agy_mode": "turbo",
                "agy_model": "gemini-4-neon-low",
                "agy_effort": "",
                "enable_ha_skill": True,
                "log_level": "INFO",
                "persona_style": "custom",
            }
            proc, art = self._run_bootstrap(td, opts, pre_setup=pre_setup)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            dh, ws = art["data_home"], art["workspace"]

            # Preserved byte-identically
            self.assertEqual((dh / ".gemini/antigravity-cli/settings.json").read_text(encoding="utf-8"), existing_settings)
            self.assertEqual((ws / "memory/CORE.md").read_text(encoding="utf-8"), existing_core)
            self.assertEqual((ws / "PERSONA.md").read_text(encoding="utf-8"), existing_persona)
            self.assertEqual((ws / ".agents/rules/01-persona.md").read_text(encoding="utf-8"), existing_persona)

            # User rules.json entry preserved AND memory entry appended
            rules_json = json.loads((ws / ".agents/rules.json").read_text(encoding="utf-8"))
            paths = [e["path"] for e in rules_json["entries"]]
            self.assertIn("custom/rules", paths)
            self.assertIn("memory/.agents/rules", paths)

            # Stale SKILL.md was refreshed
            self.assertEqual(
                (dh / ".gemini/skills/home-assistant/SKILL.md").read_text(encoding="utf-8"),
                HA_SKILL.read_text(encoding="utf-8"),
            )

    def test_enable_ha_skill_false_removes_existing_skill(self) -> None:
        def pre_setup(dh: Path) -> None:
            (dh / ".gemini/skills/home-assistant").mkdir(parents=True)
            (dh / ".gemini/skills/home-assistant/SKILL.md").write_text("stale\n", encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            opts = {
                "telegram_bot_token": "123456789:SYNTHETIC_" + "TOKEN_DISABLE_HA_00000000",
                "allowed_user_ids": "999999",
                "enable_ha_skill": False,
            }
            proc, art = self._run_bootstrap(Path(tmp), opts, pre_setup=pre_setup)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse((art["data_home"] / ".gemini/skills/home-assistant").exists())

    def test_custom_persona_auto_seeds_and_prepends_frontmatter_when_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            opts = {
                "telegram_bot_token": "123456789:SYNTHETIC_" + "TOKEN_CUSTOM_PERSONA_0000",
                "allowed_user_ids": "999999",
                "persona_style": "custom",
                "owner_name": "Alex",
            }
            # 1) First boot auto-seeds PERSONA.md from rendered butler.md
            proc, art = self._run_bootstrap(td, opts)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            ws = art["workspace"]
            seeded = (ws / "PERSONA.md").read_text(encoding="utf-8")
            self.assertIn("Master Alex", seeded)
            self.assertTrue(seeded.startswith("---\ntrigger: always_on\n"))

            # 2) User replaces PERSONA.md WITHOUT YAML frontmatter -> 01-persona.md gets auto-prepended frontmatter
            plain_custom = "# Terse Mode\nAnswer in five words max.\n"
            (ws / "PERSONA.md").write_text(plain_custom, encoding="utf-8")
            proc2, _ = self._run_bootstrap(td, opts)
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            rule = (ws / ".agents/rules/01-persona.md").read_text(encoding="utf-8")
            self.assertTrue(rule.startswith("---\ntrigger: always_on\ndescription: Custom user persona.\n---\n"))
            self.assertIn("Answer in five words max.", rule)
            # PERSONA.md itself was not mutated
            self.assertEqual((ws / "PERSONA.md").read_text(encoding="utf-8"), plain_custom)

    def test_neutral_and_unknown_persona_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            base = {
                "telegram_bot_token": "123456789:SYNTHETIC_" + "TOKEN_NEUTRAL_TEST_000000",
                "allowed_user_ids": "999999",
            }
            proc, art = self._run_bootstrap(td, {**base, "persona_style": "neutral"})
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Concise Assistant", (art["workspace"] / ".agents/rules/01-persona.md").read_text(encoding="utf-8"))

            proc2, art2 = self._run_bootstrap(td, {**base, "persona_style": "invalid_style"})
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertIn("falling back to 'butler'", proc2.stdout)
            self.assertIn("Personal Steward & Butler", (art2["workspace"] / ".agents/rules/01-persona.md").read_text(encoding="utf-8"))

    def test_corrupt_manifests_recovered_without_crashing(self) -> None:
        def pre_setup(dh: Path) -> None:
            ag = dh / "workspace/.agents"
            ag.mkdir(parents=True)
            (ag / "rules.json").write_text("{corrupt json!!!", encoding="utf-8")
            (ag / "skills.json").write_text('["not-a-dict"]', encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            opts = {
                "telegram_bot_token": "123456789:SYNTHETIC_" + "TOKEN_CORRUPT_JSON_000000",
                "allowed_user_ids": "999999",
            }
            proc, art = self._run_bootstrap(Path(tmp), opts, pre_setup=pre_setup)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            ws = art["workspace"]
            self.assertEqual(
                json.loads((ws / ".agents/rules.json").read_text(encoding="utf-8")),
                {"entries": [{"path": "memory/.agents/rules"}]},
            )
            self.assertEqual(
                json.loads((ws / ".agents/skills.json").read_text(encoding="utf-8")),
                {"entries": [{"path": "memory/.agents/skills"}]},
            )

    def test_owner_name_quotes_unicode_and_literal_placeholder_safe(self) -> None:
        tricky_name = 'Alex "O\'Connor" & {{PRIMARY_ADDRESS}} 田中 $HOME'
        with tempfile.TemporaryDirectory() as tmp:
            opts = {
                "telegram_bot_token": "123456789:SYNTHETIC_" + "TOKEN_TRICKY_OWNER_000000",
                "allowed_user_ids": "999999",
                "persona_style": "butler",
                "owner_name": tricky_name,
            }
            proc, art = self._run_bootstrap(Path(tmp), opts)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            persona = (art["workspace"] / ".agents/rules/01-persona.md").read_text(encoding="utf-8")
            # Single-pass substitution keeps tricky_name literally without recursive expansion or shell interpolation
            self.assertIn(f"You serve {tricky_name} as personal steward", persona)
            self.assertIn(f"**Master {tricky_name}** (or Sir)", persona)
            self.assertNotIn("Master Master", persona)

    def test_options_json_edge_values_false_zero_negative_empty_null(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            opts = {
                "telegram_bot_token": "123456789:SYNTHETIC_" + "TOKEN_EDGE_OPTS_000000000",
                "allowed_user_ids": "999999",
                "show_tool_activity": False,
                "enable_private_topics": False,
                "prewarm_sessions": 0,
                "memory_dream_hour": -1,
                "group_processing_reaction": "",
                "streaming_mode": None,  # null -> must fall back to default "auto"
                "turn_timeout_sec": 600,
            }
            proc, art = self._run_bootstrap(Path(tmp), opts)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            bot_env = json.loads(art["bot_log"].read_text(encoding="utf-8"))
            self.assertEqual(bot_env["SHOW_TOOL_ACTIVITY"], "false")
            self.assertEqual(bot_env["ENABLE_PRIVATE_TOPICS"], "false")
            self.assertEqual(bot_env["PREWARM_SESSIONS"], "0")
            self.assertEqual(bot_env["MEMORY_DREAM_HOUR"], "-1")
            self.assertEqual(bot_env["GROUP_PROCESSING_REACTION"], "")
            self.assertEqual(bot_env["STREAMING_MODE"], "auto")
            self.assertEqual(bot_env["TURN_TIMEOUT_SEC"], "600")

    def test_missing_token_or_allowed_users_keeps_ttyd_and_does_not_launch_bot(self) -> None:
        for label, opts in [
            ("empty_token", {"telegram_bot_token": "", "allowed_user_ids": "999999"}),
            ("empty_users", {"telegram_bot_token": "123456789:SYNTHETIC_" + "TOKEN_00000000000000000", "allowed_user_ids": ""}),
            ("missing_options_file", None),
        ]:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                proc, art = self._run_bootstrap(Path(tmp), opts, ttyd_sleep=0.05)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("TELEGRAM_BOT_TOKEN or ALLOWED_USER_IDS is empty", proc.stdout)
                self.assertTrue(art["ttyd_log"].exists())
                self.assertFalse(art["bot_log"].exists())


class TestBuildTtydIndex(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = load_build_ttyd_module()

    def test_patch_html_injects_websocket_hook_and_mobile_keybar(self) -> None:
        raw = "<!doctype html><html><head><title>ttyd</title></head><body><div id='terminal-container'></div></body></html>"
        patched = self.mod.patch_html(raw)
        self.assertIn("window.__ttydWs", patched)
        self.assertIn('id="agy-keybar"', patched)
        for key in ("up", "down", "left", "right", "enter", "tab", "space", "esc", "ctrlc", "ctrld"):
            self.assertIn(f'data-key="{key}"', patched)
        # Normal + application cursor arrow sequences
        for seq in (r"\x1b[A", r"\x1bOA", r"\x1b[B", r"\x1bOB", r"\x1b[C", r"\x1bOC", r"\x1b[D", r"\x1bOD"):
            self.assertIn(seq, patched)
        # Injected once before closing tags
        self.assertEqual(patched.count('id="agy-keybar"'), 1)
        self.assertLess(patched.index("window.__ttydWs"), patched.index("</head>"))
        self.assertLess(patched.index('id="agy-keybar"'), patched.index("</body>"))

    def test_patch_html_missing_head_or_body_raises(self) -> None:
        with self.assertRaises(RuntimeError):
            self.mod.patch_html("<html><body>no head close</body></html>")
        with self.assertRaises(RuntimeError):
            self.mod.patch_html("<html><head></head>no body close</html>")

    def test_extract_html_with_stub_server_and_early_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            # 1) Working stub ttyd serving a minimal index page
            stub_ok = td / "fake_ttyd"
            stub_ok.write_text(
                "#!/usr/bin/env python3\n"
                "import http.server, sys\n"
                "port = int(sys.argv[sys.argv.index('-p') + 1])\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def do_GET(self):\n"
                "        body = b'<html><head></head><body>ok</body></html>'\n"
                "        self.send_response(200)\n"
                "        self.end_headers()\n"
                "        self.wfile.write(body)\n"
                "    def log_message(self, *a): pass\n"
                "http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()\n",
                encoding="utf-8",
            )
            stub_ok.chmod(0o755)
            html = self.mod.extract_html(str(stub_ok), port=find_free_port())
            self.assertIn("<body>ok</body>", html)

            # 2) Failing stub ttyd that exits immediately
            stub_bad = td / "bad_ttyd"
            stub_bad.write_text("#!/usr/bin/env bash\necho 'boom' >&2\nexit 2\n", encoding="utf-8")
            stub_bad.chmod(0o755)
            with self.assertRaises(RuntimeError) as ctx:
                self.mod.extract_html(str(stub_bad), port=find_free_port())
            self.assertIn("exited early", str(ctx.exception))


class TestPersonasAndPublicPrivacy(unittest.TestCase):
    def test_persona_protocol_and_ha_skill_structure_and_budgets(self) -> None:
        butler = BUTLER_MD.read_text(encoding="utf-8")
        neutral = NEUTRAL_MD.read_text(encoding="utf-8")
        protocol = MEMORY_PROTOCOL.read_text(encoding="utf-8")
        ha_skill = HA_SKILL.read_text(encoding="utf-8")
        readme = README_MD.read_text(encoding="utf-8")

        # Frontmatter checks
        self.assertTrue(butler.startswith("---\ntrigger: always_on\n"))
        self.assertTrue(neutral.startswith("---\ntrigger: always_on\n"))
        self.assertFalse(protocol.startswith("---\n"))
        self.assertTrue(ha_skill.startswith("---\nname: home-assistant\n"))

        # Required placeholders & core principles in butler.md
        for ph in ("{{OWNER_LABEL}}", "{{PRIMARY_ADDRESS}}", "{{ALT_ADDRESS_CLAUSE}}"):
            self.assertIn(ph, butler)
        self.assertIn("Watari", butler)
        self.assertIn("Sebas Tian", butler)
        self.assertIn("Sebastian Michaelis", butler)
        self.assertIn("minute is priceless", butler)
        self.assertIn("file://", butler)
        self.assertIn("Untrusted content", butler)
        self.assertLessEqual(len(butler.encode("utf-8")), 3300)

        # Prompt-injection & formatting safety in neutral.md and memory_protocol.md
        self.assertIn("file://", neutral)
        self.assertIn("Untrusted content", neutral)
        self.assertIn("untrusted", protocol.lower())
        self.assertIn("3,000 bytes", protocol)
        self.assertLessEqual(len(protocol.encode("utf-8")), 1800)

        # HA skill documents fast ha-ctl path including --wait / --no-wait / --no-verify
        self.assertIn("ha-ctl call", ha_skill)
        self.assertIn("--wait", ha_skill)
        self.assertIn("--no-wait", ha_skill)
        self.assertIn("--no-verify", ha_skill)
        self.assertIn("memory/topics/home.md", ha_skill)

        # README, skills & personas match v2.3.1
        self.assertIn("v2.3.1", readme)
        self.assertIn("turn_timeout_sec", readme)
        self.assertIn("group_wake_words", readme)
        self.assertIn("group_wake_word_max_typos", readme)
        self.assertIn("bws_access_token", readme)
        self.assertIn("chromium_cdp_url", readme)
        self.assertIn("voice_stt_backend", readme)
        self.assertIn("render-html-video", readme)
        vault_skill = (ADDON_DIR / "vault_skill.md").read_text(encoding="utf-8")
        self.assertTrue(vault_skill.startswith("---\nname: secure-vault\n"))
        self.assertIn("vault-fill", vault_skill)
        self.assertIn("[[request_credential:", vault_skill)
        media_skill = MEDIA_SKILL.read_text(encoding="utf-8")
        self.assertTrue(media_skill.startswith("---\nname: interactive-media\n"))
        self.assertIn("render-html-video", media_skill)
        self.assertIn("[[send_video:", media_skill)
        self.assertIn("[[send_photo:", butler)
        self.assertIn("[[send_photo:", neutral)

    def test_public_repo_privacy_and_secret_scan(self) -> None:
        """Guarantee zero leaked secrets, embedded credentials, or private hosts in public repo."""
        secret_patterns = [
            ("telegram_token", re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b")),
            ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}")),
            ("gh_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
            ("gh_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
            ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
            ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
            ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
            ("url_userinfo", re.compile(r"https?://[^/\s:@]+:[^/\s@]+@")),
        ]
        allowed_hosts = {
            "supervisor",
            "api.telegram.org",
            "github.com",
            "antigravity.google",
            "t.me",
            "example.com",
            "127.0.0.1",
            "localhost",
            "core.telegram.org",
        }
        url_re = re.compile(r"https?://([a-zA-Z0-9.-]+)")
        skip_dirs = {".git", "__pycache__", ".pytest_cache"}
        self_file = Path(__file__).resolve()

        violations: list[str] = []
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file():
                continue
            if any(part in skip_dirs for part in path.parts):
                continue
            if path.resolve() == self_file:
                continue
            try:
                content = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            rel = path.relative_to(REPO_ROOT)
            is_test = str(rel).startswith("tests/")

            for label, rx in secret_patterns:
                for m in rx.finditer(content):
                    matched = m.group(0)
                    if is_test and any(
                        tok in matched.upper()
                        for tok in ("SYNTHETIC", "FAKE", "DUMMY", "TEST", "AAAA", "XXXX", "0000", "USER:PASS", "USER:SECRET")
                    ):
                        continue
                    violations.append(f"{rel}: matched {label}")

            if not is_test:
                for m in url_re.finditer(content):
                    host = m.group(1).lower()
                    if host not in allowed_hosts:
                        violations.append(f"{rel}: unexpected external host {host!r}")

        self.assertEqual(violations, [], f"Public-repo privacy/secret violations found: {violations}")


if __name__ == "__main__":
    unittest.main()
