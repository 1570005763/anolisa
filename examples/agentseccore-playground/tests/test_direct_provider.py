"""Direct profile tests use synthetic keys and temporary directories only."""

from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "skills/agentseccore-demo/scripts/direct.py"
SPEC = importlib.util.spec_from_file_location("playground_direct", SCRIPT)
direct = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(direct)


class DirectProfile(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(Path, "home", return_value=self.home))
        self.cosh = self.home / ".copilot-shell/config.toml"
        self.intent = self.home / "admin/intent.env"
        self.enterContext(patch.object(direct, "ENV_FILE", self.intent))

    def configure_cosh(self, key):
        # CI may run as root. Exercise the participant role and the real filesystem separately.
        with patch.object(os, "geteuid", return_value=1234), patch.object(
            direct, "create_private"
        ) as create:
            direct.configure("cosh", key)
        create.assert_called_once()
        direct.create_private(*create.call_args.args)

    def test_role_boundaries(self):
        for role, uid in (("cosh", 0), ("intent", 1234)):
            with patch.object(os, "geteuid", return_value=uid), self.assertRaises(RuntimeError):
                direct.configure(role, "test-key")
        self.assertFalse(self.cosh.exists() or self.intent.exists())

    def test_private_files_and_matching_settings(self):
        self.configure_cosh("synthetic-participant")
        direct.check_cosh()
        with patch.object(os, "geteuid", return_value=0), patch.object(
            direct, "create_private"
        ) as create:
            direct.configure("intent", "synthetic-daemon")
        create.assert_called_once()
        direct.create_private(*create.call_args.args)
        for path in (self.cosh, self.intent):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            self.assertIn(direct.MODEL, path.read_text())
            self.assertIn(direct.BASE_URL, path.read_text())
        self.assertNotIn("synthetic-daemon", self.cosh.read_text())
        self.assertNotIn("synthetic-participant", self.intent.read_text())
        self.assertIn("ASC_INTENT_THINKING=disabled", self.intent.read_text())
        self.check_service(self.intent.read_bytes().replace(b"\n", b"\0"))

    def test_refuse_replace_and_untrusted_parent(self):
        self.configure_cosh("original")
        before = self.cosh.read_bytes()
        with self.assertRaises(FileExistsError):
            self.configure_cosh("replacement")
        self.assertEqual(self.cosh.read_bytes(), before)
        self.cosh.unlink()
        self.cosh.symlink_to(self.home / "target")
        with self.assertRaises(FileExistsError):
            self.configure_cosh("replacement")
        self.assertFalse((self.home / "target").exists())
        self.cosh.unlink()
        self.cosh.parent.chmod(0o755)
        with self.assertRaises(RuntimeError):
            self.configure_cosh("replacement")

    def test_cosh_mismatch_and_key_permissions_fail_closed(self):
        self.configure_cosh("synthetic-key")
        original = self.cosh.read_text()
        for before, after in [
            (direct.BASE_URL, "http://localhost:8000/v1"),
            (direct.MODEL, "other"),
            ("enable_thinking = false", "enable_thinking = true"),
            ("enabled = true", "enabled = false"),
            ("synthetic-key", ""),
        ]:
            with self.subTest(field=before):
                self.cosh.write_text(original.replace(before, after))
                with self.assertRaises(RuntimeError):
                    direct.check_cosh()
        self.cosh.write_text(original)
        self.cosh.chmod(0o644)
        with self.assertRaises(RuntimeError):
            direct.check_cosh()

    def check_service(self, env, pid=b"91\n"):
        with patch.object(subprocess, "check_output", return_value=pid), patch.object(
            Path, "read_bytes", return_value=env
        ):
            direct.check_daemon()

    def test_running_service_and_native_defaults(self):
        ready = b"ASC_INTENT_ENABLED=true\0"
        self.check_service(ready)
        with self.assertRaises(RuntimeError):
            self.check_service(ready, pid=b"0\n")
        for raw in [
            b"",
            b"ASC_INTENT_ENABLED=false\0",
            ready + b"ASC_INTENT_MODEL=other\0",
            ready + b"ASC_INTENT_BASE_URL=https://localhost:8443/v1\0",
            ready + b"ASC_INTENT_THINKING=provider\0",
        ]:
            with self.subTest(env=raw), self.assertRaises(RuntimeError):
                self.check_service(raw)

    def test_key_must_be_single_line_and_never_echoed(self):
        for value in ("", "synthetic-key\nEXTRA=bad", "synthetic-key#bad", "x" * 1100):
            process = subprocess.run(
                [sys.executable, "-IB", str(SCRIPT), "cosh"],
                input=value,
                capture_output=True,
                env={"HOME": str(self.home), "PATH": os.defpath},
                text=True,
                check=False,
            )
            self.assertNotEqual(process.returncode, 0)
            self.assertNotIn("synthetic-key", process.stdout + process.stderr)
        self.assertFalse(self.cosh.exists())

    def test_check_accepts_supervisor_stdin_in_isolated_python(self):
        self.configure_cosh("synthetic-key")
        process = subprocess.run(
            [sys.executable, "-IB", "-", "check-cosh"],
            input=SCRIPT.read_bytes(),
            capture_output=True,
            env={"HOME": str(self.home), "PATH": os.defpath},
            check=False,
        )
        self.assertEqual(process.returncode, 0)
        self.assertEqual(process.stdout + process.stderr, b"")
