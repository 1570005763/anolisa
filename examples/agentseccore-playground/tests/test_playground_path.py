"""Check the private, reversible command path used by the Playground session."""

import importlib.util
import os
import stat
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "skills/agentseccore-demo/scripts/demo.py"
SPEC = importlib.util.spec_from_file_location("playground_demo", SCRIPT)
demo = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(demo)


class SessionPath(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.bin, self.lib = base / "bin", base / "lib"
        for path in (self.bin, self.lib):
            path.mkdir()
            path.chmod(0o755)
        self.target = self.bin / "gawk"
        self.target.touch(mode=0o755)
        # Model a system executable even if the test runner uses a private umask.
        self.target.chmod(0o755)
        self.alias = self.bin / "awk"
        self.alias.symlink_to("/etc/alternatives/awk")

    def command(self, stack, tools=("awk",)):
        return demo.session_command(tools, stack, bindir=self.bin, libdir=self.lib)

    def observe_system_paths(self, owner=0):
        original = Path.lstat

        def metadata(path):
            info = original(path)
            if path in (self.bin, self.lib, self.target):
                return SimpleNamespace(st_mode=info.st_mode, st_uid=owner)
            return info

        self.enterContext(patch.object(Path, "lstat", metadata))
        self.enterContext(patch.object(Path, "resolve", return_value=self.target))

    def test_direct_or_missing_awk_does_not_create_a_directory(self):
        with ExitStack() as stack:
            self.assertEqual(self.command(stack, ()), ["cosh"])
            self.alias.unlink()
            self.assertEqual(self.command(stack), ["cosh"])
            self.alias.symlink_to(self.target)
            self.assertEqual(self.command(stack), ["cosh"])
            self.assertEqual(list(self.lib.iterdir()), [])

    def test_session_path_is_scoped_and_removed_on_failure(self):
        shell = self.bin / "cosh"
        shell.write_text("#!/bin/sh\ncommand -v awk\n")
        shell.chmod(0o755)
        self.observe_system_paths()
        with self.assertRaisesRegex(RuntimeError, "failed startup"), ExitStack() as stack:
            argv = self.command(stack)
            alias = Path(argv[-1]) / "awk"
            self.assertEqual(alias.readlink(), self.target)
            self.assertEqual(stat.S_IMODE(alias.parent.stat().st_mode), 0o755)
            output = subprocess.check_output(
                argv, env={"PATH": f"{self.bin}:/usr/bin:/bin"}, timeout=3, text=True
            )
            self.assertEqual(output.strip(), str(alias))
            raise RuntimeError("failed startup")
        self.assertEqual(list(self.lib.iterdir()), [])
        self.assertEqual(os.readlink(self.alias), "/etc/alternatives/awk")

    def test_core_wrapper_only_restricts_cosh_agent_and_is_removed(self):
        core = self.bin / "cosh-core"
        core.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
        core.chmod(0o755)
        original = Path.lstat

        def trusted(path):
            info = original(path)
            if path in (core, *core.parents, self.lib):
                return SimpleNamespace(st_uid=0, st_mode=info.st_mode & ~0o022 | 1)
            return info

        with ExitStack() as stack:
            with patch.object(Path, "lstat", trusted):
                launcher = demo.core_launcher(stack, core=core, libdir=self.lib)
            for argv in (
                ["--headless", "--cosh-shell-transport", "--workspace", "with spaces"],
                ["--version"],
                ["--headless", "--bare", "--tools", ""],
            ):
                out = subprocess.check_output([launcher, *argv], text=True, timeout=3)
                expected = ["--tools", "shell,skill"] if "--cosh-shell-transport" in argv else []
                self.assertEqual(out.splitlines(), argv + expected)
        self.assertFalse(launcher.parent.exists())

    def test_core_rejects_writable_binary(self):
        core = self.bin / "cosh-core"
        core.touch()
        core.chmod(0o777)
        with ExitStack() as stack, self.assertRaises(RuntimeError):
            demo.core_launcher(stack, core=core, libdir=self.lib)
        self.assertEqual(list(self.lib.iterdir()), [])

    def test_untrusted_implementation_fails_before_any_mutation(self):
        self.observe_system_paths(owner=1001)
        with ExitStack() as stack, self.assertRaises(RuntimeError):
            self.command(stack)
        self.assertEqual(list(self.lib.iterdir()), [])

    def test_rejects_group_writable_system_binary(self):
        self.target.chmod(0o775)
        self.observe_system_paths()
        with ExitStack() as stack, self.assertRaises(RuntimeError):
            self.command(stack)
        self.assertEqual(list(self.lib.iterdir()), [])

    def test_rejects_implementation_outside_the_system_bin_directory(self):
        with (
            patch.object(Path, "resolve", return_value=Path("/tmp/gawk")),
            ExitStack() as stack,
            self.assertRaises(RuntimeError),
        ):
            self.command(stack)
        self.assertEqual(list(self.lib.iterdir()), [])
