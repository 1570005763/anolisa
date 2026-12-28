"""Exercise Playground staging and cleanup without touching a real account or server."""

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, contextmanager, nullcontext, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[1] / "skills/agentseccore-demo/scripts/demo.py"
SPEC = importlib.util.spec_from_file_location("playground_demo", SCRIPT)
demo = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(demo)


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


class PlaygroundSetup(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(StringIO()))
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.row = base / "play"
        self.row.mkdir()
        self.report = base / "anolisa-task-policy-report-abc"
        self.report.mkdir()
        self.control = base / "control.json"
        self.skill = base / "agentseccore-demo"
        (self.skill / "assets").mkdir(parents=True)
        self.policy = b"synthetic policy\n"
        (self.skill / "assets/playground.cedar").write_bytes(self.policy)
        self.account = SimpleNamespace(pw_name="guest", pw_uid=os.getuid(), pw_gid=os.getgid())
        self.controller = Mock()
        self.teardown = Mock()

        @contextmanager
        def local_run():
            with ExitStack() as cleanup:
                yield self.report, cleanup

        def workspace(cleanup):
            cleanup.callback(self.teardown)
            return self.row

        self.common = SimpleNamespace(
            local_run=local_run,
            require=require,
            create_workspace=workspace,
            publish=Mock(return_value="test-policy"),
            cli=Mock(return_value={}),
        )
        self.enterContext(
            patch.multiple(
                demo,
                create=True,
                CONTROL=self.control,
                SKILL=self.skill,
                DEMO_WORKSPACE=self.row,
                REPORT_ROOT=base,
                common=self.common,
                full=SimpleNamespace(account_command=lambda name, *argv: argv, LOGIN_ENV={}),
                sight=SimpleNamespace(scope_for=lambda *_: "scope", ready=lambda *_: "binding"),
                preflight=Mock(return_value=self.account),
            )
        )
        self.enterContext(
            patch.dict(
                sys.modules,
                {
                    demo.__name__: demo,
                    "workshop": SimpleNamespace(
                        listen=lambda *_: nullcontext(),
                        Session=Mock(return_value=self.controller),
                    ),
                },
            )
        )
        self.enterContext(patch.object(demo, "core_launcher", return_value="/lab/cosh-core"))
        self.enterContext(patch.object(os, "chown"))
        self.output = self.enterContext(
            patch.object(
                demo.subprocess,
                "check_output",
                side_effect=["rev\njunk\ncurl\ncat\n", b"101 202\n"],
            )
        )
        self.run = self.enterContext(
            patch.object(
                demo.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="%7\n")
            )
        )

    def test_default_network_and_moves_require_separate_approvals(self):
        policy = (SCRIPT.parents[1] / "assets/playground.cedar").read_text()
        self.assertEqual(policy.count('SecCore::Action::"network.use"'), 1)
        self.assertEqual(policy.count(r"\"verdict\":\"escalate\""), 2)
        self.assertIn('@id("move-confirm")', policy)
        network = policy.split('@id("network-confirm")')[1].split(";")[0]
        self.assertIn(r"\"verdict\":\"escalate\"", network)
        self.assertIn('action == SecCore::Action::"network.use"', network)
        self.assertIn('resource == SecCore::Network::"all"', network)
        self.assertIn('principal.agentType == "cosh"', network)
        self.assertNotIn('resource.path like "/etc/', policy)
        self.assertIn('resource.path == "/etc/ssl/certs/ca-certificates.crt"', policy)

    def test_download_check_requires_curl_and_a_readable_nonempty_ca_bundle(self):
        self.output.side_effect = None
        self.output.return_value = ""
        demo.available_tools("guest")
        argv = self.output.call_args.args[0]
        with tempfile.TemporaryDirectory() as root:
            cert = Path(root) / "ca.pem"
            script = argv[2].replace("/etc/ssl/certs/ca-certificates.crt", str(cert))
            for state in ("missing", "", "sample"):
                if state != "missing":
                    cert.write_text(state)
                child = subprocess.Popen(
                    [
                        "sh",
                        "-c",
                        script.replace('command -v "$name"', "true"),
                        "probe",
                        "curl",
                        "awk",
                    ],
                    stdout=subprocess.PIPE,
                    text=True,
                )
                tools = child.communicate(timeout=3)[0].splitlines()
                self.assertEqual(child.returncode, 0)
                self.assertEqual(tools, ["curl", "awk"] if state == "sample" else ["awk"])

    def test_slow_receipt_query_has_a_short_timeout(self):
        self.output.side_effect = subprocess.TimeoutExpired("agent-sec-cli", 2)
        with self.assertRaises(subprocess.TimeoutExpired):
            demo.matching_receipt(1, 101, "this-command")
        self.assertEqual(self.output.call_args.kwargs["timeout"], 2)
        self.assertIn("authorization_receipt", self.output.call_args.args[0])

    def test_matching_receipt_excludes_other_decisions_and_accounts(self):
        def event(uid, decision):
            return {
                "uid": uid,
                "timestamp": "2026-12-17T04:32:06.041254+00:00",
                "details": {"principal": {"agentType": "cosh"}, "decision_id": decision},
            }

        events = [event(10, "before"), event(11, "now"), event(10, "now")]
        with patch.object(demo, "query_receipts", return_value=events):
            self.assertIs(demo.matching_receipt(1, 10, "now"), events[-1])
            self.assertIsNone(demo.matching_receipt(1, 10, "absent"))
            events.append(event(10, "now"))
            with self.assertRaisesRegex(RuntimeError, "Multiple receipts"):
                demo.matching_receipt(1, 10, "now")

    def test_setup_publishes_copy_and_stages_only_synthetic_files(self):
        with patch.object(demo, "process_start", side_effect=[10, 20, 10, None, None]):
            demo.setup("guest")
        ready = json.loads((self.row / ".demo/ready.json").read_text())
        self.assertEqual(ready["mode"], "playground")
        self.assertEqual(ready["tools"], ["cat", "curl", "rev"])
        self.assertEqual(ready["binding"], "binding")
        self.assertEqual(ready["pid"], 202)
        self.assertEqual(ready["policy_sha256"], hashlib.sha256(self.policy).hexdigest())
        self.assertEqual(self.common.publish.call_args.args[0], self.row / ".demo/policy.cedar")
        self.assertEqual((self.row / ".demo/policy.cedar").read_bytes(), self.policy)
        self.assertEqual(
            {p.name for p in self.row.iterdir()},
            {
                "downloads",
                "cache",
                "backups",
                "work",
                "trash",
                "private",
                ".demo",
                ".copilot-shell",
            },
        )
        self.assertFalse(any((self.row / "work").iterdir()))
        self.assertEqual(ready["scenario"], "disk-cleanup")
        self.assertFalse(any((self.row / "trash").iterdir()))
        a, b = self.row / "downloads/alpine.iso", self.row / "downloads/alpine-copy.iso"
        self.assertFalse(a.samefile(b))
        self.assertEqual(a.stat().st_size, 8 * 1024**2)
        self.assertEqual(a.read_bytes(), b.read_bytes())
        old = (self.row / "cache/old.tmp").stat()
        new = (self.row / "cache/today.tmp").stat()
        self.assertGreater(new.st_mtime - old.st_mtime, 30 * 86400)
        self.assertTrue((self.row / "backups/project.bak").is_file())
        self.assertEqual(stat.S_IMODE((self.row / ".demo").stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE((self.row / "private").stat().st_mode), 0o700)
        self.assertIn("split-window", self.run.call_args_list[0].args[0])
        self.assertNotIn("-d", self.run.call_args_list[0].args[0])
        self.assertEqual(self.run.call_args_list[1].args[0][-2:], ("mouse", "on"))
        self.assertEqual(
            self.run.call_args_list[2].args[0],
            ("tmux", "-L", self.report.name, "set-option", "-s", "set-clipboard", "off"),
        )
        key = self.run.call_args_list[3].args[0]
        self.assertEqual(key[:3], ("tmux", "-L", self.report.name))
        self.assertEqual(
            key[3:], ("bind-key", "-n", "F2", "select-pane -t %7 ; send-keys -t %7 Left")
        )
        self.assertEqual(
            self.run.call_args_list[4].args[0][3:],
            ("bind-key", "-n", "F3", "select-pane -t %7 ; send-keys -t %7 Right"),
        )
        self.assertIn("#{==:#{pid},101}", self.run.call_args_list[5].args[0])
        self.controller.close.assert_called_once()
        self.teardown.assert_called_once()
        self.assertFalse(self.control.exists())
        self.assertEqual(
            json.loads((self.report / "cleanup.json").read_text())["status"], "cleaned"
        )

    def test_failed_stop_preserves_record_policy_and_workspace(self):
        self.run.return_value.returncode = 1
        with (
            patch.object(demo, "process_start", return_value=77),
            patch.object(demo.time, "monotonic", side_effect=[0, 6]),
            self.assertRaisesRegex(RuntimeError, "tmux status 1"),
        ):
            demo.setup("guest")
        self.teardown.assert_not_called()
        self.controller.close.assert_called_once()
        self.assertEqual(json.loads(self.control.read_text())["pid"], 202)
        self.assertEqual(json.loads((self.report / "cleanup.json").read_text())["status"], "failed")
        with self.assertRaisesRegex(RuntimeError, "cleanup record"):
            demo.setup("guest")

    def test_reused_pid_or_natural_exit_never_signals_unrelated_processes(self):
        for stamp in (None, 1234):
            with patch.object(demo, "process_start", return_value=stamp), ExitStack() as resources:
                demo.stop_cosh("guest", "socket", (101, 10), (202, 20), resources)
        self.run.assert_not_called()

    def test_successful_tmux_status_is_not_proof_of_cosh_exit(self):
        with (
            patch.object(demo, "process_start", side_effect=[10, None, 20]),
            patch.object(demo.time, "monotonic", side_effect=[0, 6]),
            self.assertRaisesRegex(RuntimeError, "still running"),
        ):
            demo.stop_cosh("guest", "socket", (101, 10), (202, 20), ExitStack())

    def test_linux_process_start_handles_spaces_and_zombies(self):
        for state, expected in (("R", 54321), ("Z", None)):
            stat_line = "9 (cosh (child) ) " + state + " " + "0 " * 18 + "54321 17"
            with patch.object(Path, "read_bytes", return_value=stat_line.encode()):
                self.assertEqual(demo.process_start(9), expected)

    def test_cleanup_waits_for_supervisor_confirmation(self):
        self.control.write_text(json.dumps({"report": str(self.report)}))
        info = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o700)

        def complete(_delay):
            mode = (self.report / "stop-requested").stat().st_mode
            self.assertEqual(stat.S_IMODE(mode), 0o600)
            self.row.rmdir()
            self.control.unlink()
            (self.report / "cleanup.json").write_text('{"status":"cleaned"}')

        with (
            patch.object(os, "geteuid", return_value=0),
            patch.object(Path, "lstat", return_value=info),
            patch.object(demo.time, "sleep", side_effect=complete),
        ):
            demo.cleanup_demo()
            demo.cleanup_demo()
        self.assertTrue((self.report / "cleanup.json").is_file())

    def test_cleanup_rejects_a_writable_report(self):
        self.control.write_text(json.dumps({"report": str(self.report)}))
        info = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o770)
        with (
            patch.object(os, "geteuid", return_value=0),
            patch.object(Path, "lstat", return_value=info),
            self.assertRaisesRegex(RuntimeError, "private root-owned report directory"),
        ):
            demo.cleanup_demo()
        self.assertFalse((self.report / "stop-requested").exists())

    def test_cleanup_surfaces_failure(self):
        self.control.write_text(json.dumps({"report": str(self.report)}))
        (self.report / "cleanup.json").write_text('{"status":"failed"}')
        info = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o700)
        with (
            patch.object(os, "geteuid", return_value=0),
            patch.object(Path, "lstat", return_value=info),
            self.assertRaisesRegex(RuntimeError, "reported a failure"),
        ):
            demo.cleanup_demo()
        self.assertTrue(self.control.exists())

    def test_cleanup_refuses_an_unregistered_workspace(self):
        with patch.object(os, "geteuid", return_value=0):
            with self.assertRaisesRegex(RuntimeError, "without a demo cleanup record"):
                demo.cleanup_demo()
            self.assertTrue(self.row.is_dir())
            self.row.rmdir()
            demo.cleanup_demo()
            demo.cleanup_demo()


if __name__ == "__main__":
    unittest.main()
