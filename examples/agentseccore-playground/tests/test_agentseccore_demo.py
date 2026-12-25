"""Regression checks for evidence matching in the demo supervisor."""

import importlib.util
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "skills/agentseccore-demo/scripts/demo.py"
SPEC = importlib.util.spec_from_file_location("demo", SCRIPT)
demo = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(demo)
RETRY = demo.timestamp_ns("2026-12-07T03:55:02.000000+00:00")
COMPLETE = demo.timestamp_ns("2026-12-07T03:55:26.530454+00:00")
LATE_TIMESTAMP = "2026-12-07T04:15:00+00:00"
DECISION = "00000000-0000-4000-8000-000000000001"
NEXT_DECISION = "00000000-0000-4000-8000-000000000002"
UID = os.getuid()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def receipt(event_id, timestamp, started, decision=DECISION):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "uid": UID,
        "verdict": "MODIFY",
        "details": {
            "principal": {"agentType": "cosh"},
            "decision_id": decision,
            "host_finished": not started,
            "result": {"started": started, "exit_code": 1 if started else None},
        },
    }


class AttemptEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.enterContext(
            patch.object(demo, "common", SimpleNamespace(require=require), create=True)
        )
        self.query = self.enterContext(
            patch.object(demo, "query_receipts", return_value=self.events)
        )

    def test_matching_receipt_respects_microsecond_boundary_and_agent_identity(self):
        wrong_agent = receipt("different-agent", LATE_TIMESTAMP, True)
        wrong_agent["details"]["principal"]["agentType"] = "other"
        self.events.extend(
            [
                wrong_agent,
                receipt("other-user", LATE_TIMESTAMP, True) | {"uid": UID + 1},
                receipt("previous-attempt", LATE_TIMESTAMP, False, NEXT_DECISION),
                receipt("one-tick-too-early", "2026-12-07T03:55:26.530453+00:00", True),
            ]
        )
        self.assertIsNone(demo.matching_receipt(COMPLETE, UID, DECISION))
        self.query.assert_called_once_with("2026-12-07T03:55:26.530454+00:00")
        current = receipt("same-tick", "2026-12-07T11:55:26.530454+08:00", True)
        self.events.append(current)
        self.assertIs(demo.matching_receipt(COMPLETE, UID, DECISION), current)
        self.assertIsNone(demo.matching_receipt(COMPLETE + 1, UID, DECISION))

    def test_late_receipt_matches_decision_only_and_rejects_duplicates(self):
        self.events.extend(
            [
                receipt("older-cancel", LATE_TIMESTAMP, False, NEXT_DECISION),
                receipt("retry", LATE_TIMESTAMP, True),
            ]
        )
        self.assertEqual(demo.matching_receipt(RETRY, UID, DECISION)["event_id"], "retry")
        self.events.append(receipt("duplicate", LATE_TIMESTAMP, True))
        with self.assertRaisesRegex(RuntimeError, "Multiple receipts"):
            demo.matching_receipt(RETRY, UID, DECISION)

    def test_late_update_replaces_only_the_matching_records_with_correct_modes(self):
        row = Path(self.enterContext(tempfile.TemporaryDirectory()))
        report = row / "report"
        report.mkdir()
        (row / ".demo").mkdir()
        pending = {"attempt": "call-1", "execution": "工具已返回", "status": "pending"}
        other = dict(pending, attempt="call-2")
        verified = dict(pending, execution="已执行", status="verified", receipt="retry")
        with redirect_stdout(StringIO()):
            for record in (pending, other, verified):
                demo.publish_observation(row, report, record)
        for folder, mode in [(report, 0o600), (row / ".demo", 0o644)]:
            self.assertEqual(
                set(folder.iterdir()), {folder / "call-1.json", folder / "call-2.json"}
            )
            for record in (other, verified):
                path = folder / (record["attempt"] + ".json")
                self.assertEqual(json.loads(path.read_text()), record)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)


class CleanupTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.report = root / "anolisa-task-policy-report-unit"
        self.control = root / "agentseccore-demo.json"
        self.workspace = root / "anolisa-task-policy"
        self.enterContext(patch.object(demo, "CONTROL", self.control))
        self.enterContext(patch.object(demo, "DEMO_WORKSPACE", self.workspace))
        self.enterContext(patch.object(demo, "REPORT_ROOT", root))
        self.enterContext(patch.object(demo.os, "geteuid", return_value=0))

    def register(self):
        self.report.mkdir(mode=0o700)
        self.control.write_text(json.dumps({"report": str(self.report)}), encoding="utf-8")

    def test_cleanup_waits_for_its_supervisor_and_can_be_repeated(self):
        self.register()
        self.workspace.mkdir()

        def complete(_seconds):
            mode = (self.report / "stop-requested").stat().st_mode
            self.assertEqual(stat.S_IMODE(mode), 0o600)
            self.workspace.rmdir()
            self.control.unlink()
            (self.report / "cleanup.json").write_text('{"status":"cleaned"}', encoding="utf-8")

        root_report = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o700)
        with (
            patch.object(Path, "lstat", return_value=root_report),
            patch.object(demo.time, "sleep", complete),
        ):
            demo.cleanup_demo()
            demo.cleanup_demo()
        self.assertTrue((self.report / "cleanup.json").is_file())

    def test_cleanup_leaves_an_unregistered_workspace_alone(self):
        self.workspace.mkdir()
        with self.assertRaisesRegex(RuntimeError, "without a demo cleanup record"):
            demo.cleanup_demo()
        self.assertTrue(self.workspace.is_dir())

    def test_cleanup_rejects_a_report_writable_by_the_demo_account(self):
        self.register()
        unsafe_report = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o770)
        with (
            patch.object(Path, "lstat", return_value=unsafe_report),
            self.assertRaisesRegex(RuntimeError, "private root-owned report directory"),
        ):
            demo.cleanup_demo()
        self.assertFalse((self.report / "stop-requested").exists())

    def test_cleanup_surfaces_supervisor_failure(self):
        self.register()
        (self.report / "cleanup.json").write_text('{"status":"failed"}', encoding="utf-8")
        root_report = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o700)
        with (
            patch.object(Path, "lstat", return_value=root_report),
            self.assertRaisesRegex(RuntimeError, "reported a failure"),
        ):
            demo.cleanup_demo()
        self.assertTrue(self.control.is_file())
