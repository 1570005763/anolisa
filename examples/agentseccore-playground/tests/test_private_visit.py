"""Exercise the private directory menu round trip with a simulated tmux cursor."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "skills/agentseccore-demo/scripts"
sys.path.insert(0, str(SCRIPTS))
import disk
import picker
import workshop

sys.path.pop(0)


class PrivateVisitTest(unittest.TestCase):
    def setUp(self):
        self.item, = [c for c in disk.examples(["du"]) if c.private_visit]
        self.sent = []
        self.path = picker.ROOT
        self.line = ""
        self.command = "cosh"
        self.ignore_cd = False
        self.clock = self.enterContext(patch.object(picker.time, "monotonic", return_value=0))
        self.enterContext(patch.object(picker.time, "sleep", side_effect=self.tick))
        self.enterContext(patch.dict(picker.os.environ, {"TMUX_PANE": "%1"}))
        self.enterContext(patch.object(picker, "tmux", side_effect=self.tmux))

    def tick(self, seconds=0.2):
        self.clock.return_value += seconds

    def tmux(self, *args):
        prompt = f"visitor@linux:{self.path}$ "
        if args[0] == "list-panes":
            # tmux sees the outer Cosh process, whose cwd stays at ROOT.
            return f"%0 42 {self.command} 0 3 {len(prompt)} {picker.ROOT}\n"
        if args[0] == "capture-pane":
            return self.line or prompt
        self.assertEqual(args[:4], ("if-shell", "-F", "-t", "%0"))
        self.assertIn("pane_pid", args[4])
        self.assertIn("cursor_x", args[4])
        self.assertIn("pane_in_mode", args[4])
        text = args[5].split("'")[1]
        self.sent.append(text)
        if text.startswith("cd ") and not self.ignore_cd:
            self.path = text[3:]
        return ""

    def visit(self):
        return picker.PrivateVisit(42, self.item.prompt)

    def test_real_directory_is_required_before_sending_the_prompt(self):
        self.ignore_cd = True
        with self.assertRaises(ValueError):
            self.visit()
        self.assertEqual(self.sent, ["cd " + picker.PRIVATE])

    def test_visit_requires_a_known_idle_workspace(self):
        for line in ("[ Allow once ]", "bash-5.1$ ", "visitor@linux:/other$ ",
                     f"visitor@linux:{picker.ROOT}$ draft"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.line = line
                self.visit()
        self.assertEqual(self.sent, [])

    def test_return_waits_for_prompt_and_preserves_user_input(self):
        visit = self.visit()
        self.tick(6)
        for line in ("[ Allow once ]", "Thinking...", "Agent replied"):
            self.line = line
            self.assertFalse(visit.poll())
            self.tick()
        self.line = f"visitor@linux:{picker.PRIVATE}$ draft"
        with self.assertRaises(ValueError):
            visit.poll()
        self.assertEqual(self.sent, ["cd " + picker.PRIVATE, self.item.prompt])

    def test_exactly_one_round_trip_after_a_redraw(self):
        visit = self.visit()
        self.assertTrue(self.item.prompt.endswith("du -sh ."))
        self.assertEqual(self.path, picker.PRIVATE)
        self.tick(6)
        self.assertFalse(visit.poll())
        self.tick()
        self.assertFalse(visit.poll())
        self.line = "Thinking..."
        self.tick()
        self.assertFalse(visit.poll())
        self.line = ""
        self.tick()
        self.assertFalse(visit.poll())
        self.tick()
        self.assertTrue(visit.poll())
        self.assertEqual(self.sent, ["cd " + picker.PRIVATE, self.item.prompt, "cd " + picker.ROOT])
        self.assertEqual(self.path, picker.ROOT)

    def test_timeout_does_not_queue_a_command(self):
        visit = self.visit()
        self.tick(181)
        with self.assertRaises(ValueError):
            visit.poll()
        self.assertEqual(len(self.sent), 2)

    def test_explanation_depends_on_actual_denial_and_path(self):
        self.assertFalse(any(c.private_visit for c in disk.examples([])))
        path = picker.PRIVATE
        call = dict(status="not_started", verdict="DENY", error=f"required launch path is not readable: {path}")
        self.assertIn("启动目录 private/", workshop.stopped(call))
        self.assertNotIn("启动目录", workshop.stopped(dict(call, error=call["error"] + "2")))
        self.assertNotIn("启动目录", workshop.stopped(dict(call, verdict="DEFER")))
        call["projection"] = {"requested": {"filesystem": {"rules": [{"path": path}]}}}
        self.assertEqual(disk.related(call), ("private",))
        self.assertIn("▶ 私人 private/ 禁止读写", disk.sidebar({}, True, self.item.areas, 15))
