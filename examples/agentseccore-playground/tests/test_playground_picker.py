"""Check keyboard dispatch and per-call evidence without a running tmux server."""

import importlib.util
import io
import json
import os
import pty
import subprocess
import tempfile
import termios
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

PATH = Path(__file__).resolve().parents[1] / "skills/agentseccore-demo/scripts/picker.py"
SPEC = importlib.util.spec_from_file_location("picker", PATH)
picker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(picker)
PROMPT = "visitor@linux:/run/anolisa-task-policy$ "
PANES = f"%3 354 cosh 0 14 {len(PROMPT)} {picker.ROOT}\n%4 400 python3 0 8 0 /\n"


class TestPicker(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"TMUX_PANE": "%4"}))

    def test_arrow_escape_and_enter(self):
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        self.addCleanup(os.close, write)
        os.write(write, b"\x1b[B\x1bOA\x1b[D\x1b[C\x1bOD\x1bOCmd\r\x1b")
        expected = ["down", "up", "menu", "details", "menu", "details", "", ""]
        expected.extend(["enter", "escape"])
        self.assertEqual([picker.keypress(read) for _ in expected], expected)

    def test_plain_request_is_sent_to_only_the_bound_prompt(self):
        run = self.enterContext(
            patch.object(picker, "tmux", side_effect=[PANES, PROMPT + "\n", ""])
        )
        prompt = picker.examples(["awk", "curl"])[1].prompt
        picker.choose(354, prompt)
        self.assertIn("只用 Shell", prompt)
        self.assertIn("curl -q", prompt)
        self.assertTrue(prompt.endswith(picker.disk.HEAD))
        self.assertIn("不重试", prompt)
        self.assertIn("不限地址和端口", picker.examples(["curl"])[1].preview)
        run.assert_called_with(
            "send-keys",
            "-t",
            "%3",
            "-l",
            prompt,
            ";",
            "send-keys",
            "-t",
            "%3",
            "Enter",
            ";",
            "select-pane",
            "-t",
            "%3",
        )

    def test_never_answers_cards_or_sends_into_an_occupied_prompt(self):
        for panes, line in (
            (PANES.replace("354", "353"), PROMPT),
            (PANES.replace("cosh", "bash"), PROMPT),
            (PANES.replace(picker.ROOT, "/other"), PROMPT),
            (PANES.replace("cosh 0", "cosh 1"), PROMPT),
            (PANES.replace("14 ", "14 9"), PROMPT),
            (PANES, PROMPT + "some text"),
            (PANES, "[ Allow once ] [ Always trust ]"),
            (PANES, "visitor@linux:/other$ "),
            (PANES, "⠼ Thinking..."),
        ):
            with (
                self.subTest(line=line),
                patch.object(picker, "tmux", side_effect=[panes, line]) as run,
            ):
                with self.assertRaises(ValueError):
                    picker.choose(354, picker.examples([])[0].prompt)
                for call in run.call_args_list:
                    self.assertIn(call.args[0], {"list-panes", "capture-pane"})

    def test_native_rpm_and_default_bash_prompts(self):
        for prompt in ("[visitor@linux anolisa-task-policy]$ ", "bash-5.1$ "):
            panes = PANES.replace(f"14 {len(PROMPT)}", f"14 {len(prompt)}")
            with patch.object(picker, "tmux", side_effect=[panes, prompt.rstrip(), ""]) as run:
                picker.choose(354, picker.examples([])[0].prompt)
                self.assertEqual(run.call_args.args[0], "send-keys")

    def test_never_submit_a_bash_history_designator(self):
        with (
            patch.object(picker, "tmux", side_effect=[PANES]) as run,
            self.assertRaises(ValueError),
        ):
            picker.choose(354, "用 agentseccore-demo，追加一行 Hello Anolis!，仅保存在本机。")
        self.assertEqual(run.call_count, 1)

    def test_auto_focus_requires_a_fresh_result_and_two_stable_prompt_samples(self):
        focus = picker.ReturnFocus()
        call = dict(ref="a", status="waiting", time=focus.started + 1)
        now = self.enterContext(patch.object(picker.time, "monotonic", return_value=0))
        run = self.enterContext(patch.object(picker, "tmux"))
        focus.observe(dict(call, ref="old", status="verified", time=1), new=True)
        focus.poll(354)
        focus.observe(call, new=True)
        focus.poll(354)
        run.assert_not_called()
        focus.observe(dict(call, status="pending"), new=False)
        run.side_effect = [
            PANES.replace("cosh", "sleep"),
            PANES,
            "Thinking...",
            PANES,
            PROMPT,
            PANES,
            PROMPT,
            "",
        ]
        for tick in range(4):
            now.return_value = tick
            focus.poll(354)
            if tick < 3:
                self.assertNotIn("if-shell", [c.args[0] for c in run.call_args_list])
        action = run.call_args.args
        self.assertEqual(action[:4], ("if-shell", "-F", "-t", "%3"))
        self.assertEqual(action[-1], "select-pane -t %4")
        self.assertIn("pane_active", action[4])
        self.assertIn("cursor_x", action[4])
        self.assertNotIn("send-keys", [c.args[0] for c in run.call_args_list])
        run.reset_mock()
        focus.observe(dict(call, status="verified"), new=False)
        focus.poll(354)
        run.assert_not_called()

    def test_auto_focus_resamples_a_blank_prompt_with_a_stale_cursor(self):
        focus = picker.ReturnFocus()
        now = self.enterContext(patch.object(picker.time, "monotonic", return_value=0))
        focus.arm()
        stale = PANES.replace(f"14 {len(PROMPT)}", "14 13")
        with patch.object(
            picker, "tmux", side_effect=[stale, PROMPT, PANES, PROMPT, PANES, PROMPT, ""]
        ) as run:
            for tick in range(3):
                now.return_value = tick
                focus.poll(354)
                if tick < 2:
                    self.assertTrue(focus.deadline)
                    self.assertFalse(any(c.args[0] == "if-shell" for c in run.call_args_list))
            self.assertEqual(run.call_args.args[-1], "select-pane -t %4")
            self.assertFalse(any(c.args[0] == "send-keys" for c in run.call_args_list))

    def test_auto_focus_cancels_on_input_or_when_the_bound_pane_is_unavailable(self):
        for responses in (
            [PANES, PROMPT + "draft"],
            [PANES.replace("14 ", "14 8"), PROMPT + "draft"],
            [PANES.replace("cosh 0", "cosh 1")],
            [PANES.replace("354", "355")],
            [PANES.replace(picker.ROOT, "/elsewhere")],
            [""],
            [subprocess.TimeoutExpired("tmux", 2)],
        ):
            with (
                self.subTest(responses=responses),
                patch.object(picker, "tmux", side_effect=responses) as run,
            ):
                focus = picker.ReturnFocus()
                focus.arm()
                focus.poll(354)
                self.assertFalse(focus.deadline)
                self.assertTrue(
                    all(c.args[0] in {"list-panes", "capture-pane"} for c in run.call_args_list)
                )

    def test_manual_navigation_and_superseding_calls_cancel_a_pending_focus_change(self):
        for manual in (False, True):
            with self.subTest(manual=manual), patch.object(picker, "tmux") as run:
                focus = picker.ReturnFocus()
                a = dict(ref="a", time=focus.started, status="pending")
                focus.observe(a, new=True)
                if manual:
                    focus.cancel()
                else:
                    focus.observe(dict(a, ref="b", status="waiting"), new=True)
                focus.observe(dict(a, status="verified"), new=False)
                focus.poll(354)
                run.assert_not_called()

    def test_queued_prompt_replaces_prior_output(self):
        lines = picker.evidence({"id": {"execution": "已执行"}}, lambda _: "call-1", 12, "已发送")
        self.assertEqual(lines, ["执行结果  已发送"])

    def test_free_input_changes_only_focus(self):
        with patch.object(picker, "tmux", side_effect=[PANES, ""]) as run:
            picker.choose(354, "")
        run.assert_called_with("select-pane", "-t", "%3")
        self.assertEqual(run.call_count, 2)

    def test_checksums_need_only_sha256sum(self):
        choices = picker.examples(["sha256sum", "figlet"])
        (example,) = [item for item in choices if "一样" in item.title]
        self.assertIn("sha256sum", example.prompt)
        self.assertIn("downloads/alpine-copy.iso", example.prompt)
        self.assertNotIn("|", example.prompt)
        self.assertNotIn("figlet", str(choices))
        self.assertNotIn("sha256sum", str(picker.examples(["figlet"])))

    def test_rules_are_in_the_workspace_not_an_extra_model_turn(self):
        tools = ["du", "find", "mv", "rm", "sha256sum", "curl"]
        self.assertEqual(len(picker.examples(tools)), 11)
        for installed in ([], tools):
            menu = picker.examples(installed)
            self.assertEqual(menu[-1].title, "自由探索")
            self.assertEqual(menu[-1].prompt, "")
            self.assertNotIn("policy.cedar", str(menu))
            self.assertNotIn("这里有哪些权限限制", str(menu))
            self.assertTrue(all(picker.plain_prompt(item.prompt) for item in menu[:-1]))

    def test_tool_choices_and_short_window(self):
        choices = picker.examples(["du", "find", "mv", "rm", "sha256sum", "curl"])
        self.assertGreater(len(choices), len(picker.examples([])))
        self.assertFalse(any(" | rev" in item.prompt for item in picker.examples([])))
        self.assertEqual(choices[-1].prompt, "")
        self.assertNotIn("curl", str(picker.examples(["awk"])))
        self.assertNotIn("awk", str(picker.examples(["curl"])))
        for index, item in enumerate(choices):
            task = item.prompt
            lines = picker.menu(choices, index, 9, "")
            self.assertLessEqual(len(lines), 9)
            self.assertTrue(any(f"▶ {item.title}" in line and item.focus in line for line in lines))
            self.assertIn(item.preview, lines[-2])
            if task:
                self.assertTrue(task.isprintable())
                self.assertNotRegex(task, r"!\S")
                self.assertTrue(task.startswith("用 agentseccore-demo"))
        self.assertTrue(picker.fit("龙" * 40, 80).endswith("…"))

    def test_late_receipt_does_not_replace_latest_or_erase_previous_block(self):
        history = {}
        for i in range(1, 6):
            history[i] = {
                "attempt": f"call-{i}",
                "execution": "未启动" if i == 1 else "等待执行",
                "status": "blocked" if i == 1 else "waiting",
            }
        history[4] = dict(history[4], status="verified", execution="回执已核对")
        transcript = Mock(
            return_value="命令      $ cat hello\n权限意图  读取 hello\n实际申请  读 hello\n"
            "实际授权  读 hello\n执行结果  成功（退出码 0）\n" + "│ content\n" * 12
        )
        lines = picker.evidence(history, transcript, 9, "")
        self.assertEqual(len(lines), 9)
        self.assertIn("退出码 0", lines[4])
        self.assertEqual(lines[-1], "│ content")
        self.assertNotRegex("\n".join(lines), r"call-|回执|未启动")
        self.assertEqual(history[1]["status"], "blocked")
        self.assertEqual(history[4]["status"], "verified")
        transcript.assert_called_once_with(history[5])

    def test_every_choice_reaches_bash_as_one_literal_request_even_on_reselection(self):
        for tools in (["du", "find", "mv", "rm", "sha256sum", "curl"], []):
            for item in picker.examples(tools):
                if not item.prompt:
                    self.assertEqual(picker.menu_prompt(item, "prior"), "")
                    continue
                previous = ""
                for _ in range(3):
                    prompt = picker.menu_prompt(item, previous)
                    self.assertTrue(picker.plain_prompt(prompt), prompt)
                    self.assertNotEqual(previous, prompt)
                    self.assertEqual(prompt.removeprefix("请"), item.prompt)
                    previous = prompt
                    # Replace the two natural language entry words with inert Bash functions.
                    # An unquoted pipe would dispatch a second command and fail this test.
                    bash = 'set -eo pipefail\nfunction 用 { printf "%s" "$*"; }\nfunction 请用 { 用 "$@"; }\n'
                    result = subprocess.run(
                        ["bash", "--noprofile", "--norc", "-c", bash + prompt],
                        capture_output=True,
                        text=True,
                        timeout=2,
                        check=True,
                    )
                    self.assertFalse(result.stderr)
                    self.assertEqual(result.stdout, prompt.split(" ", 1)[1].replace("'", ""))

    def test_unsafe_shell_grammar_fails_before_sending_any_keys(self):
        for tail in (
            "| rev",
            "a && b",
            "; echo",
            "a > b",
            "$(date)",
            "'",
            "*.txt",
            "x\nb",
            "x\rb",
            "!x",
            "a &",
            chr(27),
        ):
            with self.subTest(tail=tail), patch.object(picker, "tmux", return_value=PANES) as run:
                with self.assertRaises(ValueError):
                    picker.choose(354, "用 agentseccore-demo，帮我 " + tail)
                run.assert_called_once()

    def test_policy_stop_is_not_an_empty_call_or_a_later_prompt(self):
        read = picker.ACTIVITY["policy"]
        self.assertEqual(picker.progress_text(read, "idle"), read)
        self.assertNotEqual(picker.progress_text(read, "prompt"), read)
        self.assertNotEqual(picker.progress_text(picker.ACTIVITY["prompt"], "idle"), read)

    def test_returning_from_blank_input_keeps_the_last_execution_accessible(self):
        row = Path(self.enterContext(tempfile.TemporaryDirectory()))
        folder = row / ".demo"
        folder.mkdir()
        (folder / "ready.json").write_text('{"pid":354,"tools":["du"]}')
        events = folder / "events.jsonl"
        events.touch()
        screen = io.StringIO()
        screen.isatty = lambda: True
        self.enterContext(patch.object(picker.sys, "stdin", Mock(fileno=lambda: 31, isatty=lambda: True)))
        self.enterContext(patch.object(picker.sys, "stdout", screen))
        self.enterContext(patch.object(picker.termios, "tcgetattr"))
        self.enterContext(patch.object(picker.termios, "tcsetattr"))
        self.enterContext(patch.object(picker.tty, "setcbreak"))
        self.enterContext(patch.object(picker.os, "get_terminal_size", return_value=(132, 19)))
        self.enterContext(patch.object(picker.select, "select", return_value=([31], [], [])))
        submit = self.enterContext(patch.object(picker, "choose"))

        def keys():
            events.write_text('{"ref":"one"}\n')
            yield ""
            yield "menu"
            yield "escape"
            self.assertIn(picker.FREE_RETURN, screen.getvalue().split("\033[2J")[-1])
            yield "menu"
            yield "details"
            shown = screen.getvalue().split("\033[2J")[-1]
            self.assertIn("真实结果", shown)
            self.assertIn("最近执行详情", shown.splitlines()[-1])
            self.assertNotIn(picker.FREE_RETURN, shown)
            raise EOFError

        self.enterContext(patch.object(picker, "keypress", side_effect=keys()))
        picker.display(row, lambda _: "命令\n权限意图\n实际申请\n实际授权\n执行结果  真实结果")
        submit.assert_called_once_with(354, "")

    def test_unacknowledged_selection_is_bounded_and_late_receipt_can_replace_it(self):
        row = Path(self.enterContext(tempfile.TemporaryDirectory()))
        folder = row / ".demo"
        folder.mkdir()
        (folder / "ready.json").write_text('{"pid":354,"tools":["awk"]}')
        log = folder / "events.jsonl"
        log.touch()
        screen = io.StringIO()
        screen.isatty = lambda: True
        self.enterContext(
            patch.object(picker.sys, "stdin", Mock(fileno=lambda: 31, isatty=lambda: True))
        )
        self.enterContext(patch.object(picker.sys, "stdout", screen))
        self.enterContext(patch.object(picker.termios, "tcgetattr"))
        self.enterContext(patch.object(picker.termios, "tcsetattr"))
        self.enterContext(patch.object(picker.tty, "setcbreak"))
        self.enterContext(patch.object(picker.os, "get_terminal_size", return_value=(100, 12)))
        self.enterContext(patch.object(picker.time, "monotonic", side_effect=[1.0, 2.0, 7.0]))
        self.enterContext(patch.object(picker.select, "select", return_value=([31], [], [])))
        submit = self.enterContext(patch.object(picker, "choose"))

        def input_steps():
            yield "enter"
            self.assertIn(picker.SENDING, screen.getvalue())
            yield ""
            self.assertIn(picker.NO_ACK, screen.getvalue())
            self.assertNotRegex(screen.getvalue(), "本人拒绝|本人取消|命令未启动")
            (folder / "activity.json").write_text(
                json.dumps({"previous": "", "time": 2**62, "stage": "prompt"})
            )
            yield ""
            self.assertIn(picker.ACTIVITY["prompt"], screen.getvalue())
            log.write_text('{"ref":"one"}\n')
            yield ""
            self.assertIn("真实结果", screen.getvalue())
            yield "details"
            self.assertIn("详情 1/1", screen.getvalue())
            yield "menu"
            (folder / "activity.json").write_text(
                json.dumps({"previous": "one", "time": 2**62, "stage": "policy"})
            )
            yield ""
            yield "details"
            last = screen.getvalue().split("\033[2J")[-1]
            self.assertIn("已核对工作区的默认策略", last)
            self.assertIn("规则规定了权限上限", last)
            self.assertNotIn("真实结果", last)
            raise EOFError

        self.enterContext(patch.object(picker, "keypress", side_effect=input_steps()))
        picker.display(row, lambda _: "命令\n权限意图\n实际申请\n实际授权\n执行结果  真实结果")
        submit.assert_called_once()
        self.assertIn("← 示例 · → 最近执行详情", screen.getvalue())

    def test_horizontal_arrows_keep_menu_selection_and_never_submit(self):
        row = Path(self.enterContext(tempfile.TemporaryDirectory()))
        data = row / ".demo"
        data.mkdir()
        (data / "ready.json").write_text('{"pid":354, "tools":["awk","curl"]}')
        log = data / "events.jsonl"
        log.touch()
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        keys = self.enterContext(os.fdopen(slave))
        screen = io.StringIO()
        screen.isatty = lambda: True
        self.enterContext(patch.object(picker.sys, "stdin", keys))
        self.enterContext(patch.object(picker.sys, "stdout", screen))
        self.enterContext(patch.object(picker.os, "get_terminal_size", return_value=(80, 9)))
        submit = self.enterContext(patch.object(picker, "choose"))
        read = picker.keypress
        cbreak = picker.tty.setcbreak

        def start(fd):
            cbreak(fd)
            os.write(master, b"\x1b[C\x1b[D\x1b[B\x1bOC\x1bOD\x1b[B\x1b[C\x1b[B\x1b[C\x1b[D")

        frames = []
        poll = picker.select.select

        def wait_for_keys(*args):
            ready = poll(*args)
            if not ready[0]:
                raise EOFError
            return ready

        def step(fd):
            frames.append(screen.getvalue().split("\033[2J")[-1])
            if len(frames) == 4:
                log.write_text('{"ref":"current"}\n')
            return read(fd)

        self.enterContext(patch.object(picker.tty, "setcbreak", side_effect=start))
        self.enterContext(patch.object(picker.select, "select", side_effect=wait_for_keys))
        self.enterContext(patch.object(picker, "keypress", side_effect=step))
        output = "命令\n权限意图\n实际申请\n实际授权\n执行结果\n" + "│ data\n" * 10
        picker.display(row, lambda _: output)
        self.assertIn("还没有执行记录", frames[1])
        self.assertIn("▶ 镜像还能重新下载吗？", frames[3])
        self.assertIn("执行结果", frames[4])
        self.assertIn("→ 最近执行详情", frames[4].splitlines()[-1])
        self.assertIn("▶ 镜像还能重新下载吗？", frames[5])
        self.assertIn("1/2", frames[7])
        self.assertIn("↑ ↓ 翻页", frames[7].splitlines()[-1])
        self.assertIn("2/2", frames[8])
        self.assertNotIn("详情 1/1", frames[8])
        self.assertEqual(frames[8], frames[9])
        self.assertEqual(frames[6], screen.getvalue().split("\033[2J")[-1])
        submit.assert_not_called()

    def test_keyboard_to_request_on_a_real_terminal(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        data = root / ".demo"
        data.mkdir()
        event_log = data / "events.jsonl"
        event_log.touch()
        (data / "ready.json").write_text('{"pid":354, "tools":["awk","curl"]}')
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        keys = self.enterContext(os.fdopen(slave))
        baseline = termios.tcgetattr(slave)
        screen = io.StringIO()
        screen.isatty = lambda: True
        self.enterContext(patch.object(picker.sys, "stdin", keys))
        self.enterContext(patch.object(picker.sys, "stdout", screen))
        self.enterContext(patch.object(picker.os, "get_terminal_size", return_value=(80, 9)))
        cbreak = picker.tty.setcbreak

        def start(fd):
            cbreak(fd)
            os.write(master, b"\x1b[B\r")

        def submit(pid, prompt):
            event_log.unlink()

        self.enterContext(patch.object(picker.tty, "setcbreak", side_effect=start))
        send = self.enterContext(patch.object(picker, "choose", side_effect=submit))
        picker.display(root, str)
        send.assert_called_once_with(354, picker.examples(["awk", "curl"])[1].prompt)
        self.assertIn("▶ 镜像还能重新下载吗？", screen.getvalue())
        # Darwin sets PENDIN transiently when restoring canonical mode.
        restored = termios.tcgetattr(slave)
        restored[3] &= ~getattr(termios, "PENDIN", 0)
        self.assertEqual(restored, baseline)
