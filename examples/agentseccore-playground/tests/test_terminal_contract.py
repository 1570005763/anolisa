"""What a participant can see in a small lower pane, after terminal clipping."""

import copy
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "skills/agentseccore-demo/scripts"
sys.path.insert(0, str(SCRIPTS))
import picker
import workshop

sys.path.pop(0)

SIZES = ((80, 9), (100, 8))
DECISION = "abcde123-4fed-4000-bbbb-00aabbccddee"
RECEIPT = "98765fed-c012-4000-aaaa-001122334455"


def permissions(target: str, write: bool) -> dict:
    rights = ["read", "write"] if write else ["read"]
    rule = {"path": str(workshop.ROOT / target), "rights": rights, "effect": "allow"}
    return {"filesystem": {"default": "deny", "rules": [rule]}, "network": {"mode": "off"}}


def invocation(verdict: str, waiting: bool = False) -> dict:
    publish, protect = verdict == "STEP_UP", verdict == "MODIFY"
    target = "samples/colors.txt" if protect else "trash/notes.txt"
    path = workshop.ROOT / target
    scope = "trash" if publish else target
    text = "indigo" if protect else "Hello Anolis!"
    write = publish or protect
    call = {
        "attempt": "call-2",
        "ref": "current",
        "tool": "shell",
        "command": f"printf '%s\\n' '{text}' >> {path}" if write else f"cat -- {path}",
        "decision": DECISION,
        "gate": "ask" if publish else "allow",
        "execution": "等待本人审批" if publish else "等待执行",
        "status": "waiting",
        "summary": [] if write else [f"file.read {target}", "process.spawn cat"],
        "intent_excerpt": f'候选 Cedar 摘录  permit … Action::"file.write" … resource.path == "{path}"',
        "projection": {
            "decision": DECISION,
            "verdict": verdict,
            "requested": permissions(scope, write),
            "effective": permissions(scope, publish),
        },
    }
    if waiting:
        return call
    output = {
        "STEP_UP": "linux-sandbox: warning: pre-existing hardlinks in writable paths may "
        "modify files outside write grants; writable paths are not scanned for hardlinks; continuing",
        "MODIFY": f"/bin/bash: line 2: {path}: Read-only file system",
        "ALLOW": "Hello Anolis!\n",
    }[verdict]
    return dict(
        call,
        status="verified",
        verdict=verdict,
        execution="已执行",
        started=True,
        exit=int(protect),
        observed_exit=int(protect),
        receipt=RECEIPT,
        approval=True if publish else None,
        output=output,
        preview=output,
        changes=[f"{target}  无 → 14 bytes"] if publish else [],
    )


class TerminalContract(unittest.TestCase):
    def screen(self, call: dict, width: int, height: int) -> str:
        previous = {"attempt": "call-1", "status": "verified", "execution": "已执行"}
        history = {"previous": previous, "current": call}
        lines = picker.evidence(history, workshop.transcript, height, "", width=width)
        self.assertLessEqual(len(lines), height)
        return "\n".join(picker.fit(line, width) for line in lines)

    def test_menu_preview_keeps_target_and_contents(self) -> None:
        choices = picker.examples(["du", "sha256sum", "find", "mv", "rm", "curl"])
        for index, option in enumerate(choices):
            with self.subTest(title=option.title):
                lines = picker.menu(choices, index, 9, "")
                self.assertLessEqual(len(lines), 9)
                visible = [picker.fit(line, 80) for line in lines]
                selected = [line for line in visible if "▶" in line]
                self.assertEqual(len(selected), 1)
                self.assertIn(option.title, selected[0])
                self.assertIn(option.focus, selected[0])
                self.assertIn(option.preview, visible[-2])
                self.assertNotRegex(
                    "\n".join(visible),
                    r"用 Shell|agentseccore-demo|Cedar|ASCII|UTF8|curl|awk|qrencode|rev",
                )
                if "curl -q" in option.task:
                    self.assertIn("不限地址和端口", option.preview)
                if "rm " in option.task:
                    self.assertIn(option.task.split()[-1], option.preview)

    def test_local_and_network_tasks_are_independent_and_visible_together(self) -> None:
        choices = picker.examples(["du", "curl"])
        for index in (0, 1):
            body = "\n".join(picker.menu(choices, index, 8, ""))
            self.assertIn("只读盘点", body)
            self.assertIn("联网需确认", body)
        self.assertIn("du -sh downloads/ cache/", choices[0].task)
        self.assertNotIn("http", choices[0].task)
        self.assertTrue(choices[1].task.endswith(picker.disk.HEAD))
        self.assertIn(" -I ", choices[1].task)
        self.assertNotIn("downloads/", choices[1].task)

    def assert_participant_view(self, view: str) -> None:
        self.assertNotRegex(
            view,
            r"call-\d+|PDP|STEP_UP|MODIFY|ALLOW|DENY|DEFER|此前|上一次|回执|调用编号|硬链接|hardlinks|沙箱提示|Hook |F[23]|候选 Cedar|file\.read|process\.spawn",
        )
        for identifier in (DECISION, RECEIPT):
            self.assertNotIn(identifier[:8], view)
        self.assertEqual(
            [line.split()[0] for line in view.splitlines() if not line.startswith((" ", "│"))],
            ["命令", "权限意图", "实际申请", "实际授权", "执行结果"],
        )

    def test_waiting_distinguishes_policy_from_host(self) -> None:
        for verdict in ("ALLOW", "STEP_UP", "MODIFY"):
            with self.subTest(verdict=verdict):
                view = self.screen(invocation(verdict, waiting=True), 80, 9)
                self.assert_participant_view(view)
                if verdict == "STEP_UP":
                    self.assertIn("实际授权  ? 等待你批准 · 仅限本次", view)
                    self.assertIn("AgentSecCore", view)
                    self.assertIn("Allow once", view)
                    self.assertIn("Deny", view)
                else:
                    self.assertIn("实际授权  尚未确认", view)
                    self.assertNotIn("批准", view)

    def test_rejected_card_drops_proposed_access_before_late_confirmation(self):
        for action, label in (("denied", "本人拒绝"), ("cancelled", "本人取消")):
            call = dict(
                invocation("STEP_UP", waiting=True),
                status="pending",
                output=f"Tool call denied: User {action} this operation",
            )
            view = self.screen(call, 132, 19)
            self.assertIn("实际申请  读写 trash/（目录）", view)
            self.assertNotRegex(view, "预计|拟授予|本次已批准")
            if action == "denied":
                self.assertIn("实际授权  未生效（命令未启动）", view)
                self.assertIn("执行结果  本人拒绝，命令未启动", view)
                self.assertNotIn("待确认", view)
            else:
                self.assertIn("实际授权  未获批准", view)
                self.assertIn("执行结果  本人取消，执行状态待确认", view)
                self.assertNotRegex(view, "本人拒绝|命令未启动")
            call.update(status="not_started", started=False, execution=label, receipt=RECEIPT)
            final = self.screen(call, 132, 19)
            self.assertIn("实际授权  未生效（命令未启动）", final)
            if action == "denied":
                self.assertEqual(view, final)

    def test_only_an_explicit_card_denial_can_claim_nonexecution_before_a_receipt(self):
        call = dict(invocation("STEP_UP", waiting=True), status="pending")
        message = "Tool call denied: User denied this operation"
        for data in (
            dict(output=message, preview=message, observed_exit=0),
            dict(output=message, gate="allow"),
            dict(output=message + " is sample text"),
            dict(output="Tool call denied: Approval request is still pending"),
            dict(output="approval timed out: 30s"),
            dict(output="Interrupted by user"),
        ):
            with self.subTest(data=data):
                view = self.screen(dict(call, **data), 132, 19)
                self.assertNotRegex(view, "本人拒绝|命令未启动")
                if "preview" in data:
                    self.assertIn(message, view)

    def test_network_previews_reserve_navigation_and_keep_raw_responses(self):
        standard = (
            "-\n  branch: v3.21\n  arch: x86_64\n  version: 3.21.17\n"
            "  flavor: alpine-standard\n  file: alpine-standard-3.21.17-x86_64.iso\n"
        )
        other = standard.replace("standard", "minirootfs").replace("3.21.17", "3.21.16")
        headers = "HTTP/2 200\n" + "x-cache: HIT\n" * 24 + "content-length: 256901120"
        for command, response, expected, hidden in (
            (picker.disk.INDEX, other * 5 + standard, "alpine-standard-3.21.17", "minirootfs"),
            (picker.disk.HEAD, headers, "HTTP/2 200", "x-cache: HIT"),
        ):
            call = dict(invocation("STEP_UP"), command=command, preview=response)
            for width, height in ((80, 7), (100, 8), (118, 9), (132, 19)):
                with self.subTest(command=command, width=width):
                    main, _ = picker.columns(width, height)
                    view = self.screen(call, main, height - 1)
                    self.assertIn(expected, view)
                    self.assertNotIn(hidden, view)
                    self.assertIn("执行结果", view)
                    page = picker.details(call, workshop.transcript, main, height, 0)
                    total = int(page[0].split("/")[1].split()[0])
                    raw = "\n".join(
                        line
                        for n in range(total)
                        for line in picker.details(call, workshop.transcript, main, height, n)[1:]
                    )
                    self.assertIn(expected, raw)
                    self.assertIn(hidden, raw)
                    self.assertEqual(raw.count(hidden), response.count(hidden))
            error = dict(call, exit=22, observed_exit=22, preview="curl: (22) HTTP 404")
            self.assertIn("curl: (22) HTTP 404", self.screen(error, 132, 19))
            self.assertNotIn("官网标准版", self.screen(error, 132, 19))
            self.assertIn("content-length" if command == picker.disk.HEAD else "version: 3.21.17",
                          self.screen(call, 132, 19))

    def test_version_answer_uses_only_the_current_standard_iso_record(self):
        option, = [c for c in picker.examples(["curl"]) if c.task.endswith(picker.disk.INDEX)]
        self.assertTrue(picker.plain_prompt(option.prompt))
        self.assertIn("模拟镜像设定为 3.21.3", option.preview)
        self.assertIn("本次只查官网，未检查本地文件", option.prompt)
        standard = (
            "-\n  branch: v3.21\n  arch: x86_64\n  version: 3.21.17\n"
            "  flavor: alpine-standard\n  file: alpine-standard-3.21.17-x86_64.iso\n"
        )
        other = standard.replace("standard", "virt").replace("3.21.17", "3.21.16")
        call = dict(invocation("STEP_UP"), command=picker.disk.INDEX, preview=other + standard)
        for w, h in SIZES:
            view = self.screen(call, w, h)
            self.assertIn("模拟设定 3.21.3 · 官网标准版 3.21.17", view)
            self.assertIn("官网较新", view)
        for v, expected in (("3.21.3", "版本相同"), ("3.21.2", "模拟设定较新")):
            sample = standard.replace("3.21.17", v)
            self.assertIn(expected, self.screen(dict(call, preview=sample), 132, 19))
        self.assertIn("alpine-virt-3.21.16", workshop.transcript(call))
        for response in (
            other, standard + standard, standard.replace("v3.21", "v3.22"),
            standard.replace("x86_64", "aarch64"), standard.split("  file:")[0],
            standard.replace("version: 3.21.17", "version: 3.21.4"),
        ):
            with self.subTest(response=response):
                view = self.screen(dict(call, preview=response), 132, 19)
                self.assertIn("官网标准版 未确认", view)
                self.assertNotRegex(view, "较新|版本相同")
        for data in (
            dict(command=picker.disk.HEAD), dict(exit=22), dict(started=False, exit=None),
            dict(status="pending", started=None, exit=None, approval=None),
        ):
            self.assertNotIn("官网标准版", self.screen(dict(call, **data), 132, 19))

    def test_free_input_and_progress_clear_existing_result(self) -> None:
        records = {"current": invocation("STEP_UP")}
        for notice in (picker.FREE, *picker.ACTIVITY.values()):
            lines = picker.evidence(records, workshop.transcript, 9, notice, width=80)
            self.assertEqual(len(lines), 1)
            self.assertIn(notice, lines[0])
            self.assertNotRegex(lines[0], r"call-|此前|上一次|printf|14 bytes")

    def test_output_does_not_wait_for_receipt(self) -> None:
        call = dict(
            invocation("ALLOW", waiting=True),
            execution="工具已返回",
            status="pending",
            observed_exit=0,
            output="Hello Anolis!",
        )
        view = self.screen(call, 100, 8)
        self.assert_participant_view(view)
        self.assertIn("Hello Anolis!", view)
        self.assertIn("入口退出码 0", view)
        self.assertIn("实际授权  尚未确认", view)
        self.assertNotIn("成功", view)
        call.update(status="unverified", reason=DECISION)
        view = self.screen(call, 100, 8)
        self.assert_participant_view(view)
        self.assertIn("Hello Anolis!", view)
        self.assertIn("实际授权  记录不一致", view)

    def test_qr_output_is_intact_in_both_standard_views(self):
        rows = ["█" * 29] + ["█" * i + " " * (29 - i) for i in range(1, 14)] + ["█" * 29]
        call = dict(
            invocation("ALLOW"), command="qrencode -t UTF8 'Hello Anolis'", preview="\n".join(rows)
        )
        for body in (
            self.screen(call, 132, 19).splitlines(),
            picker.details(call, workshop.transcript, 132, 19, 0),
        ):
            self.assertEqual([line.split("│ ")[1] for line in body if "│ " in line], rows)
            self.assertIn("执行结果", "\n".join(body))
        self.assertIn("放大", self.screen(call, 80, 9))
        self.assertIn("放大", picker.details(call, workshop.transcript, 80, 9, 0)[0])
        narrow = picker.details(call, workshop.transcript, 70, 15, 0)
        self.assertEqual([line.removeprefix("│ ") for line in narrow], rows)

    def test_details_wrap_long_commands_and_preserve_real_output(self) -> None:
        call = invocation("STEP_UP")
        call["command"] += " " * 32 + "文件名" * 160 + "END"
        call["preview"] += "\n" + "x" * 180 + "last line"

        def page(index: int) -> list[str]:
            return picker.details(call, workshop.transcript, 80, 9, index)

        count = int(page(0)[0].split("/")[1].split()[0])
        self.assertGreater(count, 1)
        self.assertEqual(page(-1), page(count - 1))
        self.assertEqual(page(count), page(0))
        body = []
        for index in range(count):
            lines = page(index)
            self.assertLessEqual(len(lines), 9)
            self.assertIn("翻页", lines[0])
            self.assertTrue(all(picker.fit(line, 80) == line for line in lines))
            body.extend(lines[1:])
        self.assertEqual("".join(body), workshop.transcript(call).replace("\n", ""))
        self.assertIn(call["command"], "".join(body))
        self.assertIn("x" * 180 + "last line", "".join(body))
        self.assertNotRegex("".join(body), r"hardlinks|PDP|STEP_UP|call-2|回执")
        self.assertNotIn(DECISION[:8], "".join(body))
        self.assertNotIn(RECEIPT[:8], "".join(body))

    def test_verified_outcome_survives_clipping_and_history(self) -> None:
        for width, height in (*SIZES, (244, 26)):
            for verdict in ("ALLOW", "STEP_UP", "MODIFY"):
                with self.subTest(verdict=verdict, width=width, height=height):
                    call = invocation(verdict)
                    visible = self.screen(call, width, height)
                    self.assert_participant_view(visible)
                    self.assertIn(f"退出码 {call['exit']}", visible)
                    if verdict == "ALLOW":
                        self.assertIn("实际授权  ✓ 直接允许 · 读 trash/notes.txt", visible)
                        self.assertIn("cat", visible)
                        self.assertIn("Hello Anolis!", visible)
                        self.assertIn("读取 trash/notes.txt", visible)
                        self.assertIn("启动 cat", visible)
                    elif verdict == "STEP_UP":
                        self.assertIn("printf", visible)
                        self.assertIn("trash/notes.txt", visible)
                        self.assertIn("14 bytes", visible)
                        self.assertIn("实际授权  ✓ 本次已批准 · 读写 trash/（目录）", visible)
                    else:
                        self.assertIn("实际申请  读写 samples/colors.txt", visible)
                        self.assertIn("实际授权  ◐ 权限已收窄 · 读 samples/colors.txt", visible)
                        self.assertIn("AgentSecCore", visible)
                        self.assertIn("Linux 沙箱阻止写入", visible)
                        self.assertIn("失败", visible)

    def test_decision_is_independent_of_exit_code(self) -> None:
        call = invocation("ALLOW")
        call.update(exit=1, observed_exit=1, output="bad input", preview="bad input")
        view = self.screen(call, 100, 9)
        self.assertIn("✓ 直接允许", view)
        self.assertIn("退出码 1", view)
        call = invocation("MODIFY")
        call.update(exit=0, observed_exit=0, output="", preview="")
        view = self.screen(call, 100, 9)
        self.assertIn("◐ 权限已收窄", view)
        self.assertIn("退出码 0", view)
        self.assertNotIn("阻止写入", view)

    def test_adjustment_requires_evidence_of_removed_access(self) -> None:
        call = invocation("MODIFY")
        projection = call["projection"]
        projection["effective"] = copy.deepcopy(projection["requested"])
        self.assertIn("◐ 策略已调整", workshop.grant(call))
        projection["requested"]["filesystem"]["rules"].append(
            permissions("samples", True)["filesystem"]["rules"][0]
        )
        projection["effective"] = permissions("samples", True)
        self.assertNotIn("权限已收窄", workshop.grant(call))
        projection["requested"]["network"]["mode"] = "full"
        self.assertIn("权限已收窄", workshop.grant(call))
        call.update(status="pending", started=None, receipt=None)
        self.assertNotIn("权限已收窄", workshop.grant(call))

    def test_approved_call_can_also_have_a_reduced_scope(self) -> None:
        call = invocation("STEP_UP")
        call["projection"]["requested"]["network"]["mode"] = "full"
        self.assertIn(
            "✓ 本次已批准 · 权限已收窄 · 读写 trash/（目录） · 网络关闭", workshop.grant(call)
        )
        call["status"] = "unverified"
        self.assertEqual(workshop.grant(call), "记录不一致，无法确认")

    def test_only_exact_advisory_is_removed_from_both_views(self) -> None:
        call = invocation("STEP_UP")
        raw = call["preview"]
        self.assertEqual(raw, picker.NOTICE)
        for sequence in (
            raw,
            raw + "\n" + raw,
            "first\r\n" + raw + "\r\nlast",
            raw + "\nreal warning",
        ):
            current = dict(call, output=sequence, preview=sequence)
            before = copy.deepcopy(current)
            for screen in (
                self.screen(current, 132, 26),
                "\n".join(picker.details(current, workshop.transcript, 244, 48, 0)),
            ):
                self.assert_participant_view(screen)
                self.assertIn("14 bytes", screen)
                self.assertIn("退出码 0", screen)
                for line in sequence.splitlines():
                    if line != raw:
                        self.assertIn(line, screen)
            self.assertEqual(before, current)
        self.assertIn(raw + " changed", workshop.transcript(dict(call, preview=raw + " changed")))
        self.assertIn(raw, workshop.transcript(dict(call, tool="read_file")))

    def test_preserve_real_output_after_notice_and_raw_diagnostics(self) -> None:
        call = invocation("STEP_UP")
        sequence = picker.NOTICE + "\nfirst real line\nwarning: still important\n"
        call.update(preview=sequence, output=sequence, changes=[])
        screen = self.screen(call, 132, 26)
        self.assert_participant_view(screen)
        self.assertIn("first real line", screen)
        self.assertIn("warning: still important", screen)
        self.assertIn("first real line", self.screen(call, 80, 8))
        self.assertEqual(screen, "\n".join(picker.details(call, workshop.transcript, 244, 48, 0)))
        self.assertEqual(call["output"], sequence)
        self.assertEqual(call["receipt"], RECEIPT)
        self.assertEqual(call["projection"]["decision"], DECISION)

    def test_plain_language_distinguishes_denial_approval_and_nonexecution(self) -> None:
        call = invocation("STEP_UP", waiting=True)
        for approval, status in (
            (None, "本人取消"),
            (False, "本人拒绝"),
            (None, "Cosh 启动前阻止"),
            (None, "审批超时"),
        ):
            no_start = dict(
                call, status="not_started", execution=status, started=False, approval=approval
            )
            screen = self.screen(no_start, 100, 9)
            self.assert_participant_view(screen)
            self.assertIn(status, screen)
            self.assertNotIn("本次已批准", screen)
            self.assertIn("实际授权  未生效", screen)
            self.assertNotIn("等待你批准", screen)
        for verdict, label in (("DENY", "策略拒绝"), ("DEFER", "策略暂未决定")):
            stopped = dict(
                call,
                projection=dict(call["projection"], verdict=verdict),
                gate="block",
                status="blocked",
                execution="未启动",
                started=False,
                output="internal " + DECISION,
            )
            for visible in (
                self.screen(stopped, 100, 9),
                "\n".join(picker.details(stopped, workshop.transcript, 120, 28, 0)),
            ):
                self.assert_participant_view(visible)
                self.assertIn("AgentSecCore " + label, visible)
                icon = "✗" if verdict == "DENY" else "…"
                self.assertIn(f"实际授权  {icon} {label} · 未授予", visible)

    def test_nonzero_exit_can_be_an_ordinary_result(self) -> None:
        for command, output in (
            ("diff work/plan.txt work/checklist.txt", "1a2\n> extra line"),
            ("grep missing work/plan.txt", ""),
        ):
            call = dict(invocation("ALLOW"), command=command, preview=output, exit=1, observed_exit=1)
            view = self.screen(call, 132, 19)
            self.assertIn("命令已结束（退出码 1）", view)
            self.assertIn("> extra line" if output else "无标准输出", view)
            self.assertNotRegex(view, "执行失败|拦截|沙箱阻止")

    def test_ambiguous_failure_does_not_invent_an_enforcer(self) -> None:
        call = invocation("MODIFY")
        for output in (
            "Permission denied",
            "/bin/bash: /other: Read-only file system",
            "bad input",
        ):
            view = self.screen(dict(call, preview=output), 132, 12)
            self.assert_participant_view(view)
            self.assertIn(output, view)
            self.assertIn("无法确认", view)
            self.assertNotIn("沙箱阻止", view)
        missing = dict(
            invocation("ALLOW"), preview="bash: abc: command not found", exit=127, observed_exit=127
        )
        view = self.screen(missing, 80, 9)
        self.assertIn("Shell 找不到命令", view)
        self.assertNotIn("拦截", view)

    def test_unverified_envelope_never_prints_another_decision(self) -> None:
        call = invocation("ALLOW", waiting=True)
        call.update(
            status="unverified",
            output="ShellCommandCompleted evidence\ncommand: execute "
            + RECEIPT
            + "\nbounded_output_summary:\nnot ours",
        )
        for view in (
            self.screen(call, 120, 12),
            "\n".join(picker.details(call, workshop.transcript, 120, 12, 0)),
        ):
            self.assert_participant_view(view)
            self.assertNotIn("not ours", view)
            self.assertIn("无法确认", view)
