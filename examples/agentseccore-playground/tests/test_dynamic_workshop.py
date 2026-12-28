"""Local protocol checks. No model, OS enforcement, network access or managed credentials."""

import json
import os
import sys
import tempfile
import unittest
from concurrent.futures import wait
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "skills/agentseccore-demo/scripts"
sys.path.insert(0, str(SCRIPTS))
import demo
import extension
import observer
import workshop

sys.path.pop(0)
START = demo.timestamp_ns("2026-12-17T02:20:00.000001+00:00")
SAMPLE = str(observer.ROOT / "work/hello.txt")


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def perms(write, path=SAMPLE):
    rule = {"effect": "allow", "path": path, "rights": ["read", "write"] if write else ["read"]}
    return {"filesystem": {"default": "deny", "rules": [rule]}, "network": {"mode": "off"}}


def hook(command, identifier="one", tool="shell", post=None):
    data = {
        "session_id": "session",
        "run_id": "turn",
        "tool_use_id": identifier,
        "timestamp": "2026-12-17T02:20:00.000001Z",
        "cwd": str(observer.ROOT),
        "tool_input": {"command": command} if tool in observer.SHELL else {"file_path": command},
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
    }
    if post is not None:
        data.update(hook_event_name="PostToolUse", tool_response={"llmContent": post})
    return data


def wrapped(identifier):
    return f"/usr/bin/agent-sec-cli --socket /run/asc.sock sandbox hook execute {identifier}"


def receipt(identifier, verdict="ALLOW", code=0, started=True, approval=None):
    return {
        "event_id": "receipt-" + identifier,
        "uid": os.getuid(),
        "verdict": verdict,
        "timestamp": "2026-12-17T03:27:04.000045+00:00",
        "details": {
            "principal": {"agentType": "cosh"},
            "decision_id": identifier,
            "host_finished": not started,
            "approval": approval,
            "result": {"exit_code": code, "started": started},
        },
    }


class DynamicTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(StringIO()))
        self.row = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in (".demo", "report", "private", *observer.DIRECTORIES):
            (self.row / name).mkdir()
        (self.row / "work/hello.txt").write_text("Hello\n")
        self.enterContext(patch.object(observer.time, "time_ns", return_value=START + 5000))
        inventory = observer.inventory
        self.enterContext(
            patch.object(observer, "inventory", side_effect=lambda: inventory(self.row))
        )
        self.events = []
        self.query = self.enterContext(
            patch.object(demo, "query_receipts", return_value=self.events)
        )
        self.enterContext(patch.object(demo, "common", SimpleNamespace(require=check), create=True))
        self.session = workshop.Session(
            demo,
            SimpleNamespace(pw_uid=os.getuid()),
            self.row,
            "policy",
            "binding",
            self.row / "report",
        )
        self.addCleanup(self.session.close)

    def start(self, identifier, command, verdict="ALLOW", write=False, path=SAMPLE, effective=None):
        request = hook(command, identifier)
        gate = {"STEP_UP": "ask", "DENY": "block", "DEFER": "block"}.get(verdict, "allow")
        reply = {"decision": gate, "systemMessage": "from guard"}
        if gate != "block":
            reply["hookSpecificOutput"] = {"tool_input": {"command": wrapped(identifier)}}
        pre = observer.observation(
            request,
            reply,
            {
                "decision": identifier,
                "verdict": verdict,
                "requested": perms(write, path),
                "effective": None if gate == "block" else effective or perms(write, path),
            },
        )
        self.session.begin(pre)
        return pre["ref"]

    def finish(self, identifier, output=""):
        post = observer.observation(hook(wrapped(identifier), identifier, post=output))
        self.session.post(post)

    def poll(self):
        for ref in self.session.pending:
            self.session.pending[ref] = 0
        self.session.poll()
        # Drain this batch only. The observer must handle failed queries itself.
        _, pending = wait(self.session.queries.values(), timeout=2)
        self.assertFalse(pending)
        self.session.poll()

    def latest(self):
        return json.loads((self.row / ".demo/latest.json").read_text())

    def test_progress_and_context_are_separate_and_never_copy_prompts(self):
        with (
            patch.dict(os.environ, {"ASC_DEMO_OBSERVER": "1"}),
            patch.object(observer, "send", return_value={"context": "ok"}) as send,
        ):
            payload = {
                "hook_event_name": "UserPromptSubmit",
                "prompt": "刚才的回执 上手说明 策略 secret",
            }
            self.assertEqual(observer.observe_hook(payload), {"context": "ok"})
            send.assert_called_once_with(
                {"phase": "context", "receipt": True, "policy": True, "guide": True, "fixtures": {}}
            )
            send.reset_mock()
            self.assertEqual(observer.observe_hook({"hook_event_name": "Stop"}), {})
            send.assert_called_once_with({"phase": "activity", "stage": "idle"})
            send.side_effect = OSError("observer absent")
            self.assertEqual(observer.observe_hook(payload)["decision"], "block")

    def test_tour_refreshes_without_history_or_a_shell_invocation(self):
        prompts = [
            "这个磁盘清理 Playground 怎么体验？请简单介绍一下怎么操作。",
            "还有哪些玩法",
            "我还能试什么？",
            "接下来可以做什么？",
        ]
        target = self.row / "cache/old.tmp"
        target.touch()
        os.utime(target, (0, 0))
        with patch.object(observer, "send", side_effect=lambda payload: payload):
            for question in prompts:
                req = observer.observe_hook(
                    {"hook_event_name": "UserPromptSubmit", "prompt": question}
                )
                self.assertTrue(req["guide"])
                self.assertEqual(req["fixtures"], {"cache/old.tmp": "expired"})
                self.assertNotIn(question, str(req))
            target.unlink()
            req = observer.observe_hook(
                {"hook_event_name": "UserPromptSubmit", "prompt": prompts[0]}
            )
            self.assertEqual(req["fixtures"], {})
            self.assertFalse(self.session.calls)
            with patch.object(observer, "inventory", return_value=None):
                req = observer.observe_hook(
                    {"hook_event_name": "UserPromptSubmit", "prompt": prompts[0]}
                )
                self.assertIsNone(req["fixtures"])

    def test_guard_rejects_all_native_file_tools_without_reading_their_arguments(self):
        groups = extension.installed_hooks()["PreToolUse"]
        self.assertFalse(groups[0]["hooks"][0]["fail_open"])
        for tool in (
            "read_file",
            "read_many_files",
            "edit",
            "write_file",
            "grep",
            "glob",
            "list_directory",
        ):
            self.assertRegex(tool, groups[0]["matcher"])
            self.assertNotRegex(tool, groups[1]["matcher"])
            self.assertEqual(observer.observe_hook(hook("work/a", tool=tool))["decision"], "block")
        self.assertNotRegex("shell", groups[0]["matcher"])

    def test_menu_experiment_does_not_predict_a_decision_or_replay_evidence(self):
        from disk import examples

        tools = ["du", "find", "sha256sum", "curl", "rm", "mv"]
        for choice in examples(tools):
            if not choice.prompt:
                continue
            for prefix in ("", "请"):
                payload = {"hook_event_name": "UserPromptSubmit", "prompt": prefix + choice.prompt}
                with patch.object(observer, "send") as send:
                    observer.observe_hook(payload)
                    send.assert_called_once_with({"phase": "context", "experiment": True})
            if choice.private_visit:
                self.assertNotRegex(choice.prompt, "拒绝|策略|权限|不可读")
        payload = {
            "hook_event_name": "UserPromptSubmit",
            "prompt": "用 agentseccore-demo，核对上次 Shell 的回执",
        }
        with patch.object(observer, "send") as send:
            observer.observe_hook(payload)
            self.assertTrue(send.call_args.args[0]["receipt"])

    def test_free_input_and_menu_do_not_share_execution_instructions(self):
        from disk import CURL, HEAD, examples

        def context(prompt, tools):
            event = {"hook_event_name": "UserPromptSubmit", "prompt": prompt}
            with patch.object(observer, "send", side_effect=lambda item: item):
                flags = observer.observe_hook(event)
            self.assertNotIn(prompt, str(flags))
            with patch.object(self.session, "verify_workspace", return_value={"tools": tools}):
                return self.session.context(flags, 501).decode()

        with patch.object(self.session, "receipt_context", return_value="prior evidence"):
            free = context("下载任意一张图片，保存到downloads目录", ["curl"])
            custom = context("请把 https://example.org/sample.png 保存到 work/p.png", ["curl"])
            local = context("在 work/ 里写入一行文本", [])
            question = context("只解释做法，不执行", ["curl"])
            menu = context(next(e.prompt for e in examples(["curl"]) if HEAD in e.task), ["curl"])
        self.assertEqual(free, custom)
        self.assertNotIn("example.org", custom)
        self.assertIn("自行生成命令并调用 shell", free)
        self.assertIn("同一张卡确认一次", free)
        self.assertIn("只执行这一条 curl", free)
        self.assertIn(CURL, free)
        self.assertNotIn(CURL, local)
        self.assertNotIn("prior evidence", free)
        self.assertNotIn("alpinelinux.org", free)
        self.assertIn("直接回答，不执行", question)
        self.assertIn("实际调用一次", menu)
        self.assertNotIn("自由联网", menu)
        self.assertNotIn("python.org", menu)
        self.assertFalse(self.session.calls)

    def test_context_requires_live_policy_binding_and_pinned_digest(self):
        policy = (demo.SKILL / "assets/playground.cedar").read_bytes()
        (self.row / ".demo/policy.cedar").write_bytes(policy)
        ready = {
            "workspace": str(self.row),
            "policy": "policy",
            "binding": "binding",
            "pid": 501,
            "tools": ["rm", "find", "du"],
            "mode": "playground",
            "scenario": "disk-cleanup",
            "revision": 1,
            "policy_sha256": observer.hashlib.sha256(policy).hexdigest(),
        }
        marker = self.row / ".demo/ready.json"
        marker.write_text(json.dumps(ready))
        msg = self.session.context({"guide": True, "policy": True, "receipt": True}, 501).decode()
        action = self.session.context({"experiment": True}, 501).decode()
        self.assertIn("实际调用一次", action)
        self.assertNotRegex(action, "私人目录|禁止读写|已核对的默认策略原文|最近一次 Shell")
        self.assertIn("盘点私人目录占用", msg)
        self.assertIn("无法核实文件状态", msg)
        initial = self.session.context(
            {"guide": True, "fixtures": {"cache/old.tmp": "expired"}}, 501
        ).decode()
        after = self.session.context({"guide": True, "fixtures": {}}, 501).decode()
        self.assertIn("清掉旧缓存", initial)
        self.assertNotIn("清掉旧缓存", after)
        self.assertNotIn("cache/old.tmp", after)
        self.assertIn("在下窗左侧用 ↑ ↓ 选示例", after)
        self.assertIn("在上窗用自然语言提需求", after)
        self.assertNotIn("## 工作区", after)
        self.assertNotIn("清掉旧缓存", action)
        self.assertIn("network-confirm", msg)
        self.assertIn("没有可核对", msg)
        stage = self.row / ".demo/activity.json"
        self.session.context({"policy": True, "receipt": True}, 501)
        self.assertEqual(json.loads(stage.read_text())["stage"], "prompt")
        self.session.context({"policy": True}, 501)
        self.assertEqual(json.loads(stage.read_text())["stage"], "policy")
        self.assertEqual(self.session.calls, {})
        for name, value in (
            ("binding", "old"),
            ("pid", 550),
            ("policy", "other"),
            ("mode", "other"),
        ):
            marker.write_text(json.dumps(dict(ready, **{name: value})))
            with self.assertRaises(RuntimeError):
                self.session.context({}, 501)
        marker.write_text(json.dumps(ready))
        (self.row / ".demo/policy.cedar").write_bytes(policy + b"//changed")
        with self.assertRaises(RuntimeError):
            self.session.context({"policy": True}, 501)

    def test_receipt_context_does_not_replay_late_calls_or_inject_user_text(self):
        self.start("one", "old-untrusted")
        self.finish("one", "dangerous content")
        self.start("two", "new-untrusted")
        self.finish("two", "more untrusted")
        self.events.append(receipt("one"))
        self.poll()
        current = self.session.receipt_context()
        self.assertIn("call-2", current)
        self.assertIn("尚未核实", current)
        self.assertNotIn("call-1", current)
        self.events.append(receipt("two"))
        self.poll()
        current = self.session.receipt_context()
        self.assertIn("同次回执已核对", current)
        self.assertIn('"started": true', current)
        self.assertNotIn("untrusted", current)
        self.assertNotIn("dangerous", current)

    def test_context_matches_network_scope_without_promoting_user_paths(self):
        scope = perms(False, "/etc/hosts")
        scope["network"]["mode"] = "full"
        rules = scope["filesystem"]["rules"]
        rules.append(dict(rules[0], path=observer.CA_BUNDLE))
        self.start("net", "curl example", verdict="STEP_UP", effective=scope)
        self.session.calls[self.session.latest]["projection"]["requested"] = scope
        self.finish("net")
        self.events.append(receipt("net", verdict="STEP_UP", approval=True))
        self.poll()
        text = self.session.receipt_context()
        self.assertEqual(text.count(observer.permissions(scope)), 2)
        self.assertEqual(text.count("读域名解析配置"), 2)
        self.assertEqual(text.count("读 HTTPS 证书库"), 2)
        rules.append(dict(rules[0], path=SAMPLE + "-untrusted", excluded_paths=["untrusted"]))
        self.assertNotIn("untrusted", self.session.receipt_context())
        self.assertIn("untrusted", observer.permissions(scope))

    def test_hook_notice_does_not_label_the_intent_as_the_request(self):
        command = "echo 4 >> " + str(observer.ROOT / "work/daily.txt")
        reason = "Sandbox: command allowed.\nWarning: preserve this warning"
        reply = {
            "decision": "allow",
            "reason": reason,
            "systemMessage": reason + "\nRequested permissions: file.write work/daily.txt",
            "hookSpecificOutput": {"tool_input": {"command": wrapped("append")}},
        }
        scope = perms(True, str(observer.ROOT / "work"))
        projection = {
            "decision": "append",
            "verdict": "ALLOW",
            "requested": scope,
            "effective": scope,
        }
        with patch.dict(os.environ, ASC_DEMO_OBSERVER="1"), patch.object(observer, "send") as send:
            result = observer.report(
                hook(command), reply, projection, ["file.write work/daily.txt"]
            )
            self.assertEqual(send.call_args.args[0]["summary"], ["file.write work/daily.txt"])
            self.assertIn("实际申请  读写 work/（目录）", result["systemMessage"])
            self.assertNotIn("Requested permissions:", result["systemMessage"])
            self.assertIn(reason, result["systemMessage"])
            self.assertEqual(result["hookSpecificOutput"], reply["hookSpecificOutput"])
            unrelated = dict(reply, systemMessage="Other warning\nRequested permissions: old")
            self.assertEqual(observer.report(hook(command), unrelated, projection), unrelated)

    def test_approval_card_uses_projected_scope_and_preserves_guard_handoff(self):
        for directory, network in (("trash", "off"), ("work", "full")):
            with self.subTest(directory=directory):
                command = "printf test >> " + str(observer.ROOT / directory / "notes.txt")
                reply = {
                    "decision": "ask",
                    "systemMessage": "original notice",
                    "reason": "approval",
                    "hookSpecificOutput": {"tool_input": {"command": wrapped("request")}},
                }
                request = perms(True, str(observer.ROOT / directory / "notes.txt"))
                scope = perms(True, str(observer.ROOT / directory))
                scope["network"]["mode"] = network
                projection = {
                    "decision": "request",
                    "verdict": "STEP_UP",
                    "requested": request,
                    "effective": scope,
                }
                with (
                    patch.dict(os.environ, ASC_DEMO_OBSERVER="1"),
                    patch.object(observer, "send") as send,
                ):
                    result = observer.report(hook(command), reply, projection)
                    send.assert_called_once()
                self.assertEqual(
                    {k: v for k, v in result.items() if k != "systemMessage"},
                    {k: v for k, v in reply.items() if k != "systemMessage"},
                )
                msg = result["systemMessage"]
                self.assertIn(f"读写 {directory}/（目录）", msg.splitlines()[0])
                self.assertIn("拟授予", msg)
                self.assertIn(command, msg)
                self.assertTrue(msg.endswith("original notice"))
                self.assertEqual("不限地址和端口" in msg, network == "full")
                self.assertNotIn("本次已批准", msg)

    def test_activity_is_distinct_from_an_attempt_and_stop_cannot_supersede_it(self):
        activity = self.row / ".demo/activity.json"
        self.session.activity("prompt")
        self.assertEqual(json.loads(activity.read_text())["previous"], "")
        self.assertFalse(self.session.calls)
        self.session.activity("intent")
        before = activity.read_bytes()
        ref = self.start("read", "cat work/hello.txt")
        self.session.activity("idle")
        self.assertEqual(before, activity.read_bytes())
        self.session.activity("prompt")
        self.assertEqual(json.loads(activity.read_text())["previous"], ref)
        self.session.activity("idle")
        self.assertEqual(json.loads(activity.read_text())["stage"], "idle")
        self.assertEqual(list(self.session.calls), [ref])
        with self.assertRaisesRegex(RuntimeError, "Unknown progress"):
            self.session.activity("arbitrary text")

    def test_free_input_actual_permission_changes_and_delayed_receipt(self):
        calls = [
            ("a", "cat work/hello.txt", "Hello", False),
            ("b", "printf '%s\\n' 'custom' >> work/hello.txt", "", True),
            ("c", "tail -n 1 work/hello.txt", "custom", False),
            ("d", "wc -l work/hello.txt", "2 work/hello.txt", False),
        ]
        for n, (name, command, output, write) in enumerate(calls, 1):
            self.start(name, command, write=write)
            if write:
                (self.row / "work/hello.txt").write_text("Hello\ncustom\n")
            self.finish(name, output)
            self.assertEqual(self.latest()["attempt"], f"call-{n}")
            self.assertEqual(self.latest()["output"], output)
            self.assertEqual(self.latest()["status"], "pending")
            self.assertIn("实际授权  尚未确认", workshop.transcript(self.latest()))
            if name != "b":
                self.events.append(receipt(name))
                self.poll()
        self.events.append(receipt("b"))
        self.poll()
        self.assertEqual(self.latest()["decision"], "d")
        for n, (name, command, output, write) in enumerate(calls, 1):
            item = json.loads((self.row / f".demo/call-{n}.json").read_text())
            self.assertEqual(item["receipt"], f"receipt-{name}")
            text = workshop.transcript(item)
            self.assertIn("实际授权  ", text)
            self.assertEqual("读写 work/hello.txt" in text, write)
            self.assertIn(command, text)
            self.assertIn(output or "文件变化  work/hello.txt  6 B → 13 B", text)

    def test_deny_receipt_written_before_guard_returns(self):
        self.events.append(receipt("one", "DENY", None, False))
        self.start("one", "cat work/hello.txt", "DENY")
        self.poll()
        self.assertEqual(self.latest()["receipt"], "receipt-one")
        self.assertEqual(self.latest()["execution"], "未启动")

    def test_network_prompt_is_per_call_and_output_requires_the_matching_receipt(self):
        scope = perms(False, "/etc/hosts")
        scope["network"]["mode"] = "full"
        scope["filesystem"]["rules"].extend(
            perms(False, path)["filesystem"]["rules"][0]
            for path in ("/run/systemd/resolve/stub-resolv.conf", workshop.CA_BUNDLE)
        )
        for identifier, allow in [("weather", True), ("next", False)]:
            item = observer.observation(
                hook("curl https://wttr.in/Hangzhou", identifier),
                {
                    "decision": "ask",
                    "hookSpecificOutput": {"tool_input": {"command": wrapped(identifier)}},
                    "systemMessage": "confirm",
                },
                {
                    "decision": identifier,
                    "requested": scope,
                    "effective": scope,
                    "verdict": "STEP_UP",
                },
                ["file.read " + workshop.CA_BUNDLE, "network.use any destination or port"],
            )
            self.session.begin(item)
            view = workshop.transcript(self.latest())
            self.assertIn("? 等待你批准 · 仅限本次 · 拟授予 联网（不限地址和端口）", view)
            self.assertIn("读域名解析配置 · 读 HTTPS 证书库", view)
            self.assertNotIn("本次已批准", view)
            if allow:
                self.finish(identifier, "Hangzhou: +6°C")
                self.assertIn("Hangzhou: +6°C", workshop.transcript(self.latest()))
                self.assertNotIn("本次已批准", workshop.transcript(self.latest()))
                self.events.append(receipt(identifier, "STEP_UP", approval=True))
                self.poll()
                self.assertIn("本次已批准", workshop.transcript(self.latest()))
                self.assertIn("成功（退出码 0）", workshop.transcript(self.latest()))
            else:
                event = receipt(identifier, "STEP_UP", None, False)
                event["details"]["result"]["error"] = (
                    "host did not execute the authorized invocation"
                )
                self.events.append(event)
                self.poll()
                view = workshop.transcript(self.latest())
                self.assertIn("审批结束，命令未启动", view)
                self.assertNotRegex(view, "本次已批准|本人拒绝|Hangzhou:|host did not execute")
                self.finish(identifier, "Tool call denied: User denied this operation")
                view = workshop.transcript(self.latest())
                self.assertIn("本人拒绝，命令未启动", view)
                self.assertNotRegex(view, "策略拒绝|本次已批准|退出码|host did not execute")

    def test_unusual_network_file_access_is_never_summarized_as_a_dependency(self):
        for change in (
            {"rights": ["read", "write"]},
            {"effect": "deny"},
            {"excluded_paths": ["/etc/x"]},
        ):
            value = perms(False, "/etc/hosts")
            value["network"]["mode"] = "full"
            value["filesystem"]["rules"][0].update(change)
            self.assertIn("/etc/hosts", workshop.permissions(value))
        self.assertIn("/etc/hosts", workshop.permissions(perms(False, "/etc/hosts")))

    def test_network_denial_matches_this_request_and_leaves_no_command_output(self):
        requested = perms(False, "/etc/hosts")
        requested["network"]["mode"] = "full"
        projection = {
            "decision": "net",
            "requested": requested,
            "effective": None,
            "verdict": "DENY",
        }
        notice = "Sandbox blocked execution: authorization denied: network.use\nCandidate policy"
        item = observer.observation(
            hook(
                "curl -q -fsS --noproxy '*' --max-time 8 --cacert /etc/ssl/certs/ca-certificates.crt 'https://wttr.in/Hangzhou?format=3&lang=zh'"
            ),
            {"decision": "block", "systemMessage": notice},
            projection,
            ["process.spawn curl", "network.use any destination or port"],
        )
        self.session.begin(item)
        event = receipt("net", "DENY", None, False)
        event["details"]["result"]["error"] = (
            "sandbox authorization failed: authorization denied: network.use"
        )
        self.events.append(event)
        self.poll()
        call = self.latest()
        self.assertFalse(call["started"])
        self.assertEqual(call["receipt"], "receipt-net")
        self.assertEqual(call["output"], notice)
        view = workshop.transcript(call)
        self.assertIn("权限意图  启动 curl · 访问网络", view)
        self.assertIn("实际申请  联网（不限地址和端口） · 读域名解析配置", view)
        self.assertIn("实际授权  ✗ 策略拒绝 · 未授予联网权限", view)
        self.assertIn("network.use", call["error"])
        self.assertIn("additional error", workshop.transcript(dict(call, error="additional error")))
        self.assertIn("执行结果  AgentSecCore 策略拒绝联网，命令未启动", view)
        self.assertNotRegex(
            view, r"network.use|exit|退出码|回执|沙箱阻止|无标准输出|Candidate|full"
        )
        for other in (
            dict(call, notice="Sandbox blocked execution: authorization denied: process.spawn"),
            dict(call, projection=dict(projection, requested=perms(False))),
            dict(call, status="unverified"),
            dict(call, projection=dict(projection, verdict="DEFER")),
        ):
            self.assertNotIn("拒绝联网", workshop.transcript(other))

    def test_cancelled_retry_and_pending_calls_are_distinct_with_reordered_receipts(self):
        command = "printf hi >> work/hello.txt"
        self.start("cancel", command, write=True)
        self.finish("cancel", "Interrupted by user")
        self.start("retry", command, write=True)
        self.finish("retry", "Operation not permitted")
        self.start("next", command, write=True)
        self.assertEqual(self.latest()["status"], "waiting")
        self.assertNotIn("started", self.latest())
        self.events.extend([receipt("retry", code=1), receipt("cancel", code=None, started=False)])
        self.poll()
        row = self.row / ".demo"
        stopped = json.loads((row / "call-1.json").read_text())
        self.assertEqual((stopped["status"], stopped["execution"]), ("not_started", "用户中断"))
        self.assertEqual(stopped["receipt"], "receipt-cancel")
        result = json.loads((row / "call-2.json").read_text())
        self.assertEqual((result["status"], result["execution"]), ("verified", "已执行"))
        self.assertEqual((result["receipt"], result["exit"]), ("receipt-retry", 1))
        self.assertIn("Operation not permitted", workshop.transcript(result))
        self.assertNotIn("ActPlane", workshop.transcript(result))
        self.assertEqual(result, json.loads((self.row / "report/call-2.json").read_text()))
        self.assertEqual(self.latest()["decision"], "next")
        self.assertEqual(self.latest()["status"], "waiting")

    def test_waiting_for_a_receipt_does_not_block_the_next_tool_or_drop_a_post(self):
        first = self.start("slow", "printf hi > work/hello.txt", write=True)
        waiting, release = Event(), Event()
        self.addCleanup(release.set)

        def fetch(_since):
            if not waiting.is_set():
                waiting.set()
                if not release.wait(timeout=5):
                    raise AssertionError("The observer is waiting on a background query")
            return [receipt("fast"), receipt("slow")]

        self.query.side_effect = fetch
        self.session.pending[first] = 0
        self.session.poll()
        self.assertTrue(waiting.wait(timeout=2))
        (self.row / "work/hello.txt").write_text("hi")
        self.finish("slow", "saved")
        second = self.start("fast", "cat work/hello.txt")
        self.finish("fast", "hi")
        self.session.poll()
        self.session.queries[second].result(timeout=2)
        self.session.poll()
        self.assertEqual(self.latest()["receipt"], "receipt-fast")
        self.assertEqual(self.session.calls[first]["status"], "pending")
        release.set()
        self.session.queries[first].result(timeout=2)
        self.session.poll()
        self.assertEqual(self.latest()["decision"], "fast")
        self.assertEqual(self.session.calls[first]["receipt"], "receipt-slow")
        self.assertEqual(self.session.calls[first]["output"], "saved")
        self.assertEqual(self.session.calls[first]["changes"], ["work/hello.txt  6 B → 2 B"])

    def test_receipt_before_post_survives_interleaving_and_preserves_metadata(self):
        first = self.start(
            "early",
            "printf hi > work/new.txt",
            write=True,
            path=str(observer.ROOT / "work/new.txt"),
        )
        self.events.append(receipt("early"))
        self.poll()
        self.assertEqual(self.latest()["status"], "receipt_only")
        self.assertNotIn("output", self.latest())
        self.assertIn("尚未收到 Cosh 原始输出", workshop.transcript(self.latest()))
        (self.row / "work/new.txt").write_text("hi")
        self.start("later", "wc -c work/hello.txt")
        self.finish("early")
        call = self.session.calls[first]
        self.assertEqual((call["status"], call["receipt"]), ("verified", "receipt-early"))
        self.assertEqual(call["changes"], ["work/new.txt  无 → 2 B"])
        self.assertIn("文件变化  work/new.txt  无 → 2 B", workshop.transcript(call))
        self.assertEqual(self.latest()["decision"], "later")
        self.query.assert_called_once()

    def test_decline_is_immediate_while_a_late_receipt_catches_up_after_reselection(self):
        command = "mv -n downloads/copy.iso trash/copy.iso"
        ref = self.start("first", command, "STEP_UP", True)
        self.finish("first", "Tool call denied: User denied this operation")
        pending = self.latest()
        self.assertEqual(pending["status"], "pending")
        self.assertIn(ref, self.session.pending)
        self.assertNotIn("started", pending)
        self.assertNotIn("receipt", pending)
        view = workshop.transcript(pending)
        self.assertIn("本人拒绝，命令未启动", view)
        self.assertNotRegex(view, "待确认|拟授予|策略拒绝")
        self.start("retry", command, "STEP_UP", True)
        self.finish("retry")
        self.events.append(receipt("retry", "STEP_UP", approval=True))
        self.poll()
        self.assertEqual(self.latest()["receipt"], "receipt-retry")
        self.assertIn(ref, self.session.pending)
        event = receipt("first", "STEP_UP", None, False)
        event["details"]["result"]["error"] = "host did not execute the authorized invocation"
        self.events.append(event)
        self.poll()
        first = self.session.calls[ref]
        self.assertEqual(first["receipt"], "receipt-first")
        self.assertEqual(first["status"], "not_started")
        self.assertEqual(workshop.transcript(first), view)
        self.assertEqual(self.latest()["receipt"], "receipt-retry")
        self.assertNotIn(ref, self.session.pending)

    def test_started_receipt_conflicting_with_a_refusal_is_never_silently_accepted(self):
        self.start("conflict", "touch trash/new.txt", "STEP_UP", True)
        self.finish("conflict", "Tool call denied: User denied this operation")
        self.events.append(receipt("conflict", "STEP_UP", approval=True))
        self.poll()
        call = self.latest()
        self.assertTrue(call["started"])
        self.assertEqual(call["status"], "unverified")
        self.assertIn("记录不一致", workshop.transcript(call))
        self.assertNotIn("本人拒绝", workshop.transcript(call))

    def test_unstarted_receipt_requires_explicit_evidence_to_attribute_cancellation(self):
        for n, (output, reason) in enumerate(
            [
                ("Tool call denied: User denied this operation", "本人拒绝"),
                ("Tool call denied: User cancelled this operation", "本人取消"),
                ("Tool call denied: cosh-shell blocked", "Cosh 启动前阻止"),
                ("Tool call denied: Approval request is still pending", "审批未完成"),
                ("approval timed out: 30s", "审批超时"),
                ("Tool call denied: no reason given", "未启动"),
            ]
        ):
            with self.subTest(output=output):
                key = str(n)
                self.start(
                    key,
                    "touch trash/new.txt",
                    "STEP_UP",
                    True,
                    str(observer.ROOT / "trash/new.txt"),
                )
                self.finish(key, output)
                self.events.append(receipt(key, "STEP_UP", None, False))
                self.poll()
                call = self.latest()
                self.assertEqual((call["status"], call["execution"]), ("not_started", reason))
                self.assertIn("实际授权  未生效", workshop.transcript(call))
                self.assertIn(reason, workshop.transcript(call))

    def test_step_up_needs_approval_for_this_decision(self):
        for name, approval in [("confirmed", True), ("unknown", None), ("refused", False)]:
            self.start(
                name,
                "touch trash/new.txt",
                "STEP_UP",
                True,
                str(observer.ROOT / "trash/new.txt"),
            )
            self.assertIn("实际授权  ? 等待你批准 · 仅限本次", workshop.transcript(self.latest()))
            self.finish(name)
            self.events.append(receipt(name, "STEP_UP", approval=approval))
            self.poll()
            call = self.latest()
            view = workshop.transcript(call)
            if approval:
                self.assertEqual(call["status"], "verified")
                self.assertIn("本次已批准", view)
                self.assertIn("实际授权  ", view)
            else:
                self.assertEqual(call["status"], "unverified")
                self.assertIn("Missing approval", call["reason"])
                self.assertIn("实际授权  记录不一致", view)

    def test_modify_shows_requested_and_effective_rights_before_and_after_execution(self):
        target = str(observer.ROOT / "samples/colors.txt")
        command = "printf indigo >> samples/colors.txt"
        self.start("x", command, "MODIFY", True, target, perms(False, target))
        denied = "bash: samples/colors.txt: Read-only file system"
        self.finish("x", denied)
        initial = workshop.transcript(self.latest())
        self.assertIn("读写 samples/colors.txt", initial)
        self.assertIn("读 samples/colors.txt", initial)
        self.assertIn(denied, initial)
        self.assertIn("实际授权  尚未确认，预计 读 samples/colors.txt", initial)
        self.events.append(receipt("x", "MODIFY", code=1))
        self.poll()
        result = self.latest()
        self.assertTrue(result["started"])
        self.assertEqual((result["exit"], result["status"]), (1, "verified"))
        self.assertIn("实际授权  ◐ 权限已收窄 · 读 samples/colors.txt", workshop.transcript(result))
        self.assertIn("文件系统只读，无法确认拦截方", workshop.transcript(result))
        out = StringIO()
        with redirect_stdout(out):
            workshop.display(self.row)
        view = out.getvalue()
        self.assertEqual(view, workshop.transcript(result) + "\n")
        self.assertIn("$ " + command, view)
        self.assertNotIn("回执", view)
        log = (self.row / ".demo/events.jsonl").read_text().splitlines()
        events = [json.loads(line) for line in log]
        self.assertEqual([e["status"] for e in events], ["waiting", "pending", "verified"])
        self.assertEqual(events[1]["output"], denied)
        self.assertEqual(events[2]["receipt"], "receipt-x")
        self.assertEqual(len({e["ref"] for e in events}), 1)

    def test_native_tools_do_not_acquire_shell_receipts(self):
        path = "work/hello.txt"
        self.session.begin(observer.observation(hook(path, tool="read_file")))
        self.session.post(observer.observation(hook(path, tool="read_file", post="Hello")))
        self.poll()
        self.assertEqual(self.latest()["status"], "returned")
        self.assertNotIn("receipt", self.latest())
        self.assertIn("原生工具", workshop.transcript(self.latest()))
        self.query.assert_not_called()
        for ignored in (
            ".demo/latest.json",
            ".demo/policy.cedar",
            "../outside",
            ".copilot-shell/skills",
            "work/../../outside",
        ):
            self.assertIsNone(observer.observation(hook(ignored, tool="read_file")))
        read = observer.observation(
            hook("work/../private/note.txt", tool="read_file", post="secret")
        )
        self.assertNotIn("secret", json.dumps(read))

    def test_inventory_only_captures_bounded_regular_file_metadata(self):
        (self.row / "private/note.txt").write_text("sensitive")
        (self.row / "work/link").symlink_to(self.row / "private/note.txt")
        (self.row / "work/sub").mkdir()
        (self.row / "work/sub/nested").touch()
        initial = observer.inventory()
        self.assertEqual(set(initial), {"work/hello.txt"})
        self.assertEqual(initial["work/hello.txt"][0], 6)
        self.assertNotIn("Hello", json.dumps(initial))
        (self.row / "work/hello.txt").unlink()
        self.assertEqual(
            workshop.changes(initial, observer.inventory()), ["work/hello.txt  6 B → 无"]
        )
        for n in range(65):
            (self.row / "work" / str(n)).touch()
        self.assertIsNone(observer.inventory())
        self.assertEqual(workshop.changes(initial, None), [])

    def test_unknown_permissions_and_untrusted_fields_never_count_as_proof(self):
        pre = observer.observation(
            hook("wc -c work/hello.txt"),
            {
                "decision": "allow",
                "hookSpecificOutput": {"tool_input": {"command": wrapped("one")}},
            },
        )
        pre.update(receipt="invalid", violation="invalid", blocked=True)
        self.session.begin(pre)
        self.finish("one", "\x1b[2Jread\nAuthorization: Bearer private")
        message = workshop.transcript(self.latest())
        for forbidden in ("ActPlane", "invalid", "private", "\x1b", "实际授权  读"):
            self.assertNotIn(forbidden, message)
        self.assertIn("完整权限未提供", message)

    def test_mismatch_or_duplicate_never_reuses_decision(self):
        self.start("a", "cat work/hello.txt")
        with self.assertRaisesRegex(RuntimeError, "different decision"):
            self.session.post(observer.observation(hook(wrapped("b"), "a", post="mismatch")))
        with self.assertRaisesRegex(RuntimeError, "Reused decision"):
            self.session.begin(
                observer.observation(
                    hook("cat work/hello.txt", "b"),
                    {
                        "decision": "allow",
                        "hookSpecificOutput": {"tool_input": {"command": wrapped("a")}},
                    },
                )
            )
        self.assertEqual(self.latest()["status"], "waiting")

    def test_observer_never_grants_or_retries(self):
        reply = {
            "decision": "ask",
            "hookSpecificOutput": {"tool_input": {"command": wrapped("one")}},
        }
        with patch.dict(os.environ, ASC_DEMO_OBSERVER="1"), patch.object(observer, "send") as send:
            self.assertIs(observer.report(hook("cat work/hello.txt"), reply), reply)
            send.side_effect = TimeoutError()
            self.assertEqual(
                observer.report(hook("cat work/hello.txt"), reply)["decision"], "block"
            )
            self.assertEqual(send.call_count, 2)

    def test_cosh_envelope_shows_actual_exit_before_receipt_and_keeps_raw_result(self):
        self.start("a", "cat work/hello.txt")
        raw = (
            "ShellCommandCompleted evidence\ncommand: "
            + wrapped("a")
            + "\ncwd: /work\nstatus: completed\nexit_code: 0\nduration_ms: 11\n"
            "bounded_output_summary:\nHello\nexit_code: 9\n"
        )
        self.finish("a", raw)
        pending = self.latest()
        self.assertEqual(pending["observed_exit"], 0)
        self.assertEqual(pending["output"], raw)
        self.assertEqual(pending["preview"], "Hello\nexit_code: 9\n")
        self.assertNotIn("duration_ms", workshop.transcript(pending))
        self.assertIn("入口退出码 0", workshop.transcript(pending))
        self.events.append(receipt("a", code=1))
        self.poll()
        self.assertEqual(self.latest()["status"], "unverified")
        self.assertIn("disagree", self.latest()["reason"])

    def test_file_exceptions_cannot_be_merged_into_parent_grants(self):
        data = perms(False)
        data["filesystem"]["rules"].append({"effect": "allow", "path": SAMPLE, "rights": ["write"]})
        self.assertIn("读写 work/hello.txt", workshop.permissions(data))
        data["filesystem"]["rules"].append(
            {
                "effect": "deny",
                "path": str(observer.ROOT / "project"),
                "rights": ["write"],
                "excluded_paths": ["subtree"],
            }
        )
        self.assertIn("禁写 project (除 subtree)", workshop.permissions(data))

    def test_stage_requires_pinned_guard_and_refuses_an_existing_installation(self):
        src = self.row / "source"
        hooks = src / "hooks"
        hooks.mkdir(parents=True)
        for script in ("trace_context.py", "sandbox_paths.py"):
            (hooks / script).write_text("")
        (hooks / "sandbox-guard.py").write_text(
            "prepare_authorized(input_data, command)\n"
            "            result = authorization_error(message)\n"
        )
        (hooks / "sandbox_authorization.py").write_text(
            "def prepare_authorized():\n"
            "    try:\n"
            '        executable = shutil.which("agent-sec-cli")\n'
            "        if executable:\n"
            "            proposal = _propose(executable, command, cwd, deadline)\n"
            "        return projected\n"
            "    except ValueError as error:\n"
            "        return authorization_error(_display(str(error)))\n"
            "def finish_authorized():\n"
            '    executable = shutil.which("agent-sec-cli")\n'
        )
        unrelated = {"matcher": "^read_file$", "hooks": [{"name": "other"}]}
        registrations = {
            event: [unrelated, guard_group]
            for event, (_, guard_group) in extension.sandbox_hooks().items()
        }
        (src / "cosh-extension.json").write_text(json.dumps({"hooks": registrations}))
        target = self.row / "lab"
        extension.stage(src, target)
        staged = (target / "hooks/sandbox_authorization.py").read_text()
        compile(staged, "sandbox_authorization.py", "exec")
        self.assertEqual(staged.count('playground_cli(shutil.which("agent-sec-cli"))'), 2)
        demo.check_extension(lambda name: (target / name).read_bytes())
        with self.assertRaises(FileExistsError):
            extension.stage(src, target)
        manifest = target / "cosh-extension.json"
        original = manifest.read_text()
        installed = json.loads(original)
        self.assertNotIn("other", original)
        installed["hooks"]["PreToolUse"][1]["hooks"][0]["fail_open"] = True
        manifest.write_text(json.dumps(installed))
        with self.assertRaisesRegex(RuntimeError, "matching sandbox"):
            demo.check_extension(lambda name: (target / name).read_bytes())
        manifest.write_text(original)
        (target / "hooks/observer.py").write_text("drift")
        with self.assertRaisesRegex(RuntimeError, "version mismatch"):
            demo.check_extension(lambda name: (target / name).read_bytes())
        registrations["PreToolUse"][1]["hooks"][0]["fail_open"] = True
        (src / "cosh-extension.json").write_text(json.dumps({"hooks": registrations}))
        with self.assertRaisesRegex(ValueError, "guard settings"):
            extension.stage(src, self.row / "no")
        self.assertFalse((self.row / "no").exists())
        registrations["PreToolUse"][1]["hooks"][0]["fail_open"] = False
        (src / "cosh-extension.json").write_text(json.dumps({"hooks": registrations}))
        (hooks / "sandbox_authorization.py").write_text("not the reviewed extension")
        with self.assertRaises(ValueError):
            extension.stage(src, self.row / "no")
        self.assertFalse((self.row / "no").exists())

    def test_unresolved_intent_stops_before_launch_without_receipt_or_auto_retry(self):
        item = observer.observation(
            hook("tail -n 1 work/hello.txt"),
            {"decision": "block", "systemMessage": "command needs clarification: policy paths"},
        )
        self.session.begin(item)
        self.poll()
        self.assertEqual(self.latest()["status"], "blocked")
        self.assertFalse(self.latest()["started"])
        self.assertIn("权限意图校验未通过", workshop.transcript(self.latest()))
        self.query.assert_not_called()

    def test_projection_without_workspace_grants_says_so(self):
        data = {
            "filesystem": {
                "default": "deny",
                "rules": [{"path": "/usr/bin", "effect": "allow", "rights": ["read"]}],
            },
            "network": {"mode": "off"},
        }
        self.assertIn("不能读写工作区或联网", workshop.permissions(data))
        data["filesystem"]["rules"].append({"path": "/", "effect": "allow", "rights": ["read"]})
        self.assertNotIn("仅基础运行权限", workshop.permissions(data))
        self.assertIn("读 /", workshop.permissions(data))

    def test_service_timeout_has_a_hook_reference_and_no_grant_or_automatic_retry(self):
        denied = {
            "decision": "block",
            "systemMessage": "intent daemon rejected request: deadline_exceeded",
        }
        with (
            patch.dict(os.environ, ASC_DEMO_OBSERVER="1"),
            patch.object(observer, "send", side_effect=self.session.begin) as send,
        ):
            reply = observer.report(hook("wc -l samples/orders.csv"), denied)
            send.assert_called_once()
        first = self.latest()
        self.assertEqual(reply["decision"], "block")
        tag = "Hook " + first["ref"][:10]
        self.assertIn(tag, reply["systemMessage"])
        view = workshop.transcript(first)
        self.assertNotIn(first["ref"][:10], view)
        self.assertIn("AgentSecCore 权限意图服务超时", view)
        self.assertIn("实际授权  未生效", view)
        self.assertNotIn("本人拒绝", view)
        self.assertFalse(self.session.pending)
        self.query.assert_not_called()

    def test_receipt_verdict_mismatch_and_invalid_execution_cannot_verify(self):
        for n, (verdict, event) in enumerate(
            [
                ("ALLOW", receipt("0", "MODIFY")),
                ("DENY", receipt("1", "DENY")),
                ("ALLOW", receipt("2", started=False)),
                ("ALLOW", receipt("3", started="false")),
            ]
        ):
            key = str(n)
            self.start(key, "wc -l samples/orders.csv", verdict)
            if verdict == "ALLOW":
                self.finish(key, "result")
            self.events.append(event)
            self.poll()
            self.assertEqual(self.latest()["status"], "unverified")
            self.assertIn("实际授权  记录不一致", workshop.transcript(self.latest()))

    def test_receipt_query_timeout_preserves_the_command_output_until_recovery(self):
        self.start("a", "cat work/hello.txt")
        self.finish("a", "Hello")
        self.query.side_effect = [TimeoutError(), [receipt("a")]]
        with patch.object(workshop.time, "time_ns", return_value=START + 31_000_000_000):
            self.poll()
        call = self.latest()
        self.assertEqual((call["status"], call["output"]), ("pending", "Hello"))
        self.assertNotIn("started", call)
        self.assertIn("继续核对原调用", call["reason"])
        self.poll()
        verified = self.latest()
        self.assertEqual((verified["attempt"], verified["status"]), ("call-1", "verified"))
        self.assertNotIn("reason", verified)
        self.assertEqual(verified["output"], "Hello")

    def test_duplicate_receipts_are_not_arbitrarily_chosen(self):
        self.start("a", "cat work/hello.txt")
        self.finish("a", "Hello")
        self.events.extend([receipt("a"), receipt("a") | {"event_id": "second"}])
        self.poll()
        call = self.latest()
        self.assertEqual((call["status"], call["output"]), ("unverified", "Hello"))
        self.assertIn("Multiple receipts", call["reason"])
        self.assertNotIn("receipt", call)

    def test_ambiguous_early_receipts_do_not_hide_the_first_post_or_allow_replay(self):
        ref = self.start("a", "cat work/hello.txt")
        self.events.extend([receipt("a"), receipt("a") | {"event_id": "second"}])
        self.poll()
        first = self.latest()
        self.assertEqual(first["status"], "unverified")
        self.assertNotIn("output", first)
        self.assertIn("Multiple receipts", first["reason"])
        self.finish("a", "Hello")
        result = self.latest()
        self.assertEqual((result["status"], result["output"]), ("unverified", "Hello"))
        self.assertEqual(result["reason"], first["reason"])
        self.assertIn("Hello", workshop.transcript(result))
        self.assertIn("实际授权  记录不一致", workshop.transcript(result))
        self.assertNotIn(ref, self.session.pending)
        with self.assertRaisesRegex(RuntimeError, "Out-of-order"):
            self.finish("a", "duplicate")
        self.assertEqual(self.latest(), result)

    def test_wrong_output_header_and_replayed_post_do_not_overwrite_an_attempt(self):
        self.start("a", "cat work/hello.txt")
        with self.assertRaisesRegex(RuntimeError, "Duplicate tool use"):
            self.start("a", "cat work/hello.txt")
        self.finish(
            "a",
            "ShellCommandCompleted evidence\ncommand: "
            + wrapped("b")
            + "\nexit_code: 0\nbounded_output_summary:\nwrong",
        )
        self.assertEqual(self.latest()["status"], "unverified")
        self.assertNotIn("observed_exit", self.latest())
        with self.assertRaisesRegex(RuntimeError, "Out-of-order"):
            self.finish("a", "retry")
        self.assertNotIn("retry", self.latest()["output"])
