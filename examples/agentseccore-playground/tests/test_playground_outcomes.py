"""Separate the sandbox CLI's status, the target outcome and permission evidence."""

import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "skills/agentseccore-demo/scripts"
sys.path.insert(0, str(SCRIPTS))
import observer
import workshop

sys.path.pop(0)


class SandboxOutcomes(unittest.TestCase):
    def merge(self, outer, **result):
        call = {
            "attempt": "call-1",
            "decision": "decision",
            "ref": "one",
            "tool": "shell",
            "command": "true",
            "status": "pending",
            "gate": "allow",
            "summary": [],
            "output": "test",
            "observed_exit": outer,
        }
        event = {
            "event_id": "receipt",
            "verdict": "ALLOW",
            "timestamp": "stamp",
            "details": {
                "decision_id": "decision",
                "result": {"started": True, "installed": True, **result},
            },
        }
        instance = SimpleNamespace(
            demo=SimpleNamespace(timestamp_ns=lambda _: 1), conclude=workshop.Session.conclude
        )
        return workshop.Session.verify(instance, call, event)

    def test_signal_and_helper_interruption_are_not_user_rejections(self):
        for result, label in (
            ({"signal": 15}, "命令收到信号 15"),
            ({"exit_code": 0, "cancel_signal": 15}, "入口收到中断信号 15"),
        ):
            call = self.merge(143, **result)
            self.assertEqual(
                (call["receipt"], call["status"], call["started"]), ("receipt", "verified", True)
            )
            display = workshop.transcript(call)
            self.assertIn(label, display)
            self.assertIn("入口退出码 143", display)
            self.assertNotIn("本人", display)

    def test_failed_install_has_no_target_exit_code(self):
        call = self.merge(1, started=False, installed=False, error="sandbox setup failed")
        self.assertIsNone(call["exit"])
        self.assertEqual((call["receipt"], call["status"]), ("receipt", "not_started"))
        display = workshop.transcript(call)
        self.assertIn("目标未启动", display)
        self.assertIn("入口退出码 1", display)
        self.assertIn("sandbox setup failed", display)

    def test_inconsistent_status_retains_both_values_without_verification(self):
        call = self.merge(1, exit_code=0)
        self.assertEqual(
            (call["receipt"], call["status"], call["observed_exit"], call["exit"]),
            ("receipt", "unverified", 1, 0),
        )

    def test_base_runtime_alone_is_distinct_from_unknown_or_network_access(self):
        call = self.merge(0, exit_code=0)
        rights = {
            "network": {"mode": "off"},
            "filesystem": {
                "default": "deny",
                "rules": [
                    {"effect": "allow", "path": path, "rights": ["read"]}
                    for path in ("/usr/bin", "/usr/lib", "/etc/ld.so.cache")
                ],
            },
        }
        call.update(
            command="echo ANOLIS | rev",
            summary=["process.spawn rev"],
            projection={"verdict": "ALLOW", "requested": rights, "effective": rights},
        )
        view = workshop.transcript(call)
        self.assertIn("实际申请  无需额外的文件或网络权限", view)
        self.assertIn("实际授权  ✓ 直接允许 · 仅基础运行权限", view)
        self.assertNotIn("未申请联网", view)
        self.assertEqual(workshop.permissions(None, requested=True), "未提供")
        rights["network"]["mode"] = "full"
        self.assertEqual(workshop.permissions(rights, requested=True), "联网（不限地址和端口）")
        rights["network"]["mode"] = "off"
        rights["filesystem"]["default"] = "allow"
        self.assertIn("文件默认规则 allow", workshop.permissions(rights, requested=True))

    def test_empty_candidate_and_missing_evidence_are_distinct(self):
        candidate = {"summary": [], "intent_excerpt": observer.candidate_excerpt("")}
        self.assertEqual(workshop.describe_intent(candidate), "未识别到额外权限需求")
        self.assertEqual(workshop.describe_intent({"summary": []}), "未提供识别摘要")
        candidate["intent_excerpt"] = observer.candidate_excerpt(
            "permit(principal, action, resource);"
        )
        self.assertEqual(workshop.describe_intent(candidate), "未提供识别摘要")

    def test_intent_file_and_parent_request_are_both_visible(self):
        call = self.merge(0, exit_code=0)
        rights = {
            "network": {"mode": "off"},
            "filesystem": {
                "default": "deny",
                "rules": [
                    {
                        "path": str(workshop.ROOT / "work"),
                        "rights": ["read", "write"],
                        "effect": "allow",
                    }
                ],
            },
        }
        call.update(
            summary=["file.write work/new.txt"],
            projection={"verdict": "ALLOW", "requested": rights, "effective": rights},
        )
        display = workshop.transcript(call)
        self.assertIn("权限意图  写入 work/new.txt", display)
        self.assertIn("实际申请  读写 work/（目录）\n", display)
        self.assertNotIn("未申请联网", display)
        self.assertIn("实际授权  ✓ 直接允许 · 读写 work/（目录） · 网络关闭", display)

    def test_absent_cli_summary_shows_only_evidence_from_this_candidate(self):
        candidate = (
            'permit(principal, action == SecCore::Action::"file.write", resource is SecCore::File) '
            'when { resource.path == "/run/anolisa-task-policy/work/dragon37.txt" };'
        )
        item = observer.observation(
            {
                "tool_name": "shell",
                "tool_input": {"command": "printf hi > other.txt"},
                "session_id": "test",
                "tool_use_id": "one",
                "hook_event_name": "PreToolUse",
            },
            {"decision": "allow"},
            candidate=candidate,
        )
        excerpt = item["intent_excerpt"]
        self.assertIn("候选 Cedar 摘录", excerpt)
        self.assertIn('Action::"file.write"', excerpt)
        self.assertIn("work/dragon37.txt", excerpt)
        self.assertNotIn("other.txt", excerpt)
        self.assertNotIn("policy", item)
        self.assertIn("为空", observer.candidate_excerpt("  "))
        self.assertNotIn("mock-secret", observer.candidate_excerpt("token=mock-secret"))

    def test_only_name_the_policy_boundary_for_the_matching_read_only_file(self):
        path = str(workshop.ROOT / "samples/x")
        err = f"/bin/bash: line 2: {path}: Read-only file system"
        request = {"effect": "allow", "path": path, "rights": ["read", "write"]}
        effective = {"default": "deny", "rules": [dict(request, rights=["read"])]}
        projection = {
            "verdict": "MODIFY",
            "requested": {"filesystem": {"rules": [request]}},
            "effective": {"filesystem": effective},
        }
        self.assertTrue(workshop.write_restricted(projection, err))
        self.assertFalse(workshop.write_restricted(projection, err.replace("/x", "/other")))
        self.assertFalse(
            workshop.write_restricted(
                projection, err.replace("Read-only file system", "Permission denied")
            )
        )
        effective["rules"].append(dict(request, path=str(workshop.ROOT)))
        self.assertFalse(workshop.write_restricted(projection, err))

    def test_relative_bash_error_requires_matching_redirect_and_execution_cwd(self):
        name = "samples/orders.csv"
        path = str(workshop.ROOT / name)
        err = f"/bin/bash: line 1: {name}: Read-only file system"
        command = r"printf 'A21,mouse,49,Hangzhou\n' >> samples/orders.csv"
        rule = dict(effect="allow", path=path, rights=["read"])
        granted = dict(default="deny", rules=[rule])
        projection = {
            "verdict": "MODIFY",
            "requested": {"filesystem": {"rules": [dict(rule, rights=["read", "write"])]}},
            "effective": {"filesystem": granted},
        }
        self.assertFalse(workshop.write_restricted(projection, err, command))
        execution = {"cwd_entry": str(workshop.ROOT)}
        projection["effective"]["execution"] = execution
        self.assertTrue(workshop.write_restricted(projection, err, command))
        self.assertTrue(
            workshop.write_restricted(projection, err, "echo hi >> 'samples/orders.csv'")
        )
        self.assertIn(
            "Linux 沙箱阻止写入",
            workshop.outcome(
                dict(
                    status="verified", started=True, exit=1, command=command, projection=projection
                ),
                err,
            ),
        )
        for other in [
            "cd work && " + command,
            "echo $(pwd) >> samples/orders.csv",
            "echo hi >> samples/other.csv",
            "echo hi >> ../samples/orders.csv",
            "echo hi >> /tmp/samples/orders.csv",
        ]:
            self.assertFalse(workshop.write_restricted(projection, err, other))
        execution["cwd_entry"] = str(workshop.ROOT / "work")
        self.assertFalse(workshop.write_restricted(projection, err, command))

    def test_optional_runtime_is_limited_to_the_demo_and_root_owned(self):
        fallback = "/usr/local/bin/agent-sec-cli"
        with patch.dict(os.environ, ASC_DEMO_OBSERVER="0"):
            self.assertEqual(observer.playground_cli(fallback), fallback)
        with patch.dict(os.environ, ASC_DEMO_OBSERVER="1"), patch.object(Path, "exists") as exists:
            exists.return_value = False
            self.assertEqual(observer.playground_cli(fallback), fallback)
            exists.return_value = True
            with patch.object(Path, "lstat", autospec=True) as check:
                check.side_effect = lambda path: SimpleNamespace(
                    st_uid=0,
                    st_mode=(
                        0o100755 if path.name in ("agent-sec-cli", "linux-sandbox") else 0o40755
                    ),
                )
                self.assertEqual(
                    observer.playground_cli(fallback),
                    "/opt/agentseccore-playground/bin/agent-sec-cli",
                )
                for uid, mode in ((1, 0o40755), (0, 0o40777), (0, 0o120755)):
                    check.side_effect = None
                    check.return_value = SimpleNamespace(st_uid=uid, st_mode=mode)
                    with self.assertRaises(ValueError):
                        observer.playground_cli(fallback)

    def test_post_context_only_links_the_exact_call_without_replacing_results(self):
        response = observer.post_context(b"ok call-21 STEP_UP")
        self.assertEqual(set(response), {"hookSpecificOutput"})
        self.assertEqual(set(response["hookSpecificOutput"]), {"additional_context"})
        text = response["hookSpecificOutput"]["additional_context"]
        self.assertIn("call-21", text)
        self.assertNotIn("read_file", text)
        self.assertIn("approval", text)
        self.assertIn("不要为核对而调用工具", text)
        self.assertIn("省略固定硬链接提示", text)
        self.assertNotIn("PDP", text)
        self.assertNotIn("已批准", text)
        for ack in (b"ok", b"ok call-1 ALLOW\n", b"ok call-2 DENY", b"ok ../file ALLOW"):
            with self.assertRaises(ValueError):
                observer.post_context(ack)
