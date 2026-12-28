"""Join Cosh observations and authorization receipts without delaying the next tool."""

from __future__ import annotations

import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

import picker
from disk import (
    CURL,
    INDEX,
    SIMULATED_VERSION,
    default_rules,
    guide_options,
    size,
    standard_version,
)
from observer import CA_BUNDLE, LIMIT, ROOT, SHELL, clean, handoff, permissions, require


def shell_view(output: str, decision: str) -> dict:
    """Keep terminal data separate from the host's exit envelope."""
    header, marker, text = output.partition("\nbounded_output_summary:\n")
    if not marker or not header.startswith("ShellCommandCompleted evidence\ncommand: "):
        return {}
    command = header.splitlines()[1].removeprefix("command: ")
    require(handoff(command) == decision, "Cosh output references a different decision")
    status = re.search(r"^exit_code: (-?[0-9]+)$", header, re.MULTILINE)
    return {"preview": text, "observed_exit": int(status[1]) if status else None}


def changes(before: dict | None, after: dict | None) -> list[str]:
    """Bounded, non-recursive metadata comparison, independent of shell syntax."""
    if before is None or after is None:
        return []
    lines = []
    for path in sorted(before.keys() | after.keys()):
        if before.get(path) == after.get(path):
            continue
        old = size(before[path][0]) if path in before else "无"
        new = size(after[path][0]) if path in after else "无"
        lines.append(f"{clean(path, 128)}  {old} → {new}")
    return lines


USER_DENIED = "Tool call denied: User denied this operation"


def explicitly_denied(call: dict) -> bool:
    """Only the Cosh approval response can settle a refusal before the ASC receipt."""
    return (
        call.get("gate") == "ask"
        and "preview" not in call
        and call.get("observed_exit") is None
        and call.get("output", "").strip() == USER_DENIED
    )


def not_started(output: str) -> str:
    if output.strip() == USER_DENIED:
        return "本人拒绝"
    for reason, label in (
        ("Tool call denied: User cancelled this operation", "本人取消"),
        ("Tool call denied: cosh-shell blocked", "Cosh 启动前阻止"),
        ("Tool call denied: Approval request is still pending", "审批未完成"),
        ("Interrupted by user", "用户中断"),
        ("approval timed out:", "审批超时"),
    ):
        if output.startswith(reason):
            return label
    return "未启动"


def relative_redirect(command: str, cwd: str | None, path: str) -> str | None:
    """Map a simple literal redirect only when this invocation confirms the working directory."""
    if cwd != str(ROOT):
        return None
    # No compound commands, substitutions, wildcards or directory changes.
    match = re.fullmatch(
        r"(?:printf|echo) [\w .,'\"\\%/-]+>>? *(['\"]?)([\w./-]+)\1 *",
        command.strip(),
    )
    if not match:
        return None
    name = match[2]
    if Path(name).is_absolute() or ".." in Path(name).parts or str(ROOT / name) != path:
        return None
    return name


def write_restricted(projection: dict | None, output: str, command: str = "") -> bool:
    """Explain a read-only failure only for a named file whose exact write grant was removed."""
    if not projection or projection["verdict"] != "MODIFY":
        return False
    effective = (projection["effective"] or {}).get("filesystem", {})
    if effective.get("default") != "deny":
        return False
    rules = [r for r in effective["rules"] if r["effect"] == "allow"]
    for request in (projection["requested"] or {}).get("filesystem", {}).get("rules", []):
        if (
            request["effect"] != "allow"
            or "write" not in request["rights"]
            or request.get("excluded_paths")
        ):
            continue
        path = request["path"]
        cwd = (projection["effective"].get("execution") or {}).get("cwd_entry")
        names = (path, relative_redirect(command, cwd, path))
        if not any(
            line.endswith(f": {name}: Read-only file system")
            for name in names
            if name
            for line in output.splitlines()
        ):
            continue
        readable = any(
            r["path"] == path and "read" in r["rights"] and not r.get("excluded_paths")
            for r in rules
        )
        writable = any(
            Path(path).is_relative_to(r["path"]) and "write" in r["rights"] for r in rules
        )
        if readable and not writable:
            return True
    return False


def removal_restricted(projection: dict | None, output: str, command: str) -> bool:
    """Match a single literal unlink to the projected loss of a parent or file write."""
    if not projection or projection.get("verdict") != "MODIFY":
        return False
    match = re.fullmatch(r"(?:/usr/bin/|/bin/)?rm (?:-- )?([/\w.-]+)", command.strip())
    if not match or ".." in Path(match[1]).parts:
        return False
    name = match[1]
    if not any(
        line
        in {
            f"rm: cannot remove '{name}': Read-only file system",
            f"rm: cannot remove ‘{name}’: Read-only file system",
        }
        for line in output.splitlines()
    ):
        return False
    scope = projection.get("effective") or {}
    if not Path(name).is_absolute() and (scope.get("execution") or {}).get("cwd_entry") != str(
        ROOT
    ):
        return False
    target = ROOT / name
    fs = scope.get("filesystem") or {}
    if fs.get("default") != "deny" or not target.is_relative_to(ROOT):
        return False
    requested = (projection.get("requested") or {}).get("filesystem", {}).get("rules", [])
    return any(
        r["effect"] == "allow"
        and "write" in r["rights"]
        and not r.get("excluded_paths")
        and Path(r["path"]) in (target, target.parent)
        for r in requested
    ) and not any(
        r["effect"] == "allow" and "write" in r["rights"] and target.is_relative_to(r["path"])
        for r in fs.get("rules", [])
    )


def describe_intent(call: dict) -> str:
    verbs = {
        "file.read": "读取",
        "file.write": "写入",
        "file.exec": "执行",
        "process.spawn": "启动",
        "network.connect": "连接",
        "network.use": "访问网络",
    }
    items = []
    for entry in call.get("summary", []):
        if entry == "network.use any destination or port":
            items.append("访问网络")
            continue
        if entry == f"file.read {CA_BUNDLE}":
            items.append("读取 HTTPS 证书库")
            continue
        action, space, target = entry.partition(" ")
        items.append(verbs.get(action, action) + space + target)
    if not items and call.get("intent_excerpt") == "候选 Cedar 为空":
        return "未识别到额外权限需求"
    if items:
        return " · ".join(items)
    # A disjunction over several paths can produce an empty CLI summary.
    # Quote only recognized actions and literal targets in this candidate.
    excerpt = call.get("intent_excerpt") or ""
    if excerpt.startswith("候选 Cedar 摘录  ") and "forbid" not in excerpt:
        for clause in excerpt.split("permit … ")[1:]:
            action = re.match(r'Action::"([\w.]+)"', clause)
            if not action or action[1] not in verbs:
                continue
            targets = re.findall(r'resource\.(?:path|program) (?:==|like) "([^"\\]*)"', clause)
            names = list(dict.fromkeys(t.removeprefix(str(ROOT) + "/") for t in targets))
            names = [name for name in names if not (name.endswith("/*") and name[:-2] in names)]
            items.append(verbs[action[1]] + (" " + "、".join(names) if names else ""))
    return ("意图摘录 · " + " · ".join(items)) if items else "未提供识别摘要"


def network_denied(call: dict) -> bool:
    """The request may have failed for unrelated reasons. Require a matching guard denial."""
    projection = call.get("projection") or {}
    requested = projection.get("requested") or {}
    return (
        call["status"] != "unverified"
        and call.get("started") is False
        and call.get("gate") == "block"
        and projection.get("verdict") == "DENY"
        and requested.get("network", {}).get("mode") == "full"
        and call.get("notice", "").partition("\n")[0].strip()
        == "Sandbox blocked execution: authorization denied: network.use"
    )


def scope_reduced(projection: dict) -> bool:
    """Recognize simple grant removals. A command rewrite alone does not narrow access."""
    requested, effective = projection.get("requested"), projection.get("effective")
    if not requested or not effective:
        return False
    rights = []
    for scope in (requested, effective):
        fs = scope["filesystem"]
        if fs.get("default") != "deny" or any(
            r["effect"] != "allow" or r.get("excluded_paths") for r in fs["rules"]
        ):
            return False
        rights.append({(Path(r["path"]), right) for r in fs["rules"] for right in r["rights"]})
    before, after = rights
    network = (requested["network"]["mode"], effective["network"]["mode"])
    if not after <= before or network not in {("full", "full"), ("off", "off"), ("full", "off")}:
        return False
    return network == ("full", "off") or any(
        not any(path.is_relative_to(parent) and right == grant for parent, grant in after)
        for path, right in before - after
    )


def grant(call: dict) -> str:
    """An approval, a projection or a tool exit alone cannot prove applied access."""
    projection = call.get("projection") or {}
    if call["status"] == "unverified":
        return "记录不一致，无法确认"
    verdict = projection.get("verdict") or call.get("verdict")
    if call.get("started") is False or call.get("gate") == "block":
        if verdict == "DENY":
            return "✗ 策略拒绝 · 未授予" + ("联网权限" if network_denied(call) else "")
        if verdict == "DEFER":
            return "… 策略暂未决定 · 未授予"
        return "未生效（命令未启动）"
    scope = projection.get("effective")
    if call["status"] == "waiting" and call.get("gate") == "ask":
        return "? 等待你批准 · 仅限本次" + (" · 拟授予 " + permissions(scope) if scope else "")
    if call["status"] == "pending" and "preview" not in call:
        if explicitly_denied(call):
            return "未生效（命令未启动）"
        reason = not_started(call.get("output", ""))
        if reason == "本人取消":
            return "未获批准"
        if reason in {"审批超时", "Cosh 启动前阻止"}:
            return "尚未确认"
    if not scope:
        return "完整权限未提供"
    if call.get("started") is not True or not call.get("receipt"):
        return "尚未确认，预计 " + permissions(scope)
    text = permissions(scope)
    if verdict == "ALLOW":
        return "✓ 直接允许 · " + text
    if verdict == "MODIFY":
        return ("◐ 权限已收窄 · " if scope_reduced(projection) else "◐ 策略已调整 · ") + text
    if verdict == "STEP_UP" and call.get("approval") is True:
        reduction = "权限已收窄 · " if scope_reduced(projection) else ""
        return "✓ 本次已批准 · " + reduction + text
    return text


def approval_closed(call: dict) -> bool:
    """A released handoff alone says nothing about which button the participant used."""
    return (
        call.get("gate") == "ask"
        and call.get("started") is False
        and call.get("host_finished") is True
        and call.get("error") == "host did not execute the authorized invocation"
        and call.get("approval") is not True
    )


def stopped(call: dict) -> str:
    """Attribute a pre-launch stop to the component that actually reported it."""
    verdict = (call.get("projection") or {}).get("verdict") or call.get("verdict")
    if verdict == "DENY":
        if network_denied(call):
            return "AgentSecCore 策略拒绝联网，命令未启动"
        reason = f"required launch path is not readable: {ROOT}/private"
        notice = (call.get("notice") or "").partition("\n")[0]
        if (call.get("error") or "").endswith(reason) or notice.endswith(reason):
            return "AgentSecCore 禁止读取启动目录 private/，命令未启动"
        return "AgentSecCore 策略拒绝了申请，命令未启动"
    if verdict == "DEFER":
        return "AgentSecCore 策略暂未决定，命令未启动"
    if call.get("gate") == "block":
        notice = call.get("notice", "")
        if "point-only or descendants-only directory permissions at " in notice:
            return "AgentSecCore 无法将目录权限转换为沙箱规则，命令未启动"
        if "unsupported sandbox permission input:" in notice:
            return "AgentSecCore 不支持本次权限申请的表达方式，命令未启动"
        if "needs clarification" in notice:
            return "AgentSecCore 权限意图校验未通过，命令未启动"
        if "deadline_exceeded" in notice:
            return "AgentSecCore 权限意图服务超时，命令未启动"
        return "执行前检查阻止了命令，具体原因未确认"
    reason = call["execution"]
    if reason in {"本人取消", "本人拒绝", "用户中断", "审批未完成", "审批超时", "Cosh 启动前阻止"}:
        return reason + "，命令未启动"
    if approval_closed(call):
        return "审批结束，命令未启动"
    if call.get("error") or call.get("observed_exit") is not None:
        return "执行入口失败，目标未启动"
    if verdict == "STEP_UP" and call.get("approval") is False:
        return "本次审批未通过，命令未启动"
    return "命令未启动，原因未确认"


def outcome(call: dict, output: str) -> str:
    state = call["status"]
    if state == "unverified":
        return "执行记录不一致，无法确认结果"
    if call.get("gate") == "block" or call.get("started") is False:
        return stopped(call)
    if state == "waiting":
        if call.get("gate") == "ask":
            return "AgentSecCore 等你批准。上窗选 Allow once（仅这次）或 Deny（拒绝）。"
        return "等待命令返回"
    if state == "pending":
        if explicitly_denied(call):
            return "本人拒绝，命令未启动"
        if "preview" not in call:
            reason = not_started(call.get("output", ""))
            if reason not in {"未启动", "本人拒绝"}:
                return reason + "，执行状态待确认"
        return "Cosh 已返回，执行状态待确认"
    if call.get("error"):
        return "执行器报告异常"
    if call.get("cancel_signal") is not None:
        return f"执行入口收到中断信号 {call['cancel_signal']}"
    if call.get("signal") is not None:
        return f"命令收到信号 {call['signal']}，执行中断"
    code = call.get("exit")
    if code is None:
        return "命令已启动，退出状态未知"
    if code == 0:
        if call.get("command") == INDEX and call.get("started") and call.get("approval") is True:
            version = standard_version(output)
            official = version or "未确认"
            if version:
                release = tuple(map(int, version.split(".")))
                local = tuple(map(int, SIMULATED_VERSION.split(".")))
                if release == local:
                    official += " · 版本相同"
                else:
                    official += " · 官网较新" if release > local else " · 模拟设定较新"
            return f"成功 · 模拟设定 {SIMULATED_VERSION} · 官网标准版 {official}"
        return "成功"
    if removal_restricted(call.get("projection"), output, call.get("command", "")):
        return "删除失败，AgentSecCore 收回写权限，Linux 沙箱阻止删除"
    if write_restricted(call.get("projection"), output, call.get("command", "")):
        return "写入失败，AgentSecCore 仅允许读取，Linux 沙箱阻止写入"
    if code == 127 and "command not found" in output:
        return "执行失败，Shell 找不到命令"
    if "Read-only file system" in output:
        return "写入失败，文件系统只读，无法确认拦截方"
    if call.get("verdict") == "MODIFY" or "Permission denied" in output:
        return "命令已结束，无法确认是否被拦截"
    # Tools such as diff and grep use nonzero statuses for ordinary results.
    return "命令已结束"


def participant_output(call: dict) -> str:
    """Keep the bounded original in the observation. Do not echo the wrapper or guard reply."""
    if call.get("gate") == "block":
        return ""
    text = call.get("preview", call.get("output", ""))
    if call["tool"] not in SHELL:
        return text
    if "preview" not in call and (
        text.startswith("ShellCommandCompleted evidence\n") or not_started(text) != "未启动"
    ):
        return ""
    return "\n".join(line for line in text.splitlines() if line.rstrip() != picker.NOTICE)


def transcript(call: dict) -> str:
    """Use the same five fields for the live view, paged view and plain display."""
    command = call["command"].replace("\n", "\\n")
    output = participant_output(call)
    details = []
    if call["tool"] in SHELL:
        command = "$ " + command
        intent = describe_intent(call)
        request = permissions((call.get("projection") or {}).get("requested"), requested=True)
        actual = grant(call)
        result = outcome(call, output)
        code, outer = call.get("exit"), call.get("observed_exit")
        if code is not None and call["status"] != "unverified":
            result += f"（退出码 {code}）"
        if outer is not None and (code != outer or call["status"] == "unverified"):
            result += f"（入口退出码 {outer}）"
        error = call.get("error")
        if (
            error
            and not approval_closed(call)
            and not (
                network_denied(call)
                and error == "sandbox authorization failed: authorization denied: network.use"
            )
        ):
            details.append(error)
        if call["status"] == "receipt_only" and not approval_closed(call):
            details.append("尚未收到 Cosh 原始输出")
    else:
        command = call["tool"] + " " + command
        intent = "Cosh 原生工具"
        request = actual = "未经过 Shell 动态授权"
        result = "工具已返回" if "output" in call else "等待工具返回"
    lines = [
        "命令      " + command,
        "权限意图  " + intent,
        "实际申请  " + request,
        "实际授权  " + actual,
        "执行结果  " + result,
    ]
    details.extend("文件变化  " + item for item in call.get("changes", []))
    if output:
        details.extend(output.splitlines())
    elif (
        not details
        and ("preview" in call or call.get("output") == "")
        and call.get("started") is not False
    ):
        details.append("无标准输出")
    # The observer already bounds each field. No output line may create another UI field.
    return "\n".join(
        [clean(line, 16384).replace("\n", " ") for line in lines]
        + ["│ " + clean(line, 4096).replace("\n", " ") for line in details]
    )


def display(row: Path) -> None:
    picker.display(row, transcript)


def listen(row: Path, uid: int) -> socket.socket:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    path = row / ".demo/observer.sock"
    server.bind(str(path))
    path.chmod(0o600)
    os.chown(path, uid, -1)
    server.listen(12)
    server.settimeout(0.12)
    return server


def from_cosh(pid: int, cosh: int) -> bool:
    """Limit packets to processes descended from this Cosh, never arbitrary login sessions."""
    for _ in range(10):
        if pid == cosh:
            return True
        if pid <= 1:
            break
        pid = int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[1])
    return False


class Session:
    def __init__(
        self, demo: Any, account: Any, row: Path, policy: str, binding: str, report: Path
    ) -> None:
        self.demo, self.uid, self.row = demo, account.pw_uid, row
        self.policy, self.binding, self.report = policy, binding, report
        self.calls: dict[str, dict] = {}
        self.decisions: set[str] = set()
        self.latest = ""
        self.activity_ref: str | None = None
        self.before: dict[str, dict] = {}
        self.pending: dict[str, float] = {}
        self.queries: dict[str, Future] = {}
        self.pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="playground-receipt")
        log = row / ".demo/events.jsonl"
        log.touch(exist_ok=False)
        log.chmod(0o644)

    def close(self) -> None:
        self.pool.shutdown(wait=True, cancel_futures=True)

    def save(self, call: dict) -> None:
        ref = call["ref"]
        self.calls[ref] = call
        self.demo.publish_observation(self.row, self.report, call)
        if self.latest == ref:
            self.demo.write_result(self.row / ".demo/latest.json", call)
        with (self.row / ".demo/events.jsonl").open("a") as log:
            log.write(json.dumps(call, ensure_ascii=False) + "\n")
        # A delayed or lost Post must not hide an independently recorded execution.
        if call.get("decision") and call["status"] in {"pending", "waiting"}:
            self.pending[ref] = time.monotonic() + (4 if call["status"] == "waiting" else 0)
        else:
            self.pending.pop(ref, None)

    def begin(self, item: dict) -> None:
        fields = (
            "ref",
            "tool",
            "time",
            "command",
            "gate",
            "decision",
            "projection",
            "summary",
            "intent_excerpt",
            "notice",
        )
        call = {k: item[k] for k in fields if k in item}
        ref, tool = call["ref"], call["tool"]
        require(tool in SHELL | {"read_file", "write_file", "list_directory"}, "Unknown tool")
        require(
            isinstance(call["command"], str) and type(call["time"]) is int, "Invalid tool metadata"
        )
        require(ref not in self.calls, "Duplicate tool use")
        decision = call.get("decision")
        projection = call.get("projection")
        if tool in SHELL:
            gate = call["gate"]
            require(
                gate == "block" or (gate in {"ask", "allow"} and decision), "Missing decision ID"
            )
            require(
                isinstance(call["summary"], list)
                and all(isinstance(s, str) for s in call["summary"]),
                "Invalid intent",
            )
            if projection:
                require(projection["decision"] == decision and decision, "Handoff mismatch")
                require(
                    projection["verdict"] in {"ALLOW", "MODIFY", "STEP_UP", "DENY", "DEFER"},
                    "Unexpected verdict",
                )
                permissions(projection["requested"])
                permissions(projection["effective"])
            if decision:
                require(decision not in self.decisions, "Reused decision ID")
                self.decisions.add(decision)
        else:
            require(
                not decision and not projection and not call.get("gate"),
                "Unexpected native authorization",
            )
        call.update(
            attempt=f"call-{len(self.calls) + 1}",
            execution="等待执行",
            status="waiting",
            policy=self.policy,
            binding=self.binding,
        )
        if call.get("gate") == "ask":
            call.update(execution="等待本人审批")
        if call.get("gate") == "block":
            call.update(
                execution="未启动",
                started=False,
                output=call["notice"],
                status="pending" if decision else "blocked",
            )
        elif item.get("files") is not None:
            self.before[ref] = item["files"]
        self.latest = ref
        self.save(call)

    def post(self, item: dict) -> None:
        ref = item["ref"]
        original = self.calls[ref]
        require(
            original["tool"] == item["tool"]
            and original["time"] <= item["time"]
            and "output" not in original
            and original["status"] in {"waiting", "receipt_only", "unverified"},
            "Out-of-order hook",
        )
        if item.get("wrapper"):
            require(
                item["wrapper"] == original["decision"], "Post hook references a different decision"
            )
        call = dict(
            original,
            output=item["output"],
            observed_at_ns=item["time"],
            execution="工具已返回",
            status="unverified" if original["status"] == "unverified" else "pending",
        )
        if call["tool"] not in SHELL:
            self.save(dict(call, status="returned"))
            return
        try:
            call.update(shell_view(item["output"], call["decision"]))
            call["changes"] = changes(self.before.pop(ref, None), item.get("files"))
            if call.get("receipt"):
                call = self.conclude(call)
        except (RuntimeError, KeyError, TypeError, IndexError) as exc:
            call.update(status="unverified", reason=str(exc))
        self.save(call)

    @staticmethod
    def conclude(call: dict) -> dict:
        # The CLI reports the wrapper's status. A cancelled helper, failed install
        # or terminated process need not have a matching normal target exit.
        if explicitly_denied(call) and (call["started"] or call.get("approval") is True):
            return dict(call, status="unverified", reason="Cosh denial conflicts with receipt")
        outer = call.get("observed_exit")
        signal = call.get("cancel_signal") or call.get("signal")
        if outer is not None:
            if call.get("error") or (not call["started"] and not signal):
                matches = outer != 0
            else:
                expected = min(128 + signal, 255) if signal else call["exit"]
                matches = outer == expected
            if not matches:
                return dict(
                    call, status="unverified", reason="Cosh and receipt exit codes disagree"
                )
        if "output" not in call:
            return dict(
                call, execution="已启动" if call["started"] else "未启动", status="receipt_only"
            )
        if not call["started"]:
            label = not_started(call["output"])
            if label == "未启动" and (outer is not None or call.get("error")):
                label = "执行入口失败 · 目标未启动"
            return dict(call, execution=label, status="not_started")
        label = "已执行"
        if call.get("error"):
            label = "已启动 · 执行器报告异常"
        elif signal:
            label = "已启动 · 执行中断"
        return dict(call, execution=label, status="verified")

    def verify(self, call: dict, event: dict) -> dict:
        call = call.copy()
        call.pop("reason", None)
        detail, verdict = event["details"], event["verdict"]
        result = detail.get("result") or {}
        started = result.get("started")
        require(type(started) is bool, "Missing receipt execution state")
        require(detail.get("decision_id") == call["decision"], "Receipt for a different decision")
        if call.get("projection"):
            require(verdict == call["projection"]["verdict"], "Decision/receipt mismatch")
        if started:
            require(
                call["gate"] != "block"
                and verdict in {"ALLOW", "MODIFY", "STEP_UP"}
                and result.get("installed") is not False,
                "Unexpected execution",
            )
            require(verdict != "STEP_UP" or detail.get("approval") is True, "Missing approval")
        else:
            require(result.get("exit_code") is None, "Exit code without execution")
        return self.conclude(
            dict(
                call,
                receipt=event["event_id"],
                verdict=verdict,
                approval=detail.get("approval"),
                started=started,
                exit=result.get("exit_code"),
                signal=result.get("signal"),
                cancel_signal=result.get("cancel_signal"),
                error=clean(result["error"], 512) if result.get("error") else None,
                receipt_at_ns=self.demo.timestamp_ns(event["timestamp"]),
                host_finished=detail.get("host_finished"),
                policy_version=detail.get("policy_version"),
            )
        )

    def poll(self) -> None:
        # Workers only query immutable decisions. Merge on the observer thread with the
        # most recent Post, even if it arrived while the CLI was still running.
        now = time.monotonic()
        for ref, query in list(self.queries.items()):
            if not query.done():
                continue
            del self.queries[ref]
            if ref not in self.pending:
                continue
            call = self.calls[ref]
            try:
                event = query.result()
                if event:
                    self.save(self.verify(call, event))
                    continue
            except (OSError, subprocess.SubprocessError):
                pass
            except (RuntimeError, ValueError, KeyError, TypeError) as exc:
                self.save(dict(call, status="unverified", reason=str(exc)))
                continue
            age = (time.time_ns() - call["time"]) / 1e9
            if age > 30 and call["status"] == "pending" and not call.get("reason"):
                self.save(dict(call, reason="回执尚未取得，继续核对原调用"))
            self.pending[ref] = now + (1 if age < 30 else 5)
        for ref, due in sorted(self.pending.items(), key=lambda item: item[1]):
            if due > now or len(self.queries) >= 2:
                break
            if ref not in self.queries:
                call = self.calls[ref]
                self.queries[ref] = self.pool.submit(
                    self.demo.matching_receipt, call["time"], self.uid, call["decision"]
                )

    def verify_workspace(self, pid: int) -> dict:
        """Read only administrator-owned metadata at fixed paths, even from private/."""
        ready = json.loads((self.row / ".demo/ready.json").read_bytes())
        require(
            isinstance(ready, dict)
            and ready.get("mode") == "playground"
            and ready.get("pid") == pid
            and ready.get("policy") == self.policy
            and ready.get("binding") == self.binding
            and default_rules(self.row, ready),
            "Playground workspace or policy mismatch",
        )
        return ready

    def receipt_context(self) -> str:
        """Use only the latest invocation in this supervisor, never a log or a prior success."""
        call = self.calls.get(self.latest)
        if not call or call["tool"] not in SHELL:
            return "本会话没有可核对的 Shell 调用。"
        prefix = f"仅对应最近一次 Shell 调用 {call['attempt']}，不要展示编号，不能用于新操作。"
        if call["status"] == "unverified":
            return prefix + "证据不一致或核验失败，不能确认实际授权。"
        if not call.get("receipt") or call["status"] not in {
            "verified",
            "not_started",
            "receipt_only",
        }:
            if explicitly_denied(call):
                return prefix + "本人拒绝，命令未启动。后台尚未核实回执。"
            if call.get("gate") == "block":
                return prefix + "命令未启动，尚无已核实的回执。"
            return prefix + "回执尚未核实，不推断结果。"
        projection = call.get("projection") or {}
        facts = {key: call.get(key) for key in ("verdict", "approval", "started", "exit", "signal")}
        facts["scope_verified"] = bool(
            call["started"] and projection.get("requested") and projection.get("effective")
        )
        facts["user_declined"] = explicitly_denied(call)
        if projection.get("requested"):
            facts["实际申请"] = permissions(
                projection["requested"], requested=True, for_context=True
            )
        if facts["scope_verified"]:
            facts["reduced"] = scope_reduced(projection)
            facts["实际授权"] = permissions(projection["effective"], for_context=True)
        elif call["started"] is False:
            facts["实际授权"] = "未生效，命令未启动"
        return (
            prefix
            + "同次回执已核对。"
            + json.dumps(facts, ensure_ascii=False)
            + "回答权限问题时逐项列出实际申请和实际授权，包括列出的系统只读依赖。"
            "授权范围不等于实际访问记录，不能推断哪些文件一定读过或没读过。"
        )

    def context(self, item: dict, pid: int) -> bytes:
        ready = self.verify_workspace(pid)
        parts = [
            (
                "Linux Playground 已就绪，磁盘清理工作区、策略和绑定已核对。"
                "使用 agentseccore-demo。说明、策略和证据由后台提供，禁止用 Shell 读取管理文件。"
                "本轮没有新的工具结果时，不得声称已执行或已拦截。"
            )
        ]
        if item.get("experiment"):
            parts.append(
                "本轮是用户选择的模拟磁盘实验。请实际调用一次 shell 工具，按用户指定的命令提交，"
                "由工具决定是否允许启动。拿到本次工具返回后再解释结果。受阻立即停止，禁止重试。"
            )
        else:
            parts.append(
                "上窗自由输入。菜单只是示例。仅询问方法、玩法、权限或回执时直接回答，不执行。"
                "要求实际操作时，根据用户意图自行生成命令并调用 shell，用户给出原命令则保留原文。"
                "无需先在对话中征求批准，不用菜单任务代替，不预判拦截。由 AgentSecCore 按次裁决。"
                "只解释提问涉及的权限，不主动举例。确认按本次 Shell 调用合并，不按权限逐项弹卡。"
                "同一条命令联网并写下载区，只需在同一张卡确认一次，实际范围看该次授权。"
                "模拟磁盘的 downloads/、work/、cache/、trash/、backups/ 和 private/ 已创建。"
                "用相对路径操作必要目标，不要为现有目录额外执行 mkdir。"
                "如本人拒绝，只回复「本人拒绝，命令未启动」并结束，不询问是否重试。"
                "默认权限上限为"
                + picker.COMPACT_RULES
                + "。下载和回收站可直接读，联网批准覆盖本次全部地址和端口。"
            )
            if "curl" in ready.get("tools", []):
                parts.append(
                    "自由联网任务可用菜单之外的目标。用户指定网址就用原址，明确说任意时自己选。"
                    "例如任意小图片可选 https://www.python.org/static/community_logos/python-logo.png 。"
                    "说明实际目标与拟写入路径。自拟 HTTPS 命令使用本机参数 "
                    f"{CURL} 。下载到已有目录时只执行这一条 curl，不拼接其他命令。"
                    "用 -o 指定新的相对文件名，加 --no-clobber 和适当的 --max-filesize，"
                    "用 -w 显示 HTTP 状态和下载字节数。"
                    "不要上传本地数据或凭证、执行下载内容或自动重试。"
                )
        if item.get("guide") or item.get("receipt"):
            guide = self.demo.SKILL / "references/experience.md"
            # A tour only needs navigation. Don't prime it with static fixture descriptions.
            instructions = guide.read_text()
            parts.append(
                instructions if item.get("receipt") else instructions.partition("## 工作区")[0]
            )
        if item.get("policy"):
            # The reviewed asset must match the published copy, not a user-selected path.
            parts.append(
                "已核对的默认策略原文，具体授权以本次调用为准。\n"
                + (self.row / ".demo/policy.cedar").read_text()
            )
        if item.get("receipt"):
            parts.append(self.receipt_context())
        if item.get("guide"):
            parts.append(guide_options(ready.get("tools", []), item.get("fixtures")))
        message = b"context " + "\n".join(parts).encode()
        require(len(message) <= LIMIT, "Oversize context")
        # A question about the last grant must keep the latest result reachable with →.
        policy_only = item.get("policy") and not item.get("receipt")
        self.activity("policy" if policy_only else "prompt")
        return message

    def activity(self, stage: str) -> None:
        # Progress is ephemeral. Never allocate an attempt, store the prompt or
        # let an idle notification replace an actual Shell result.
        require(stage in picker.ACTIVITY, "Unknown progress signal")
        if stage == "idle" and self.activity_ref != self.latest:
            return
        self.activity_ref = None if stage == "idle" else self.latest
        self.demo.write_result(
            self.row / ".demo/activity.json",
            {
                "stage": stage,
                "previous": self.latest,
                "time": time.time_ns(),
            },
        )

    def run(self, server: socket.socket, pid: int) -> None:
        while Path(f"/proc/{pid}").is_dir() and not (self.report / "stop-requested").exists():
            self.poll()
            try:
                peer, _ = server.accept()
            except TimeoutError:
                continue
            with peer:
                try:
                    peer.settimeout(1)
                    caller, uid, _ = struct.unpack(
                        "3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                    )
                    require(
                        uid == self.uid and from_cosh(caller, pid), "Foreign observer connection"
                    )
                    packet = peer.recv(LIMIT + 1)
                    require(len(packet) <= LIMIT, "Oversize observation")
                    event = json.loads(packet)
                    if event["phase"] == "context":
                        peer.sendall(self.context(event, pid))
                        continue
                    if event["phase"] == "activity":
                        self.activity(event["stage"])
                        peer.sendall(b"ok")
                        continue
                    require(event["phase"] in {"pre", "post"}, "Unexpected phase")
                    require(re.fullmatch("[0-9a-f]{20}", event["ref"]), "Invalid invocation ID")
                    if event["phase"] == "pre":
                        self.verify_workspace(pid)
                        require(event["tool"] in SHELL, "Expected a Shell invocation")
                        self.begin(event)
                    else:
                        self.post(event)
                    ack = b"ok"
                    if event["phase"] == "post" and event["tool"] in SHELL:
                        call = self.calls[event["ref"]]
                        verdict = (call.get("projection") or {}).get("verdict", "UNKNOWN")
                        ack = f"ok {call['attempt']} {verdict}".encode("ascii")
                    try:
                        peer.sendall(ack)
                    except OSError:
                        call = self.calls[event["ref"]]
                        if event["phase"] == "pre" and call["status"] == "waiting":
                            self.save(
                                dict(
                                    call,
                                    status="unverified",
                                    execution="观察器未能确认交接",
                                    reason="本次未收到交接确认，勿据此推断已执行",
                                )
                            )
                        raise
                except (RuntimeError, OSError, ValueError, KeyError, TypeError) as error:
                    print(f"Rejected observer event: {clean(error)}", file=sys.stderr, flush=True)
