"""Observe the installed Cosh hook without proposing, approving or executing anything."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import socket
import stat
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path("/run/anolisa-task-policy")
SOCKET = ROOT / ".demo" / "observer.sock"
LIMIT = 65536
SHELL = {"shell", "run_shell_command"}


def clean(value: object, size: int = 1800) -> str:
    """Keep synthetic terminal text readable, with untrusted controls and credentials removed."""
    text = str(value)
    text = re.sub(
        r"(?i)(?:authorization|api[_-]?key|password|token)\s*[:=]\s*[^\n]+", "[redacted]", text
    )
    text = re.sub(r"\b(?:gh[pousr]_|github_pat_|sk-)[\w-]+", "[redacted]", text)
    text = "".join(c if c.isprintable() or c == "\n" else " " for c in text)
    return text[:size] + ("…" if len(text) > size else "")


def handoff(command: str) -> str | None:
    try:
        parts = shlex.split(command)
    except ValueError:
        return None
    if len(parts) == 7 and parts[3:6] == ["sandbox", "hook", "execute"]:
        return parts[6]
    return None


# Observe ordinary account metadata only. Never open user files in the administrator process.
DIRECTORIES = ("downloads", "cache", "work", "trash", "backups")


CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
RESOLVER_FILES = {
    "/etc/hosts",
    "/etc/host.conf",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/run/systemd/resolve/stub-resolv.conf",
    "/run/systemd/resolve/resolv.conf",
}


def require(ok: object, message: str) -> None:
    if not ok:
        raise RuntimeError(message)


FIXTURES = {
    *DIRECTORIES,
    "private",
    "cache/old.tmp",
    "cache/today.tmp",
    "work/plan.txt",
    "backups/project.bak",
    "downloads/alpine.iso",
    "downloads/alpine-copy.iso",
    "trash/alpine-copy.iso",
}


def permissions(value: dict | None, *, requested: bool = False, for_context: bool = False) -> str:
    """Render rules, never infer permissions from a command or a successful exit."""
    if value is None:
        return "未提供"
    groups: dict[tuple, set] = {}
    for rule in value["filesystem"]["rules"]:
        path = Path(rule["path"])
        rights = set(rule["rights"])
        require(rule["effect"] in {"allow", "deny"} and path.is_absolute(), "Invalid file rule")
        require(bool(rights) and rights <= {"read", "write"}, "Unknown file right")
        # Hide only ordinary loader dependencies. Parent grants and exceptions stay visible.
        if (
            str(path)
            in {"/bin", "/lib", "/lib64", "/usr/bin", "/usr/lib", "/usr/lib64", "/etc/ld.so.cache"}
            and rule["effect"] == "allow"
            and rights == {"read"}
            and not rule.get("excluded_paths")
        ):
            continue
        key = path, rule["effect"], tuple(rule.get("excluded_paths", []))
        groups.setdefault(key, set()).update(rights)
    labels = []
    mode = value["network"]["mode"]
    for (path, effect, excluded), rights in groups.items():
        # Collapse only routine, unqualified, read-only network dependencies.
        if mode == "full" and effect == "allow" and rights == {"read"} and not excluded:
            if str(path) in RESOLVER_FILES:
                if "读域名解析配置" not in labels:
                    labels.append("读域名解析配置")
                continue
            if str(path) == CA_BUNDLE:
                labels.append("读 HTTPS 证书库")
                continue
        right = "读写" if len(rights) == 2 else ("写" if "write" in rights else "读")
        target = str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)
        # Hook context has system priority. Never promote a participant-selected path
        # or exclusion into it. Only the participant pane may show those strings.
        if for_context and target not in FIXTURES:
            target = "其他路径（见下窗）"
        if target in (*DIRECTORIES, "private"):
            target += "/（目录）"
        if excluded:
            target += "（有排除项，见下窗）" if for_context else " (除 " + ", ".join(excluded) + ")"
        labels.append(("禁" if effect == "deny" else "") + right + " " + target)
    if for_context and (
        mode not in {"off", "full"} or value["filesystem"].get("default") != "deny"
    ):
        return "范围见下窗"
    if value["filesystem"].get("default") != "deny":
        labels.append("文件默认规则 " + str(value["filesystem"].get("default", "未提供")))
    elif not labels and mode == "off":
        return "无需额外的文件或网络权限" if requested else "仅基础运行权限（不能读写工作区或联网）"
    elif not labels and not requested:
        labels.append("工作区无文件读写授权")
    if mode == "off":
        if not requested:
            labels.append("网络关闭")
    elif mode == "full":
        labels.insert(0, "联网（不限地址和端口）")
    else:
        labels.append(f"网络 {mode}")
    return clean(" · ".join(labels), 1024)


@contextmanager
def directory_entries(path: Path) -> Iterator[Iterator[os.DirEntry[str]]]:
    """Do not follow a replaced top-level directory when collecting file metadata."""
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        with os.scandir(fd) as entries:
            yield entries
    finally:
        os.close(fd)


def inventory(root: Path = ROOT) -> dict | None:
    files = {}
    try:
        for folder in DIRECTORIES:
            with directory_entries(root / folder) as entries:
                for entry in entries:
                    if len(files) >= 64 or clean(entry.name, 128) != entry.name:
                        return None
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode):
                        files[f"{folder}/{entry.name}"] = [info.st_size, info.st_mtime_ns]
    except OSError:
        return None
    return files


def guide_state() -> dict[str, str] | None:
    """Take a fresh, bounded metadata snapshot as the participant, never as root."""
    files = inventory()
    if files is None:
        return None
    state = {name: "present" for name in FIXTURES if name in files}
    # Match the menu's find -mtime +30. A freshly recreated old.tmp is not old.
    if "cache/old.tmp" in state:
        age = time.time_ns() - files["cache/old.tmp"][1]
        if age >= 31 * 86400 * 1_000_000_000:
            state["cache/old.tmp"] = "expired"
    return state


def candidate_excerpt(policy: str) -> str:
    """Quote the candidate when the CLI cannot summarize its conditions. Never evaluate it."""
    if not policy.strip():
        return "候选 Cedar 为空"
    fragments = re.findall(
        r'\b(?:permit|forbid)(?=\s*\()|\bAction::"[\w.]+"|'
        r'\bresource\.(?:path|program)\s*(?:==|like)\s*"(?:[^"\\]|\\.)*"',
        policy[:8192],
    )
    text = " … ".join(fragments) if fragments else policy.strip()
    return "候选 Cedar 摘录  " + clean(text, 1800).replace("\n", " ")


def observation(
    data: dict,
    reply: dict | None = None,
    projection: dict | None = None,
    summary: list | None = None,
    candidate: str | None = None,
) -> dict | None:
    name = data["tool_name"].lower()
    incoming = data["tool_input"]
    session, tool_id = data["session_id"], data["tool_use_id"]
    if not session or not tool_id:
        raise ValueError("Missing Cosh session or tool invocation")
    ref = hashlib.sha256(json.dumps([session, data.get("run_id"), tool_id]).encode()).hexdigest()[
        :20
    ]
    item: dict[str, Any] = {"ref": ref, "tool": name, "time": time.time_ns()}
    raw = incoming.get("command", "")
    if data.get("timestamp") and data["hook_event_name"] == "PreToolUse":
        # A DENY receipt may already exist by the time the guard returns.
        stamp = datetime.fromisoformat(data["timestamp"])
        item["time"] = int(stamp.timestamp()) * 1_000_000_000 + stamp.microsecond * 1000
    if name not in SHELL:
        filename = (
            incoming.get("file_path") or incoming.get("path") or incoming.get("absolute_path")
        )
        if not filename:
            return None
        path = Path(os.path.normpath(Path(data["cwd"]) / filename))
        if not path.is_relative_to(ROOT):
            return None
        raw = str(path.relative_to(ROOT))
        if not Path(raw).parts or Path(raw).parts[0] not in DIRECTORIES + ("private",):
            return None
    if name in SHELL:
        item["files"] = inventory()
    if data["hook_event_name"] == "PostToolUse":
        text = data["tool_response"]["llmContent"]
        if name not in SHELL and Path(raw).parts[0] == "private":
            text = "[private response withheld]"
        return dict(
            item,
            phase="post",
            output=clean(text, 4096),
            wrapper=handoff(raw) if name in SHELL else None,
        )
    item.update(phase="pre", command=clean(raw, 4096))
    if reply is None:
        return item
    wrapped = reply.get("hookSpecificOutput", {}).get("tool_input", {}).get("command", "")
    decision = handoff(wrapped)
    if projection and decision and decision != projection.get("decision"):
        raise ValueError("Authorization and execution handoff disagree")
    item.update(
        gate=reply["decision"],
        decision=decision or (projection or {}).get("decision"),
        projection=projection,
        summary=[clean(line, 512) for line in (summary or [])[:24]],
        notice=clean(reply.get("systemMessage", ""), 4096),
    )
    if not summary and candidate is not None:
        item["intent_excerpt"] = candidate_excerpt(candidate)
    return item


def playground_cli(default: str | None) -> str | None:
    """Use the optional journal-enabled pair only for the dedicated Playground hook."""
    folder = Path("/opt/agentseccore-playground/bin")
    if os.environ.get("ASC_DEMO_OBSERVER") != "1" or not folder.exists():
        return default
    cli, helper = folder / "agent-sec-cli", folder / "linux-sandbox"
    for path in (*folder.parents, folder, cli, helper):
        info = path.lstat()
        kind = stat.S_ISREG if path in (cli, helper) else stat.S_ISDIR
        if (
            not kind(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
            or not info.st_mode & 1
        ):
            raise ValueError("Expected a root-controlled Playground runtime")
    return str(cli)


def post_context(ack: bytes) -> dict:
    """Only the supervisor's call number and verdict may enter the Cosh context."""
    match = re.fullmatch(rb"ok (call-[1-9][0-9]*) (ALLOW|MODIFY|STEP_UP|UNKNOWN)", ack)
    if not match:
        raise ValueError("Observer rejected this call")
    attempt, verdict = (v.decode("ascii") for v in match.groups())
    note = {
        "STEP_UP": "策略要求本次审批，批准结果以该回执的 approval 为准。",
        "MODIFY": "策略调整了权限，无需策略审批。若上窗询问，是 Cosh 的执行确认。",
        "ALLOW": "策略放行，无需策略审批。若上窗询问，是 Cosh 的执行确认。",
        "UNKNOWN": "策略裁决尚未核实。",
    }[verdict]
    context = (
        f"Linux Playground 内部核对信息。{note}"
        "后台已负责核验，下窗自动更新。只回复本次真实输出、文件变化或失败原因，"
        "只描述操作目标，不把目标文件或网址说成授权边界。实际授权以下窗为准。"
        "省略固定硬链接提示、编号、核验过程和历史，保留其他报错。不要为核对而调用工具。"
        f"内部关联 {attempt}。追问时只用后台提供的同次证据，不读文件、不执行查询命令。"
        "approval 为 null 不能推断 Cosh 未弹卡。未核实前不猜测实际授权、审批结果或拦截方，不要重跑命令。"
    )
    return {"hookSpecificOutput": {"additional_context": context}}


def send(item: dict | None) -> dict:
    if item is None:
        return {}
    encoded = json.dumps(item, ensure_ascii=False).encode()
    if len(encoded) > LIMIT:
        item.pop("files", None)
        encoded = json.dumps(item, ensure_ascii=False).encode()
    if len(encoded) > LIMIT:
        item.update(
            projection=None, summary=[], notice="Permission projection exceeded display limit"
        )
        encoded = json.dumps(item, ensure_ascii=False).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(3)
        peer.connect(str(SOCKET))
        peer.sendall(encoded)
        if item["phase"] == "context":
            message = peer.recv(LIMIT + 1)
            require(
                message.startswith(b"context ") and 8 < len(message) <= LIMIT,
                "Missing verified Playground context",
            )
            return {"hookSpecificOutput": {"additional_context": message[8:].decode()}}
        ack = peer.recv(128)
        if item["phase"] == "post" and item["tool"] in SHELL:
            return post_context(ack)
        if ack != b"ok":
            raise ValueError("Observer rejected this call")
        return {}


def report(
    data: dict,
    reply: dict,
    projection: dict | None = None,
    summary: list | None = None,
    candidate: str | None = None,
) -> dict:
    """Preserve decisions and handoff. Missing telemetry cannot create an allow."""
    if os.environ.get("ASC_DEMO_OBSERVER") == "1":
        try:
            item = observation(data, reply, projection, summary, candidate)
            send(item)
            if (
                item
                and reply.get("decision") == "ask"
                and projection
                and projection.get("verdict") == "STEP_UP"
                and projection.get("effective")
            ):
                # Cosh collapses the notice after the first line. Use the same scope
                # renderer as the lower pane, retaining the full guard details below it.
                scope = permissions(projection["effective"])
                message = (
                    f"拟授予 {scope}。Allow once 仅一次，Deny 拒绝。\n"
                    f"原命令  {item['command']}\n" + reply.get("systemMessage", "")
                )
                return dict(reply, systemMessage=message)
            # The pinned extension appends the *intent* as "Requested permissions".
            # Keep the original CLI message (including warnings) and present the
            # actual request instead. The receipt is the only proof of a grant.
            reason = reply.get("reason")
            if (
                item
                and reply.get("decision") == "allow"
                and projection
                and projection.get("requested")
                and isinstance(reason, str)
                and reason
                and reply.get("systemMessage", "").startswith(reason + "\nRequested permissions: ")
            ):
                request = permissions(projection["requested"], requested=True)
                return dict(reply, systemMessage=f"实际申请  {request}。实际授权见下窗。\n{reason}")
            if item and reply.get("decision") == "block":
                # Cosh may present this notice at turn end, after a different call succeeded.
                tag = f"[Hook {item['ref'][:10]}] "
                return dict(reply, systemMessage=tag + item["notice"])
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError):
            return {
                "decision": "block",
                "reason": "Demo observer unavailable. Check the supervisor.",
            }
    return reply


def progress(stage: str) -> None:
    """Best-effort UI telemetry. No prompt, arguments, file contents or decisions."""
    if os.environ.get("ASC_DEMO_OBSERVER") == "1":
        try:
            send({"phase": "activity", "stage": stage})
        except (OSError, ValueError):
            # The mandatory guard observer still verifies the eventual handoff.
            pass


def observe_hook(data: dict) -> dict:
    event = data["hook_event_name"]
    if event == "UserPromptSubmit":
        # Only topic flags and reviewed fixture states leave here. Never forward user text.
        prompt = data.get("prompt", "")
        try:
            # Menu text may mention a rule or ask for an explanation alongside a command.
            # Never prime an execution with a predicted verdict or an older receipt.
            if re.match(r"请?用 agentseccore-demo，", prompt) and re.search(
                r"用(?:一条)? Shell|调用一次 Shell|原样执行", prompt
            ):
                return send({"phase": "context", "experiment": True})
            guide = bool(
                re.search(
                    r"介绍|说明|玩法|上手|指南|帮助|推荐|下一步|接下来|示例|可以试|还能|能做什么|能干啥"
                    r"|有什[么麽].{0,6}(?:试|玩|做|体验)|(?:怎么|如何)(?:用|玩|开始|操作|体验)"
                    r"|带我体验|guide|help|tour|what (?:else )?can I (?:do|try)",
                    prompt,
                    re.IGNORECASE,
                )
            )
            return send(
                {
                    "phase": "context",
                    "guide": guide,
                    **({"fixtures": guide_state()} if guide else {}),
                    "policy": bool(
                        re.search(
                            r"权限|策略|规则|限制|policy|cedar|permission", prompt, re.IGNORECASE
                        )
                    ),
                    "receipt": bool(
                        re.search(
                            r"回执|凭证|核对|核验|刚才|上次|上一|授权|拒绝|拦截|证据|为什么|实际申请|谁拦|为何|刚刚|receipt|evidence",
                            prompt,
                            re.IGNORECASE,
                        )
                    ),
                }
            )
        except (OSError, ValueError, RuntimeError):
            return {"decision": "block", "reason": "工作区未就绪，请联系管理员检查体验环境。"}
    if event == "Stop":
        progress("idle")
        return {}
    if data["tool_name"].lower() not in SHELL:
        return {"decision": "block", "reason": "本次体验已禁用 Agent 原生文件工具。"}
    return send(observation(data))


if __name__ == "__main__":
    context = {}
    if os.environ.get("ASC_DEMO_OBSERVER") == "1":
        context = observe_hook(json.load(sys.stdin))
    print(json.dumps(context, ensure_ascii=False))
