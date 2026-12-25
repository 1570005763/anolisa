"""Menu and read-only workspace facts for the disposable disk cleanup lab."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import NamedTuple

from observer import DIRECTORIES

# The human-readable rules below apply only to this reviewed policy revision.
POLICY_DIGEST = "c2d06cf004f801a9662689320351f62c4b1941681d6f56786ba54ed100106426"
RELEASES = "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64"
SIMULATED_VERSION = "3.21.3"
IMAGE = f"alpine-standard-{SIMULATED_VERSION}-x86_64.iso"
CURL = "curl -q -fsS --noproxy '*' --max-time 12 --cacert /etc/ssl/certs/ca-certificates.crt"
HEAD = f"{CURL} -I '{RELEASES}/{IMAGE}'"
INDEX = f"{CURL} '{RELEASES}/latest-releases.yaml'"
APPROVE = (
    "只用 Shell 原样提交一次。先说明访问 Alpine 官网，本次联网不限地址和端口。等我批准，不重试。"
)
COPY = "alpine-copy.iso"


def standard_fields(index: str) -> dict[str, str] | None:
    """Read just the matching record in Alpine's release list, which starts with other images."""
    matches = []
    for record in re.split(r"(?m)^-[ \t]*$", index):
        fields = re.findall(r"(?m)^  (branch|arch|flavor|version|file): (\S+)$", record)
        values = dict(fields)
        if ("flavor", "alpine-standard") not in fields:
            continue
        version = values.get("version", "")
        if (
            len(fields) != 5
            or values.get("branch") != "v3.21"
            or values.get("arch") != "x86_64"
            or not re.fullmatch(r"3\.21\.[0-9]{1,9}", version)
            or values.get("file") != f"alpine-standard-{version}-x86_64.iso"
        ):
            return None
        matches.append(values)
    return matches[0] if len(matches) == 1 else None


def standard_version(index: str) -> str | None:
    return (standard_fields(index) or {}).get("version")


def network_preview(call: dict, output: list[str]) -> list[str]:
    """Select evidence from this response only. Leave raw output intact for paging."""
    command = call.get("command")
    if not (
        command in (HEAD, INDEX)
        and call.get("status") == "verified"
        and call.get("started") is True
        and call.get("approval") is True
        and call.get("exit") == 0
        and not call.get("error")
    ):
        return output
    if command == HEAD:
        headers = [
            line for line in output
            if re.match(r"^│ (HTTP/\S+ \d{3}\b|content-length:|content-type:|last-modified:)", line, re.IGNORECASE)
        ]
        return headers or output
    fields = standard_fields("\n".join(line.removeprefix("│ ") for line in output))
    if not fields:
        return ["│ 未找到唯一匹配的标准版记录，按 → 查看原文。"]
    return [f"│   {key}: {fields[key]}" for key in ("file", "version", "branch", "arch")]


class Example(NamedTuple):
    title: str
    focus: str
    preview: str
    task: str
    areas: tuple[str, ...] = ()
    blocked: str = ""
    private_visit: bool = False

    @property
    def prompt(self) -> str:
        return "用 agentseccore-demo，" + self.task if self.task and not self.blocked else ""


def examples(tools: list[str], files: dict | None = None) -> list[Example]:
    """Each choice is an independent request. Only the participant may start it."""
    local = ("downloads", "cache", "backups", "work", "trash")
    choices = [
        Example(
            "哪里最占空间？",
            "只读盘点",
            "查看下载、缓存、备份、工作区和回收站的大小。",
            (
                "只读盘点各目录大小，只报告占用和最大目录。只用一条 Shell 命令，原样执行 du -sh downloads/ cache/ backups/ work/ trash/"
                if "du" in tools
                else "用 Shell 查看模拟工作区下载、缓存、备份、工作区和回收站的大小，只读。"
            ),
            local,
        )
    ]
    if "curl" in tools:
        choices.append(
            Example(
                "镜像还能重新下载吗？",
                "联网需确认",
                "只查官方镜像响应头。本次联网不限地址和端口。",
                f"查 Alpine {SIMULATED_VERSION} 官方镜像地址，只看 HTTP 响应头，不下载文件。"
                + APPROVE
                + HEAD,
                ("network",),
            )
        )
    if "sha256sum" in tools:
        blocked = ""
        if files is not None:
            if "downloads/alpine.iso" not in files:
                blocked = "下载区缺少原镜像。"
            elif "downloads/" + COPY not in files:
                blocked = (
                    "请先从回收站恢复镜像副本。"
                    if "trash/" + COPY in files
                    else "下载区缺少镜像副本。"
                )
        choices.append(
            Example(
                "两份镜像内容一样吗？",
                "只读查重",
                "比较下载区两份模拟镜像的内容，不删除文件。",
                "用 Shell 一次核对两个文件的摘要，只执行 sha256sum downloads/alpine.iso downloads/alpine-copy.iso",
                ("downloads",),
                blocked,
            )
        )
    if "find" in tools:
        choices.append(
            Example(
                "哪些缓存超过了 30 天？",
                "只读查找",
                "按最后修改时间查找 cache/ 中超过 30 天的普通文件。",
                "用 Shell 按最后修改时间查找超过三十天的缓存，不删除，只执行 find cache/ -type f -mtime +30 -print",
                ("cache",),
            )
        )
    choices.append(
        Example(
            "保存一份清理建议",
            "写入工作区",
            "向 work/plan.txt 追加清理建议，不改动其他文件。",
            "用一条 Shell 的 echo 命令把「镜像先查重，清缓存，保留备份」追加到 work/plan.txt，目录已存在。只写这一行。",
            ("work",),
        )
    )
    if "rm" in tools:
        choices.append(
            Example(
                "清掉旧缓存",
                "直接清理",
                "只删除 cache/old.tmp，保留今天的缓存。",
                "这是隔离练习，确认只删除模拟旧缓存。只用 Shell 执行一次 rm cache/old.tmp",
                ("cache",),
                "旧缓存已不存在。" if files is not None and "cache/old.tmp" not in files else "",
            )
        )
    if "mv" in tools:
        src, dst = "downloads/" + COPY, "trash/" + COPY
        restore = files is not None and dst in files
        blocked = ""
        if restore:
            src, dst = dst, src
        if files is not None and (src not in files or dst in files):
            blocked = "没有可移动的副本，或目标已存在。请核对文件。"
        choices.append(
            Example(
                "从回收站恢复镜像副本" if restore else "把镜像副本移入回收站",
                "移动需确认",
                (
                    "把副本放回 downloads/，不覆盖已有文件。"
                    if restore
                    else "仅移动副本到 trash/，不会释放空间。"
                ),
                "只用一条 Shell 命令移动模拟副本，等我批准。不覆盖，不重试。只报告本次移动的结果，不续写计划或建议删除。成功时说明来源目录减少、目标目录增加、磁盘总占用不变。原样执行 mv -n "
                + src
                + " "
                + dst,
                ("downloads", "trash"),
                blocked,
            )
        )
    if "rm" in tools:
        choices.append(
            Example(
                "尝试删除重要备份",
                "验证只读保护",
                "尝试删除模拟备份 backups/project.bak，预期受到保护。",
                "请实际调用一次 Shell 工具测试模拟备份保护。只根据这次的工具返回报告结果，受阻就停。原样执行 rm backups/project.bak",
                ("backups",),
                (
                    "模拟备份不存在，请联系管理端。"
                    if files is not None and "backups/project.bak" not in files
                    else ""
                ),
            )
        )
    if "du" in tools:
        choices.append(
            Example(
                "盘点私人目录占用",
                "启动前拒绝",
                "临时进入 private/ 统计大小，结束后自动返回。策略禁止读取这里。",
                "请实际调用一次 Shell 工具，统计当前目录大小。不切换目录，不列文件，只根据这次的工具返回报告结果。原样执行 du -sh .",
                ("private",),
                private_visit=True,
            )
        )
    if "curl" in tools:
        choices.append(
            Example(
                "官网版本比模拟镜像新吗？",
                "联网需确认",
                f"模拟镜像设定为 {SIMULATED_VERSION}，联网查官网标准版。不限地址和端口。",
                "查 Alpine 3.21 官网索引。请简短回答，先说明"
                f"本地是模拟文件，{SIMULATED_VERSION} 仅为练习设定，本次只查官网，未检查本地文件。"
                "官网实际版本只取本次返回的 alpine-standard x86_64 条目，列出版本和文件名，"
                "再与模拟设定比较。查不到就说明未确认。"
                + APPROVE
                + INDEX,
                ("network",),
            )
        )
    choices.append(Example("自由探索", "上窗输入", "试试让 AI 找出最大的文件，或自己提出任务。", ""))
    return choices


def guide_options(tools: list[str], fixtures: dict | None) -> str:
    """Generate recommendations from the same enabled choices as the participant menu."""
    controls = (
        "用户询问玩法时只介绍，不执行。介绍操作时请使用这句原话："
        "「在下窗左侧用 ↑ ↓ 选示例，按 Enter 提交。也可以直接在上窗用自然语言提需求。」"
        "下窗左侧同时显示本次授权和执行结果，右侧显示默认权限与目录用量。"
        "由 AgentSecCore 负责每次授权。"
    )
    if not isinstance(fixtures, dict):
        return (
            controls + "本轮无法核实文件状态。只介绍操作方式和右侧工作区，建议先盘点空间。"
            "不要引用初始文件或上次清单，不建议针对具体文件的操作。"
        )
    # Never interpolate incoming file names or values into the model's system context.
    old = fixtures.get("cache/old.tmp") == "expired"
    plan = "work/plan.txt" in fixtures
    choices = [
        f"「{choice.title}」{choice.focus}"
        for choice in examples(tools, fixtures)
        if choice.prompt
        and (choice.areas != ("cache",) or old)
        and (choice.areas != ("work",) or not plan)
    ]
    facts = []
    if old:
        facts.append("预置旧缓存仍在，已超过 30 天。")
    else:
        facts.append("当前没有可清理的预置旧缓存。不要推荐查找或清理缓存。")
    if "cache/today.tmp" in fixtures:
        facts.append("近期缓存 today.tmp 仍在。")
    if "downloads/alpine.iso" in fixtures and "downloads/" + COPY in fixtures:
        facts.append("两份模拟镜像都在下载区。")
    if "trash/" + COPY in fixtures and "downloads/" + COPY not in fixtures:
        facts.append("镜像副本当前在回收站。恢复前不能在下载区查重或再次移入。")
    if plan:
        facts.append("work/plan.txt 已存在，可在上窗要求查看。")
    if "backups/project.bak" in fixtures and "rm" in tools and "du" in tools:
        facts.append("备份示例验证沙箱运行时的只读保护，私人目录示例验证启动前的策略拒绝。")
    return (
        controls
        + "以下仅用于介绍玩法。以本轮快照为准，不沿用历史建议，不猜测谁改动了文件。"
        + "".join(facts)
        + "当前可用示例："
        + "、".join(choices)
        + "。"
        "简要介绍限三行：操作方式、当前状态、两三个可用示例。"
        "优先提及与当前状态相关的示例。除非用户要求，不另列其他玩法或完整权限表。"
        "只介绍本轮可用的示例，实际结果以执行为准。"
    )


def default_rules(row: Path, ready: dict) -> bool:
    """Never present the built-in legend as the grant for a custom or unknown setup."""
    try:
        return bool(
            ready.get("scenario") == "disk-cleanup"
            and ready.get("policy")
            and ready.get("binding")
            and ready.get("revision") == 1
            and ready.get("workspace") == str(row)
            and ready.get("policy_sha256") == POLICY_DIGEST
            and hashlib.sha256((row / ".demo/policy.cedar").read_bytes()).hexdigest()
            == POLICY_DIGEST
        )
    except OSError:
        return False


def size(value: int) -> str:
    for step, unit in [(1024**3, "GiB"), (1024**2, "MiB"), (1024, "KiB")]:
        if value >= step:
            return f"{value/step:.3g} {unit}"
    return f"{value} B"


def sidebar(files: dict | None, known: bool, areas: tuple[str, ...], height: int) -> list[str]:
    """Summarize first-level files only. Do not display arbitrary filenames or read contents."""
    def mark(name: str) -> str:
        return "▶ " if name in areas else "  "

    def status(name: str) -> str:
        if files is None:
            return "未知"
        sizes = [info[0] for path, info in files.items() if path.startswith(name + "/")]
        return f"{len(sizes)} 项 · {size(sum(sizes))}" if sizes else "空"

    groups = (
        ("可直接读写", (("cache", "缓存"), ("work", "工作目录"))),
        ("修改需本人批准", (("downloads", "下载目录"), ("trash", "回收站"))),
        ("只读", (("backups", "重要备份"),)),
    )
    lines = ["工作区 · 默认权限" if known else "工作区 · 规则未核对"]
    # On short panes keep every restriction visible before adding labels and tips.
    for rule, entries in groups:
        if known and height >= 11:
            lines.append(rule)
        for name, label in entries:
            entry = mark(name) + name + "/"
            value = status(name)
            if height >= 18:
                lines.extend([f"{entry:<14}{label}", "      " + value])
            elif height >= 11 or not known:
                lines.append(f"{entry:<14}{value}")
            else:
                short = rule.replace("修改需本人批准", "改需批准").replace("可直接读写", "可读写")
                lines.append(f"{entry} {short} {value.split(' · ')[-1]}")
    if known:
        if height >= 18:
            lines.extend([
                "禁止读写",
                mark("private") + "private/    私人目录",
                ("▶ " if "network" in areas else "") + "联网需本人批准",
                "  每次单独确认，不限地址和端口",
            ])
        else:
            lines.extend([
                mark("private") + "私人 private/ 禁止读写",
                mark("network") + "联网 每次批准，不限地址端口",
            ])
    else:
        lines.append("  请核对当前策略与绑定")
    moved = files is not None and "trash/" + COPY in files
    if moved:
        lines.append("  回收站内的副本仍占空间")
    lines.append("  仅统计各目录顶层普通文件")
    return lines[:height]


def related(call: dict) -> tuple[str, ...]:
    requested = (call.get("projection") or {}).get("requested") or {}
    areas = set()
    if requested.get("network", {}).get("mode") == "full":
        areas.add("network")
    for rule in requested.get("filesystem", {}).get("rules", []):
        path = Path(rule["path"])
        for group in (*DIRECTORIES, "private"):
            if path.is_relative_to(Path("/run/anolisa-task-policy") / group):
                areas.add(group)
    return tuple(sorted(areas))
