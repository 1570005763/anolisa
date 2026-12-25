"""Offer optional prompts in the evidence pane of the dedicated Cosh tmux window."""

from __future__ import annotations

import json
import os
import re
import select
import subprocess
import sys
import termios
import time
import tty
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

import disk
from disk import Example, examples
from observer import inventory

ROOT = "/run/anolisa-task-policy"
NOTICE = (
    "linux-sandbox: warning: pre-existing hardlinks in writable paths may modify files outside "
    "write grants; writable paths are not scanned for hardlinks; continuing"
)
FREE = "请在上窗自由输入"
SENDING = "已送至上窗，等待 Cosh 接收"
NO_ACK = "未收到 Cosh 接收确认。请查看上窗，确认空闲后按 ← 返回菜单。"
SHORTCUTS = "← 示例 · → 最近执行详情 · Esc 回上窗"
FREE_RETURN = "点击下窗后按 ← 或直接按 F2 返回示例"
COMPACT_RULES = "缓存和工作区可写 · 下载和回收站修改、联网需批准 · 备份只读 · 私人禁读写"
ACTIVITY = {
    "prompt": "Cosh 已收到请求，等待 Agent 提交命令",
    "guide": "Agent 正在读取体验说明",
    "ready": "Agent 正在核对工作区和策略",
    "policy": "已读取当前权限规则，本轮未执行 Shell",
    "intent": "已收到 Shell 命令，正在识别权限意图",
    "idle": "本轮未提交 Shell 命令",
}


def tmux(*args: str) -> str:
    return subprocess.check_output(["tmux", *args], text=True, timeout=2, stderr=subprocess.DEVNULL)


def menu_prompt(choice: Example, previous: str) -> str:
    # Bash ignoredups can suppress a repeated prompt after a rejection. Alternate
    # two equivalent sentences only on explicit selection, without changing history settings.
    prompt = choice.prompt
    return "请" + prompt if prompt and prompt == previous else prompt


def plain_prompt(prompt: str) -> bool:
    # tmux -l types literal keys, but interactive Bash still parses the line.
    # Only the reviewed curl suffix has shell punctuation, in single quotes.
    body = prompt
    for command in (disk.HEAD, disk.INDEX):
        if prompt.endswith(command):
            body = prompt.removesuffix(command)
            break
    return (
        re.fullmatch(r"请?用 agentseccore-demo，[A-Za-z0-9 +/.,_\-\u4e00-\u9fff，。、「」]+", body)
        is not None
    )


def progress_text(current: str, stage: str) -> str:
    if stage == "idle" and current == ACTIVITY["policy"]:
        return current
    return ACTIVITY[stage]


class CoshPane(NamedTuple):
    pane: str
    pid: str
    command: str
    mode: str
    y: str
    x: str
    cwd: str


def cosh_pane(pid: int, *, active: bool = False) -> CoshPane:
    fmt = "#{pane_id} #{pane_pid} #{pane_current_command} #{pane_in_mode} #{cursor_y} #{cursor_x} #{pane_current_path}"
    args = ["list-panes", "-t", os.environ["TMUX_PANE"], "-F", fmt]
    if active:
        args.extend(
            ["-f", "#{&&:#{pane_active},#{&&:#{window_active},#{==:#{window_zoomed_flag},0}}}"]
        )
    rows = tmux(*args)
    matches = [p.split(maxsplit=6) for p in rows.splitlines() if p.split()[1:2] == [str(pid)]]
    if len(matches) != 1 or len(matches[0]) != 7:
        raise ValueError("Missing Cosh pane")
    pane = CoshPane(*matches[0])
    if not re.fullmatch(r"%[0-9]+", pane.pane):
        raise ValueError("Cosh is not active")
    return pane


def empty_prompt(target: CoshPane, directory: str | None = None) -> bool:
    """Retry only while Cosh is rendering. A partially typed command cancels the handoff."""
    pane, _, command, mode, y, x, cwd = target
    if command not in ("cosh", "cosh-ng") or mode != "0" or cwd not in (ROOT, directory):
        raise ValueError("Unexpected pane state")
    # Check only the live cursor line. Never print or store the participant's input.
    line = tmux("capture-pane", "-p", "-t", pane, "-S", y, "-E", y).rstrip("\n")
    expected = directory or ROOT
    prompts = (
        r"[\w.-]+@[\w.-]+:" + re.escape(expected),
        r"\[[\w.-]+@[\w.-]+ " + re.escape(Path(expected).name) + r"\]",
    )
    if directory is None:
        prompts += (r"bash-\d+\.\d+",)
    prompt = re.match("(?:" + "|".join(prompts) + r")\$", line, re.ASCII)
    if not prompt:
        return False
    if line[prompt.end() :] not in ("", " "):
        raise ValueError("Cosh input already in progress")
    # A blank prompt may have been redrawn between list-panes and capture-pane.
    # A stale cursor is never ready for input. Focus polling can resample it.
    return int(x) == prompt.end() + 1


PRIVATE = ROOT + "/private"
RECOVERY = "请核对上窗，空闲后执行 cd " + ROOT + " 再按 F2"


def guarded_line(target: CoshPane, text: str, *, focus: bool = False) -> None:
    """Recheck pane identity and cursor in tmux before typing a fixed menu line."""
    if text not in ("cd " + ROOT, "cd " + PRIVATE) and ("'" in text or not plain_prompt(text)):
        raise ValueError("Unexpected menu line")
    pane = target.pane
    state = (
        "#{pane_pid}:#{pane_current_command}:#{pane_in_mode}:"
        "#{cursor_x}:#{cursor_y}:#{window_zoomed_flag}"
    )
    expected = f"{target.pid}:{target.command}:0:{target.x}:{target.y}:0"
    guard = "#{==:" + state + "," + expected + "}"
    action = f"send-keys -t {pane} -l '{text}' ; send-keys -t {pane} Enter"
    if focus:
        action += " ; select-pane -t " + pane
    if tmux("if-shell", "-F", "-t", pane, guard, action, "display-message -p stale").strip():
        raise ValueError("Cosh cursor changed")


def change_directory(target: CoshPane, destination: str) -> CoshPane:
    # Wait for Bash to confirm the transition. Cosh itself can keep its original cwd.
    guarded_line(target, "cd " + destination)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        time.sleep(0.08)
        current = cosh_pane(int(target.pid))
        if current.pane != target.pane or current.mode != "0":
            break
        if current.command in ("cosh", "cosh-ng") and empty_prompt(current, destination):
            return current
    raise ValueError("Directory change unconfirmed")


class PrivateVisit:
    """Own only the directory change made for one explicit menu selection."""

    def __init__(self, pid: int, prompt: str) -> None:
        target = cosh_pane(pid)
        if not plain_prompt(prompt) or not empty_prompt(target, ROOT):
            raise ValueError("Expected an idle workspace prompt")
        self.pane = target.pane
        self.pid = pid
        self.previous: CoshPane | None = None
        self.confirmed = False
        target = change_directory(target, PRIVATE)
        self.sent = time.time_ns()
        guarded_line(target, prompt, focus=True)
        self.deadline = time.monotonic() + 180
        self.check_at = time.monotonic() + 5

    def poll(self) -> bool:
        # Stop on user input. Never queue a return command behind the model or a card.
        now = time.monotonic()
        if now >= self.deadline:
            raise ValueError("Still waiting for Cosh")
        if now < self.check_at:
            return False
        self.check_at = now + 0.15
        target = cosh_pane(self.pid)
        if target.pane != self.pane or target.mode != "0":
            raise ValueError("Pane changed")
        # The output of an in-flight tool can briefly echo the shell prompt.
        # Sample a settled cursor first, then require two empty input lines.
        if target != self.previous or target.command not in ("cosh", "cosh-ng"):
            self.previous = target
            self.confirmed = False
            return False
        if not empty_prompt(target, PRIVATE):
            self.confirmed = False
            return False
        if not self.confirmed:
            self.confirmed = True
            return False
        change_directory(target, ROOT)
        return True


class ReturnFocus:
    """Watch one fresh completion until the participant can use the lower pane again."""

    def __init__(self) -> None:
        self.started = time.time_ns()
        self.cancel()

    def cancel(self) -> None:
        self.ref = ""
        self.deadline = self.check_at = 0.0
        self.previous: CoshPane | None = None

    def observe(self, call: dict, *, new: bool) -> None:
        if new:
            self.cancel()
            if call.get("time", 0) >= self.started:
                self.ref = call["ref"]
        # A Post can precede the receipt. Never wait for the latter or rearm on late evidence.
        if self.ref == call["ref"] and call.get("status") not in (None, "waiting"):
            self.arm()

    def arm(self) -> None:
        self.cancel()
        self.deadline = time.monotonic() + 120

    def poll(self, pid: int) -> None:
        if not self.deadline:
            return
        now = time.monotonic()
        if now >= self.deadline:
            self.cancel()
            return
        if now < self.check_at:
            return
        self.check_at = now + 0.12
        try:
            target = cosh_pane(pid, active=True)
            # tmux reports the foreground child until Cosh regains the terminal.
            if target.command not in ("cosh", "cosh-ng") or not empty_prompt(target):
                self.previous = None
                return
            # Tool output can flash a prompt mid-turn. Require two stable samples and
            # recheck focus and cursor in tmux before selecting. Never send a key.
            if self.previous != target:
                self.previous = target
                return
            lower = os.environ["TMUX_PANE"]
            if re.fullmatch(r"%[0-9]+", lower):
                state = "#{pane_pid}:#{pane_active}:#{pane_in_mode}:#{cursor_x}:#{cursor_y}"
                expected = f"{pid}:1:0:{target.x}:{target.y}"
                guard = "#{==:" + state + "," + expected + "}"
                tmux("if-shell", "-F", "-t", target.pane, guard, "select-pane -t " + lower)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        self.cancel()


def choose(pid: int, prompt: str) -> None:
    """Never send input to a shell, approval card, busy prompt or another window."""
    target = cosh_pane(pid)
    pane = target.pane
    focus = ["select-pane", "-t", pane]
    if not prompt:
        tmux(*focus)
        return
    if not plain_prompt(prompt) or not empty_prompt(target):
        raise ValueError("Not at the playground prompt")
    tmux("send-keys", "-t", pane, "-l", prompt, ";", "send-keys", "-t", pane, "Enter", ";", *focus)


def keypress(fd: int) -> str:
    first = os.read(fd, 1)
    if not first:
        raise EOFError
    if first != b"\x1b":
        return "enter" if first in (b"\r", b"\n") else ""
    if not select.select([fd], [], [], 0.08)[0]:
        return "escape"
    if os.read(fd, 1) not in (b"[", b"O") or not select.select([fd], [], [], 0.08)[0]:
        return ""
    return {b"A": "up", b"B": "down", b"C": "details", b"D": "menu"}.get(os.read(fd, 1), "")


def fit(line: str, width: int) -> str:
    used = 0
    for i, char in enumerate(line):
        used += 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        if used > width - 2:
            return line[:i] + "…"
    return line


def menu(choices: list[Example], index: int, height: int, notice: str) -> list[str]:
    """Show the task and its permission question before exposing command syntax."""
    count = max(1, height - 4)
    first = max(0, min(index - 1, len(choices) - count))
    lines = [
        f"Linux Playground   ↑ ↓ 选择  {index+1}/{len(choices)} · Enter 发送 · Esc 自由输入",
        "给 Linux 腾空间 · 只操作模拟文件，可任选一项。",
    ]
    for i in range(first, min(first + count, len(choices))):
        item = choices[i]
        cells = sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in item.title)
        lines.append(
            ("  ▶ " if i == index else "    ")
            + item.title
            + " " * max(2, 28 - cells)
            + ("暂不可用" if item.blocked else item.focus)
        )
    lines.append(notice or choices[index].blocked or "本次操作  " + choices[index].preview)
    lines.append(SHORTCUTS)
    return lines


def qr_view(
    lines: list[str], width: int, height: int, *, expanded: bool = False
) -> list[str] | None:
    """Keep the entire block matrix and its quiet zone together, even in details."""
    rows = lines[5:]
    if (
        len(rows) < 11
        or "qrencode" not in lines[0]
        or not all(re.fullmatch(r"│ [ ▀▄█]+", row) and len(row) == len(rows[0]) for row in rows)
    ):
        return None
    if fit(rows[0], width) != rows[0] or height < len(rows):
        hint = f"│ 放大下窗至至少 {len(rows[0])+2} 列、{len(rows)} 行以查看完整二维码。"
        return [hint] if expanded else [*lines[:5], hint]
    if len(lines) <= height and all(fit(line, width) == line for line in lines[:5]):
        return lines
    # Put the five fields next to the image. Never truncate the actual matrix.
    left = width - len(rows[0]) - 4
    if any(fit(text, left) != text for text in lines[:5]):
        return rows if expanded else [*lines[:5], "│ 下窗按 → 查看完整二维码，Esc 回上窗。"]
    result = []
    for i, row in enumerate(rows):
        text = lines[i] if i < 5 else ""
        cells = sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)
        result.append(text + " " * (left - cells) + row)
    return result


def evidence(
    records: dict, transcript: Callable[[dict], str], height: int, notice: str, width: int = 132
) -> list[str]:
    """A new request clears stale results. A late update never changes insertion order."""
    if notice:
        return [notice if notice == FREE else "执行结果  " + notice]
    if not records:
        return [FREE]
    call = records[next(reversed(records))]
    lines = transcript(call).splitlines()
    lines[5:] = disk.network_preview(call, lines[5:])
    matrix = qr_view(lines, width, height)
    if matrix:
        return matrix[:height]
    if height < 5:
        return [lines[0], lines[4], *lines[1:4]][:height]
    # Reserve all five labels and the first output line before wrapping long fields.
    extra = max(0, height - min(len(lines), 6))
    visible = []
    for index, line in enumerate(lines):
        if len(visible) == height:
            break
        if index < 5 and extra:
            indent = " " * 10
            while extra and width >= 32 and fit(line, width) != line:
                cut = max(1, len(fit(line, width)) - 1)
                boundary = line.rfind(" ", len(indent), cut)
                if boundary > cut // 3:
                    cut = boundary + 1
                visible.append(line[:cut])
                line = indent + line[cut:]
                extra -= 1
        visible.append(line)
    return visible


def details(
    call: dict, transcript: Callable[[dict], str], width: int, height: int, page: int
) -> list[str]:
    """Page the same content without a second path to technical data."""
    original = transcript(call).splitlines()
    matrix = qr_view(original, width, height, expanded=True)
    if matrix:
        return matrix
    lines = []
    for line in original:
        while True:
            clipped = fit(line, width)
            if clipped == line:
                lines.append(line)
                break
            count = max(1, len(clipped) - 1)
            lines.append(line[:count])
            line = line[count:]
    if len(lines) < height:
        return lines
    size = max(1, height - 1)
    pages = (len(lines) + size - 1) // size
    start = (page % pages) * size
    return [
        f"{page%pages+1}/{pages} · ↑ ↓ 翻页 · ← 示例 · Esc 回上窗",
        *lines[start : start + size],
    ]


def footer(lines: list[str], hint: str, height: int) -> list[str]:
    """Pin controls to the last row even if the command produced a full screen."""
    body = lines[: max(0, height - 1)]
    return body + [""] * (height - len(body) - 1) + [hint]


def columns(width: int, height: int) -> tuple[int, int]:
    """Leave the existing evidence renderer at least 82 columns."""
    side = min(46, max(32, width // 4)) if width >= 118 and height >= 9 else 0
    return (width - side - 3, side) if side else (width, 0)


def frame_lines(left: list[str], right: list[str], width: int, height: int) -> list[str]:
    main, side = columns(width, height)
    if not side:
        return [fit(line, width) for line in left[:height]]
    lines = []
    for n in range(min(height, max(len(left), len(right)))):
        line = fit(left[n], main) if n < len(left) else ""
        extra = sum(unicodedata.east_asian_width(c) in ("W", "F") for c in line)
        hint = fit(right[n], side) if n < len(right) else ""
        lines.append(line.ljust(main - extra) + " │ " + hint)
    return lines


def display(row: Path, transcript: Callable[[dict], str]) -> None:
    path = row / ".demo/events.jsonl"
    interactive = sys.stdin.isatty() and sys.stdout.isatty() and "TMUX_PANE" in os.environ
    if not interactive:
        latest = path.parent / "latest.json"
        if latest.is_file():
            print(transcript(json.loads(latest.read_text())), flush=True)
        return

    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    ready = None
    choices, index, mode, page = [], 0, "menu", 0
    records = {}
    notice, last, progress = "", None, ""
    activity = path.parent / "activity.json"
    sent_at = seen = 0
    previous_prompt = ""
    focus = ReturnFocus()
    visit: PrivateVisit | None = None
    recovery = ""
    check_by = refresh_at = 0.0
    files = None
    known = False
    try:
        tty.setcbreak(fd)
        with path.open() as stream:
            while path.exists():
                if ready is None:
                    try:
                        ready = json.loads((path.parent / "ready.json").read_text())
                    except FileNotFoundError:
                        select.select([], [], [], 0.1)
                        continue
                if time.monotonic_ns() >= refresh_at:
                    files = inventory(row)
                    known = disk.default_rules(row, ready)
                    choices = examples(ready["tools"], files)
                    if ready.get("scenario") == "disk-cleanup" and (files is None or not known):
                        choices = [
                            (
                                item._replace(blocked="文件状态或规则未核对，暂不提交此操作。")
                                if item.private_visit or any(text in item.task for text in ("rm ", "mv -n "))
                                else item
                            )
                            for item in choices
                        ]
                    refresh_at = time.monotonic_ns() + 400_000_000
                while True:
                    pos = stream.tell()
                    line = stream.readline()
                    if not line.endswith("\n"):
                        stream.seek(pos)
                        break
                    record = json.loads(line)
                    refresh_at = 0.0
                    focus.observe(record, new=record["ref"] not in records)
                    if record["ref"] not in records:
                        mode, notice, progress = "result", "", ""
                    records[record["ref"]] = record
                    if (
                        visit
                        and record.get("time", 0) >= visit.sent
                        and record.get("status") not in (None, "waiting")
                    ):
                        visit.check_at = 0
                try:
                    if activity.stat().st_mtime_ns != seen:
                        with activity.open() as activity_file:
                            seen = os.fstat(activity_file.fileno()).st_mtime_ns
                            current = json.load(activity_file)
                        if (
                            current["previous"] == next(reversed(records), "")
                            and current["time"] >= sent_at
                            and current["stage"] in ACTIVITY
                        ):
                            if current["stage"] != "idle":
                                focus.cancel()
                            elif progress == ACTIVITY["policy"]:
                                focus.arm()
                            if visit and current["stage"] == "idle":
                                visit.check_at = 0
                            if current["stage"] == "prompt":
                                mode = "result"
                            progress = progress_text(progress, current["stage"])
                except FileNotFoundError:
                    pass
                if progress == SENDING and time.monotonic() >= check_by:
                    # A missing acknowledgement says nothing about approval or execution.
                    # Keep listening so a late prompt or tool event still resolves this view.
                    progress = NO_ACK
                if visit:
                    try:
                        if visit.poll():
                            visit = None
                            focus.arm()
                    except (ValueError, OSError, subprocess.SubprocessError):
                        visit = None
                        recovery = RECOVERY
                        focus.cancel()
                total, height = os.get_terminal_size()
                width, side = columns(total, height)
                latest = records[next(reversed(records))] if records and not progress else {}
                areas = choices[index].areas if mode == "menu" else disk.related(latest)
                context = disk.sidebar(files, known, areas, height)
                if mode == "menu":
                    lines = menu(choices, index, height, notice)
                    if not side:
                        lines[1] = (
                            COMPACT_RULES
                            if known
                            else "默认规则未核对，请检查策略与绑定"
                        )
                    hint = lines.pop()
                elif mode == "details" and progress == ACTIVITY["policy"]:
                    lines = [
                        "执行结果  " + progress,
                        "│ 已核对工作区的默认策略，规则说明见上窗。",
                        "│ 规则规定了权限上限，每条命令仍需单独申请。",
                    ]
                    hint = "← 示例 · Esc 回上窗"
                elif mode == "details" and records and not progress:
                    lines = details(
                        records[next(reversed(records))], transcript, width, height, page
                    )
                    if lines and re.match(r"^\d+/\d+ · ↑ ↓ 翻页", lines[0]):
                        hint = lines.pop(0)
                    else:
                        # The only full-height unpaged result is an indivisible QR matrix.
                        if len(lines) == height:
                            lines = [f"│ 放大下窗至至少 {height+1} 行以查看完整二维码。"]
                        hint = "最近执行详情 1/1 · ← 示例 · Esc 回上窗"
                else:
                    lines = evidence(records, transcript, max(1, height - 1), progress, width)
                    hint = SHORTCUTS
                    if progress in (FREE, ACTIVITY["idle"]):
                        hint = FREE_RETURN
                        if not side and height >= 10:
                            lines.extend(disk.sidebar(files, known, (), height - 2))
                        elif not side:
                            lines.append(COMPACT_RULES if known else "默认规则未核对")
                    elif progress and progress != ACTIVITY["policy"]:
                        hint = "← 示例 · Esc 回上窗"
                    elif latest.get("command") in (disk.HEAD, disk.INDEX) and latest.get("started"):
                        hint = "← 示例 · → 查看完整响应 · Esc 回上窗"
                lines = footer(lines, recovery or hint, height)
                frame = "\n".join(frame_lines(lines, context, total, height))
                if frame != last:
                    print("\033[H\033[2J" + frame, end="", flush=True)
                    last = frame
                if not select.select([fd], [], [], 0.08)[0]:
                    if not visit:
                        focus.poll(ready["pid"])
                    continue
                key = keypress(fd)
                if key:
                    focus.cancel()
                if key == "details":
                    if mode == "details":
                        continue
                    # Leaving a blank prompt does not invalidate the latest result.
                    # Keep in-flight requests isolated from earlier commands.
                    if progress in (FREE, ACTIVITY["idle"]):
                        progress = ""
                    if progress == ACTIVITY["policy"]:
                        mode, page = "details", 0
                    elif progress:
                        mode = "result"
                    elif records:
                        mode, page = "details", 0
                    else:
                        mode, notice = "menu", "还没有执行记录。先选一个示例，运行后按 → 查看详情。"
                elif key in ("up", "down") and mode == "details":
                    page += 1 if key == "down" else -1
                elif key in ("up", "down", "menu"):
                    if mode == "menu" and key in ("up", "down"):
                        index = (index + (1 if key == "down" else -1)) % len(choices)
                    mode, notice = "menu", ""
                elif key == "escape" or (mode == "menu" and key == "enter"):
                    if key == "escape" and mode == "details":
                        mode = "result"
                    if key == "enter":
                        if visit:
                            notice = "等待上窗结束并返回工作区。"
                            continue
                        if choices[index].blocked:
                            notice = ""
                            continue
                        fresh = examples(ready["tools"], inventory(row))[index]
                        if fresh != choices[index] or fresh.blocked:
                            notice = fresh.blocked or "文件已变化，请核对后重新选择。"
                            refresh_at = 0.0
                            continue
                    request = (
                        "" if key == "escape" else menu_prompt(choices[index], previous_prompt)
                    )
                    private = bool(request and choices[index].private_visit)
                    try:
                        before = time.time_ns()
                        if private:
                            directory = row / "private"
                            if (
                                not disk.default_rules(row, ready)
                                or directory.is_symlink()
                                or not directory.is_dir()
                            ):
                                notice = "请先核对默认策略和私人目录。"
                                continue
                            visit = PrivateVisit(ready["pid"], request)
                            before = visit.sent
                        else:
                            choose(ready["pid"], request)
                    except (ValueError, OSError, subprocess.SubprocessError):
                        if private:
                            recovery = RECOVERY
                        notice = "请等上窗出现空闲的 Cosh 提示符。按 Esc 可切回上窗。"
                    else:
                        if request:
                            recovery = ""
                            sent_at = before
                            previous_prompt = request
                            check_by = time.monotonic() + 5.0
                            progress = SENDING
                        elif mode == "menu" and progress in (
                            "",
                            NO_ACK,
                            ACTIVITY["policy"],
                            ACTIVITY["idle"],
                        ):
                            progress = FREE
                        mode, notice = "result", ""
    except EOFError:
        pass
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)
