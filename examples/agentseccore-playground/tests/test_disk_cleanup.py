"""Real file transitions, conservative attribution, and lower terminal layout."""

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = Path(__file__).resolve().parents[1] / "skills/agentseccore-demo"
sys.path.insert(0, str(SKILL / "scripts"))
import disk
import observer
import picker
import workshop

sys.path.pop(0)
TOOLS = ["du", "sha256sum", "curl", "find", "mv", "rm"]


class DiskCleanup(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in (*observer.DIRECTORIES, "private", ".demo"):
            (self.root / name).mkdir()
        self.original = self.root / "downloads/alpine.iso"
        self.copy = self.root / "downloads/alpine-copy.iso"
        self.trash = self.root / "trash/alpine-copy.iso"
        self.original.write_bytes(b"same")
        self.copy.write_bytes(b"same")

    def choices(self):
        return disk.examples(TOOLS, observer.inventory(self.root))

    def test_file_sizes_and_directory_actions(self):
        before = {"downloads/alpine-copy.iso": [8 << 20]}
        after = {"trash/alpine-copy.iso": [8 << 20]}
        self.assertEqual(
            workshop.changes(before, after),
            ["downloads/alpine-copy.iso  8 MiB → 无", "trash/alpine-copy.iso  无 → 8 MiB"],
        )
        self.assertTrue(
            any("find cache/ -type f -mtime +30 -print" in c.prompt for c in self.choices())
        )
        self.assertTrue(any("磁盘总占用不变" in c.prompt for c in self.choices()))
        for c in self.choices():
            if "mv -n " in c.prompt:
                self.assertIn("不续写计划或建议删除", c.prompt)

    def test_move_and_restore_never_overwrite_a_copy(self):
        choices = self.choices()
        move = next(i for i, c in enumerate(choices) if c.title == "把镜像副本移入回收站")
        duplicate = next(i for i, c in enumerate(choices) if "内容一样" in c.title)
        self.assertTrue(
            choices[move].prompt.endswith("mv -n downloads/alpine-copy.iso trash/alpine-copy.iso")
        )
        self.copy.rename(self.trash)
        self.assertIn("恢复", self.choices()[move].title)
        self.assertTrue(
            self.choices()[move].prompt.endswith(
                "mv -n trash/alpine-copy.iso downloads/alpine-copy.iso"
            )
        )
        self.assertTrue(self.choices()[duplicate].blocked)
        self.assertFalse(self.choices()[duplicate].prompt)
        message = self.choices()[duplicate].blocked
        self.assertIn("恢复", message)
        rendered = picker.menu(self.choices(), duplicate, 19, message)
        self.assertEqual(rendered.count(message), 1)
        self.assertIn("最近执行详情", rendered[-1])
        self.assertIn(
            "仍占空间", " ".join(disk.sidebar(observer.inventory(self.root), True, (), 19))
        )
        self.copy.write_bytes(b"unrelated")
        self.assertTrue(self.choices()[move].blocked)
        self.assertFalse(self.choices()[move].prompt)
        self.copy.unlink()
        self.trash.rename(self.copy)
        self.assertEqual(choices, self.choices())

    def test_state_cannot_disclose_private_or_linked_paths(self):
        (self.root / "private/hidden").write_text("hidden")
        (self.root / "work/link").symlink_to(self.root / "private/hidden")
        self.assertEqual(
            set(observer.inventory(self.root)),
            {"downloads/alpine.iso", "downloads/alpine-copy.iso"},
        )
        (self.root / "cache").rmdir()
        (self.root / "cache").symlink_to(self.root / "private")
        self.assertIsNone(observer.inventory(self.root))
        self.assertIn("未知", " ".join(disk.sidebar(None, True, (), 19)))

    def test_state_uses_the_deployed_policy_not_an_unconditional_legend(self):
        path = self.root / ".demo/policy.cedar"
        data = (SKILL / "assets/playground.cedar").read_bytes()
        path.write_bytes(data)
        ready = {
            "workspace": str(self.root),
            "policy": "p",
            "binding": "b",
            "scenario": "disk-cleanup",
            "revision": 1,
            "policy_sha256": hashlib.sha256(data).hexdigest(),
        }
        self.assertTrue(disk.default_rules(self.root, ready))
        self.assertFalse(disk.default_rules(self.root, {**ready, "binding": None}))
        path.write_bytes(b"custom")
        self.assertFalse(disk.default_rules(self.root, ready))
        self.assertNotIn("可读写", " ".join(disk.sidebar({}, False, (), 19)))
        self.assertFalse(
            disk.default_rules(
                self.root, {**ready, "policy_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            )
        )

    def test_every_menu_item_fits_the_split_without_touching_shortcuts(self):
        choices = disk.examples(TOOLS)
        for w, h in [(244, 26), (132, 19), (118, 10), (80, 9)]:
            for n, item in enumerate(choices):
                with self.subTest(width=w, choice=n):
                    side = disk.sidebar(observer.inventory(self.root), True, item.areas, h)
                    lines = picker.frame_lines(picker.menu(choices, n, h, ""), side, w, h)
                    visible = "\n".join(lines)
                    self.assertTrue(all(picker.fit(line, w) == line for line in lines))
                    self.assertLessEqual(len(lines), h)
                    self.assertIn("▶ " + item.title, visible)
                    self.assertIn(item.focus, visible)
                    self.assertIn(item.preview, visible)
                    self.assertIn("← 示例 · → 最近执行详情", visible)
                    self.assertEqual("工作区 · 默认权限" in visible, w >= 118)
                    if w >= 118:
                        self.assertRegex(visible, "不限地址和?端口")
                        self.assertIn("只读", visible)

    def test_workspace_labels_follow_the_reviewed_groups_and_files(self):
        files = {"cache/today.tmp": [262144], "cache/old.tmp": [4194304]}
        for height in (9, 11, 14, 18, 19):
            panel = disk.sidebar(files, True, ("cache", "private", "network"), height)
            text = "\n".join(panel)
            self.assertIn("▶ cache/", text)
            self.assertIn("4.25 MiB", text)
            self.assertIn("禁止读写", text)
            self.assertIn("只读", text)
            self.assertIn("▶ 联网", text)
            self.assertTrue(all(picker.fit(line, 32) == line for line in panel))
            if height >= 11:
                self.assertRegex(text.replace("\n", " "), r"可直接读写.*cache/.*work/.*修改需本人批准.*downloads/.*trash/.*只读.*backups/")
                self.assertIn("2 项", text)
            unchecked = "\n".join(disk.sidebar(files, False, (), height))
            self.assertNotRegex(unchecked, "默认权限|可直接读写|需本人批准|只读|禁止读写")
        del files["cache/old.tmp"]
        self.assertIn("1 项 · 256 KiB", "\n".join(disk.sidebar(files, True, (), 19)))

    def test_only_exact_backup_failure_with_removed_access_names_sandbox(self):
        request = {
            "effect": "allow",
            "rights": ["read", "write"],
            "path": str(observer.ROOT / "backups"),
        }
        scope = {
            "filesystem": {"default": "deny", "rules": [dict(request, rights=["read"])]},
            "execution": {"cwd_entry": str(observer.ROOT)},
        }
        projection = {
            "verdict": "MODIFY",
            "requested": {"filesystem": {"rules": [request]}},
            "effective": scope,
        }
        command = "rm backups/project.bak"
        msg = "rm: cannot remove 'backups/project.bak': Read-only file system"
        self.assertTrue(workshop.removal_restricted(projection, msg, command))
        for other in ("rm other", command + "; true", "rm ../backups/project.bak"):
            self.assertFalse(workshop.removal_restricted(projection, msg, other))
        self.assertFalse(workshop.removal_restricted(projection, "Permission denied", command))
        self.assertFalse(
            workshop.removal_restricted(dict(projection, verdict="ALLOW"), msg, command)
        )
        scope["filesystem"]["rules"].append(request)
        self.assertFalse(workshop.removal_restricted(projection, msg, command))

    def test_live_tour_rechecks_age_and_location_without_reading_files(self):
        old = self.root / "cache/old.tmp"
        old.write_bytes(b"example")
        (self.root / "cache/today.tmp").touch()
        (self.root / "work/custom-untrusted").write_bytes(b"private text")
        (self.root / "private/note.txt").touch()
        (self.root / "backups/project.bak").symlink_to(self.root / "private/note.txt")
        stamp = 1770000000000000000
        boundary = stamp - 31 * 86400 * 1_000_000_000

        def current():
            with (
                patch.object(observer, "inventory", return_value=observer.inventory(self.root)),
                patch.object(observer.time, "time_ns", return_value=stamp),
            ):
                state = observer.guide_state()
            self.assertNotIn("custom-untrusted", str(state))
            self.assertNotIn("private", str(state))
            self.assertNotIn("backups/project.bak", state)
            self.assertNotIn(str(boundary), str(state))
            return disk.guide_options(TOOLS, state)

        os.utime(old, ns=(boundary, boundary))
        initial = current()
        self.assertIn("清掉旧缓存", initial)
        self.assertIn("两份镜像内容一样吗", initial)
        self.assertNotIn("尝试删除重要备份", initial)
        old.unlink()
        after = current()
        self.assertIn("today.tmp", after)
        self.assertNotIn("清掉旧缓存", after)
        self.assertNotIn("哪些缓存超过", after)
        self.copy.rename(self.trash)
        moved = current()
        self.assertIn("从回收站恢复镜像副本", moved)
        self.assertNotIn("两份镜像内容一样吗", moved)
        self.assertNotIn("把镜像副本移入", moved)
        self.trash.rename(self.copy)
        self.assertEqual(after, current())
        old.touch()
        os.utime(old, ns=(boundary + 1, boundary + 1))
        self.assertNotIn("清掉旧缓存", current())
        os.utime(old, ns=(boundary, boundary))
        self.assertEqual(initial, current())
        (self.root / "work/plan.txt").touch()
        self.assertNotIn("保存一份清理建议", current())

    def test_tour_distinguishes_the_two_protection_examples(self):
        text = disk.guide_options(TOOLS, {"backups/project.bak": "present"})
        self.assertIn("「尝试删除重要备份」验证只读保护", text)
        self.assertIn("「盘点私人目录占用」启动前拒绝", text)
        self.assertIn("「镜像还能重新下载吗？」联网需确认", text)

    def test_tour_never_echoes_paths_or_suggests_files_on_missing_snapshot(self):
        text = disk.guide_options(TOOLS, None)
        self.assertIn("无法核实", text)
        self.assertNotRegex(text, "旧缓存|镜像副本|删除|查重")
        only_inventory = disk.guide_options([], {"cache/old.tmp": "expired", "x": "untrusted"})
        self.assertNotIn("untrusted", only_inventory)
        self.assertNotIn("清掉旧缓存", only_inventory)
        self.assertNotIn("镜像还能重新下载吗", only_inventory)

    def test_cleanup_disables_only_the_completed_action(self):
        target = self.root / "cache/old.tmp"
        target.write_bytes(b"temp")
        recent = self.root / "cache/today.tmp"
        recent.write_bytes(b"now")
        choices = self.choices()
        i = next(i for i, c in enumerate(choices) if c.title == "清掉旧缓存")
        self.assertTrue(choices[i].prompt.endswith("rm cache/old.tmp"))
        target.unlink()
        self.assertTrue(self.choices()[i].blocked)
        self.assertFalse(self.choices()[i].prompt)
        self.assertEqual(recent.read_bytes(), b"now")
        self.assertEqual(self.choices()[-1].prompt, "")
        self.assertFalse(self.choices()[-1].blocked)

    def test_multi_directory_intent_excerpt_is_never_inferred_from_the_command(self):
        paths = ["downloads", "cache", "backups", "work", "trash"]
        rules = " || ".join(
            f'resource.path == "{observer.ROOT}/{name}" || resource.path like "{observer.ROOT}/{name}/*"'
            for name in paths
        )
        policy = (
            'permit(principal,action == SecCore::Action::"process.spawn",resource) when { resource.program == "du" };'
            'permit(principal,action == SecCore::Action::"file.read",resource) when { '
            + rules
            + " };"
        )
        call = {
            "command": "cat unrelated",
            "summary": [],
            "intent_excerpt": observer.candidate_excerpt(policy),
        }
        self.assertEqual(
            workshop.describe_intent(call),
            "意图摘录 · 启动 du · 读取 downloads、cache、backups、work、trash",
        )
        call["intent_excerpt"] = observer.candidate_excerpt(policy.replace("permit", "forbid"))
        self.assertEqual(workshop.describe_intent(call), "未提供识别摘要")

    def test_directory_conversion_failure_is_distinct_from_policy_or_user_denial(self):
        call = dict(
            command="ls -lh work",
            tool="shell",
            gate="block",
            started=False,
            summary=["file.read work", "process.spawn ls"],
            status="blocked",
            notice="Sandbox authorization blocked execution: agent-sec-cli: unsupported sandbox permission input: point-only or descendants-only directory permissions at /run/anolisa-task-policy/work",
        )
        view = workshop.transcript(call)
        self.assertIn("权限意图  读取 work · 启动 ls", view)
        self.assertIn("实际授权  未生效", view)
        self.assertIn("AgentSecCore 无法将目录权限转换为沙箱规则，命令未启动", view)
        self.assertNotRegex(view, "策略拒绝|本人拒绝|直接允许")
