# AgentSecCore Linux Playground

[English](README.md)

在模拟磁盘中清理缓存、整理镜像，观察 AgentSecCore 如何为每条命令授权。下窗左侧展示命令、权限意图、实际申请、实际授权和执行结果，右侧显示各目录的实时用量和[默认 Cedar 策略](skills/agentseccore-demo/assets/playground.cedar)。

## 搭建环境

将完整的 [agentseccore-demo](skills/agentseccore-demo/SKILL.md) 目录安装到管理端 Agent，输入「用 agentseccore-demo 搭建环境」。按照[搭建说明](skills/agentseccore-demo/references/setup.md)准备独立 Linux 虚拟机。验收环境使用 AgentSecCore 1.4.0（`64e25ee755`）、Cosh-NG 0.30.4 和 AgentSight 0.17.1。随附的三份补丁只用于构建体验环境，模型凭据保存在体验工作区之外。

## 体验动态授权

从搭建完成后打印的参与者入口进入。下窗按 ↑ ↓ 选择示例，按 Enter 提交。按 Esc 回到上窗，用自然语言描述任务。可以在清理旧缓存前后各问一次「现在还能试什么？」，观察推荐内容如何随文件状态变化。下窗按 ← 查看示例，按 → 查看本次调用的详情。

也可以在上窗输入「下载任意一张小图片，保存到 downloads 目录」。同一张确认卡会列出联网和文件访问权限。批准一次后查看新增文件，或选择拒绝，观察命令未启动的结果。菜单里的两项 Alpine 检查仍使用原来的网址。

移动镜像副本需要本人确认，移到回收站不会释放磁盘空间。尝试删除重要备份时，命令可以启动，沙箱会阻止写入。盘点私人目录时，策略会在命令启动前拒绝请求。

鼠标拖选的文字保存在 Playground 的 tmux 缓冲区中，不会自动同步到本机系统剪贴板。

沙箱钩子覆盖 Cosh 的 Shell 工具调用。直接在终端执行的命令不在覆盖范围内。联网批准对该次命令的所有地址和端口生效。请仅使用模拟数据，结束后通过管理端 Agent 重置或清理环境。

## 验证

在本目录使用 Python 3.11 或更高版本运行本地测试。

```sh
python3 -B -m unittest discover -s tests
```

真实模型调用和授权回执需要在独立 Linux 环境中另行验证。
