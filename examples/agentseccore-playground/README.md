# AgentSecCore Linux Playground

[中文版](README_zh.md)

Explore per-command permissions in Cosh while cleaning up a simulated Linux disk.
The lower pane shows the command, inferred intent, requested access, granted access
and execution result. The sidebar shows live disk usage and the default
[Cedar policy](skills/agentseccore-demo/assets/playground.cedar).

## Set up a lab

Install the complete [agentseccore-demo](skills/agentseccore-demo/SKILL.md)
directory in the management Agent. Ask it to set up the Playground on a dedicated
Linux VM following the [setup guide](skills/agentseccore-demo/references/setup.md).
The lab uses AgentSecCore 1.4.0 at `64e25ee755`, Cosh-NG 0.30.4 and AgentSight
0.17.1. Apply the three bundled patches only on the lab build. Keep provider
credentials outside the participant workspace.

## Try the Playground

Open the participant entry printed by setup. Use ↑ and ↓ to select an example
and Enter to submit it. Press Esc to describe a task in the upper pane.
Ask what you can try before and after cleaning up old cache files. Suggestions
follow the files still available. Use ← for examples and → for details in the
lower pane.

For a task outside the menu, ask Cosh to save a small public image in
`downloads/`. Inspect the network and file permissions on the same approval
card. Approve once to see the file appear, or decline to keep the command
from starting. The two Alpine menu checks keep their original URLs.

Compare moving a duplicate image with trying to delete a protected backup.
The move needs approval and frees no disk space. The sandbox blocks writes to
the backup. A request to measure the private directory is denied before launch.

Mouse selections stay in the Playground's tmux buffer. The session does
not copy selected text to your computer's system clipboard.

The sandbox hook covers Cosh Shell tool calls. Direct terminal input is outside
that boundary. Network approval applies to all addresses and ports for that
command. Use synthetic data only. Ask the management Agent to reset or clean
up the environment when finished.

## Test the example

From this directory, run the local tests with Python 3.11 or later.

```sh
python3 -B -m unittest discover -s tests
```

Use a separate Linux rehearsal to verify live model calls and receipts.
