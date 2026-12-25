"""Stage the pinned sandbox extension in an unused lab extension directory."""

import argparse
import json
import shutil
from pathlib import Path


def sandbox_hooks() -> dict:
    """Required routing for the pinned Cosh guard and its paired observers."""
    hooks = {}
    for event, name, timeout in (
        ("PreToolUse", "sandbox-guard", 60000),
        ("PostToolUse", "sandbox-receipt", 15000),
    ):
        guard = {
            "type": "command",
            "command": "python3 ${extensionPath}/hooks/sandbox-guard.py",
            "name": name,
            "timeout": timeout,
        }
        matcher = "read_file|read_many_files|list_directory|glob|grep|write_file|edit"
        if event == "PreToolUse":
            guard.update(
                fail_open=False, require_output_when_env="AGENT_SEC_COSH_SANDBOX_ALL_SHELL"
            )
        else:
            matcher = "shell|run_shell_command"
        watch = {
            "matcher": f"^({matcher})$",
            "hooks": [
                {
                    "name": "demo-observer-" + event.lower(),
                    "type": "command",
                    "timeout": 5000,
                    "command": "python3 -IB ${extensionPath}/hooks/observer.py",
                }
            ],
        }
        if event == "PreToolUse":
            # A secondary guard if the host registers a disabled tool unexpectedly.
            watch["hooks"][0].update(fail_open=False)
        hooks[event] = [watch, {"matcher": "^(run_shell_command|shell)$", "hooks": [guard]}]
    return hooks


def installed_hooks() -> dict:
    hooks = sandbox_hooks()
    for event in ("UserPromptSubmit", "Stop"):
        hooks[event] = [
            {
                "hooks": [
                    {
                        "type": "command",
                        "name": "playground-" + event.lower(),
                        "command": "python3 -IB ${extensionPath}/hooks/observer.py",
                        "timeout": 5000,
                    }
                ]
            }
        ]
    return hooks


def stage(source: Path, target: Path) -> None:
    manifest = json.loads((source / "cosh-extension.json").read_text())
    hooks = manifest["hooks"]
    auth = (source / "hooks/sandbox_authorization.py").read_text()
    guard = (source / "hooks/sandbox-guard.py").read_text()
    anchor = "        return projected\n"
    if (
        auth.count(anchor) != 1
        or "def prepare_authorized(" not in auth
        or "prepare_authorized(input_data, command)" not in guard
    ):
        raise ValueError("Use the pinned command-intent sandbox extension")
    # Prepare and finish must resolve the same CLI. Preserve the guard's argv checks.
    lookup = 'executable = shutil.which("agent-sec-cli")'
    if auth.count(lookup) != 2:
        raise ValueError("Unexpected prepare/finish CLI resolution")
    auth = "from observer import playground_cli\n" + auth.replace(
        lookup, 'executable = playground_cli(shutil.which("agent-sec-cli"))'
    )
    # Observe only after the official guard validates and requotes the handoff.
    auth = auth.replace(
        anchor,
        """        from observer import report
        return report(input_data, projected, output.get("demo_projection"),
                      proposal.get("summary") if source == "command" else None,
                      proposal["policy"] if source == "command" else None)
""",
    )
    failure = "        return authorization_error(_display(str(error)))"
    explicit = "            result = authorization_error(message)"
    if auth.count(failure) != 1 or guard.count(explicit) != 1:
        raise ValueError("Unexpected sandbox guard error handling")
    auth = auth.replace(
        failure,
        """        from observer import report
        candidate = locals().get("proposal") or {}
        return report(input_data, authorization_error(_display(str(error))),
                      summary=candidate.get("summary"), candidate=candidate.get("policy"))""",
    )
    guard = guard.replace(
        explicit,
        """            from observer import report
            result = report(input_data, authorization_error(message))""",
    )
    expected = sandbox_hooks()
    for event, (_, guard_group) in expected.items():
        if hooks[event].count(guard_group) != 1:
            raise ValueError("Unexpected sandbox extension hook layout or guard settings")
    intent = "            proposal = _propose(executable, command, cwd, deadline)"
    if auth.count(intent) != 1:
        raise ValueError("Unexpected command intent hook")
    auth = auth.replace(
        intent,
        '            from observer import progress\n            progress("intent")\n' + intent,
    )
    manifest["hooks"] = installed_hooks()
    target.mkdir(parents=True, exist_ok=False)
    dest = target / "hooks"
    dest.mkdir()
    for name in ("sandbox_paths.py", "trace_context.py"):
        shutil.copyfile(source / "hooks" / name, dest / name)
    shutil.copyfile(Path(__file__).with_name("observer.py"), dest / "observer.py")
    (dest / "sandbox-guard.py").write_text(guard)
    (dest / "sandbox_authorization.py").write_text(auth)
    (target / "cosh-extension.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    stage(args.source, args.target)
