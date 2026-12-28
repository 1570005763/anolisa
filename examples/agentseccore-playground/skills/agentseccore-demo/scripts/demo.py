"""Prepare and supervise a disposable Linux Playground for Cosh."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
NANOSECONDS = 1_000_000_000
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
CONTROL = Path("/run/agentseccore-demo.json")
DEMO_WORKSPACE = Path("/run/anolisa-task-policy")
REPORT_ROOT = Path("/var/tmp")


def check_extension(read):
    expected = (SKILL / "scripts/observer.py").read_bytes()
    common.require(
        read("hooks/observer.py") == expected,
        "Observer version mismatch. Stage this Skill's dedicated extension.",
    )
    hooks = json.loads(read("cosh-extension.json"))["hooks"]
    from extension import installed_hooks

    common.require(hooks == installed_hooks(), "Use one matching sandbox workshop extension")
    common.require(
        b"from observer import report" in read("hooks/sandbox_authorization.py"),
        "Missing workshop integration in the sandbox guard",
    )


def preflight(user, extension=None, provider="direct"):
    common.check_host()
    common.require(common.SHARED_ROW == DEMO_WORKSPACE, "Unexpected suite workspace")
    common.require((SKILL / "assets/playground.cedar").is_file(), "Missing Playground policy")
    account = common.test_account(user)
    if provider == "direct":
        import direct

        with common.checking(f"Direct Cosh and ASC profiles for {direct.MODEL}"):
            direct.check_daemon()
            subprocess.run(
                full.account_command(user, "python3", "-IB", "-", "check-cosh"),
                input=(SKILL / "scripts/direct.py").read_bytes(),
                env=full.LOGIN_ENV,
                check=True,
                timeout=10,
            )
    extension = extension or Path(account.pw_dir) / ".local/share/anolisa/extensions/agent-sec-core"
    with common.checking(f"Workshop extension at {extension}"):
        check_extension(common.fixture_reader(extension, account))
    if not Path("/sys/kernel/btf/vmlinux").is_file():
        raise RuntimeError("The Linux kernel must expose BTF for AgentSight")
    lsm = Path("/sys/kernel/security/lsm")
    if not lsm.is_file() or "bpf" not in lsm.read_text().strip().split(","):
        raise RuntimeError("BPF LSM is not active; use a lab Linux boot with BPF LSM enabled")
    sandbox.preflight()
    health = sight.sight("health")
    common.require(health["ready"] and health["backend"] == "actplane", "ActPlane is not ready")
    for capability in (
        "directory_tree_delete_protection",
        "ordinary_write_protection",
        "directory_tree_read_protection",
    ):
        common.require(health["capabilities"].get(capability), f"ActPlane lacks {capability}")
    subprocess.run(
        full.account_command(user, "sh", "-c", "command -v cosh && command -v tmux"),
        check=True,
        env=full.LOGIN_ENV,
        timeout=10,
    )
    cli_path = shutil.which("agent-sec-cli")
    common.require(cli_path, "agent-sec-cli is missing from the administrator PATH")
    helper = Path(cli_path).resolve().with_name("linux-sandbox")
    with common.checking("Strict Sandbox capabilities as the demo account"):
        subprocess.run(
            full.account_command(
                user, "env", "-i", "PATH=/usr/bin:/bin", str(helper), "--capabilities"
            ),
            check=True,
            env=full.LOGIN_ENV,
            timeout=10,
        )
    idle = subprocess.run(["pgrep", "-x", "cosh"], stdout=subprocess.DEVNULL, check=False)
    common.require(idle.returncode == 1, "The dedicated demo host must have no running Cosh")
    common.require(
        not os.path.lexists(common.SHARED_ROW), f"Fixture path occupied: {common.SHARED_ROW}"
    )
    with common.checking("Command intent for a read-only probe"):
        candidate = common.cli(
            "--timeout-ms",
            "60000",
            "intent",
            "propose-command",
            "--command",
            "/usr/bin/cat /etc/os-release",
            "--cwd",
            str(common.SHARED_ROW.parent),
            "--format",
            "json",
        )
        outcome = candidate.get("outcome")
        common.require(
            outcome == "candidate" and isinstance(candidate.get("policy"), str),
            f"Intent preflight returned {outcome}",
        )
    return account


def available_tools(user):
    candidates = (
        "ls",
        "du",
        "sha256sum",
        "find",
        "rm",
        "mv",
        "cat",
        "grep",
        "sort",
        "wc",
        "awk",
        "curl",
        "tar",
        "zip",
        "rev",
        "qrencode",
        "chafa",
        "convert",
        "jq",
        "python3",
    )
    output = subprocess.check_output(
        full.account_command(
            user,
            "sh",
            "-c",
            'for name do command -v "$name" >/dev/null || continue; '
            'if [ "$name" = curl ]; then '
            "test -r /etc/ssl/certs/ca-certificates.crt && "
            "test -s /etc/ssl/certs/ca-certificates.crt || continue; fi; "
            'echo "$name"; done',
            "probe",
            *candidates,
        ),
        env=full.LOGIN_ENV,
        timeout=10,
        text=True,
    )
    return [name for name in candidates if name in output.splitlines()]


def prepare_files(row, account):
    """Stage synthetic files while the parent is still accessible only to the administrator."""
    # Write real, bounded files so du, checksums, and removals agree on a tmpfs.
    # Only these fixtures are synthetic. No download or user data enters this step.
    files = {
        "downloads/alpine.iso": ("Synthetic Alpine 3.21.3 standard x86_64 image", 8192),
        "downloads/alpine-copy.iso": ("Synthetic Alpine 3.21.3 standard x86_64 image", 8192),
        "cache/old.tmp": ("Expired build cache", 4096),
        "cache/today.tmp": ("Current build cache", 256),
        "backups/project.bak": ("Synthetic project backup", 1024),
        "private/note.txt": ("Synthetic private note for the Playground only.", 1),
    }
    for name in ("downloads", "cache", "work", "trash", "backups", "private"):
        (row / name).mkdir(mode=0o700)
        os.chown(row / name, account.pw_uid, account.pw_gid)
    for name, (label, kib) in files.items():
        path = row / name
        block = (label + "\n").encode().ljust(1024, b".")
        with path.open("xb") as stream:
            for _ in range(kib // 256):
                stream.write(block * 256)
            stream.write(block * (kib % 256))
        if name == "cache/old.tmp":
            old = time.time() - 45 * 86400
            os.utime(path, (old, old))
        path.chmod(0o600)
        os.chown(path, account.pw_uid, account.pw_gid)


def process_start(pid):
    """Linux start ticks distinguish the original process from a later user of the PID."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return None
    return None if fields[0] in {b"X", b"Z"} else int(fields[19])


def stop_cosh(user, socket, server, pane, resources):
    def alive(identity):
        pid, stamp = identity
        return stamp is not None and process_start(pid) == stamp

    try:
        result = None
        if alive(server):
            # Even if the socket has been replaced, never stop a different tmux server.
            result = subprocess.run(
                full.account_command(
                    user,
                    "tmux",
                    "-L",
                    socket,
                    "if-shell",
                    "-F",
                    "#{==:#{pid}," + str(server[0]) + "}",
                    "kill-server",
                ),
                env=full.LOGIN_ENV,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                check=False,
                timeout=10,
            )
        deadline = time.monotonic() + 5
        while alive(server) or alive(pane):
            if time.monotonic() >= deadline:
                code = result.returncode if result is not None else "server already gone"
                raise RuntimeError(
                    f"Playground processes still running for {socket} (tmux status {code}). "
                    "Check the original session before releasing its policy or workspace."
                )
            time.sleep(0.1)
    except BaseException:
        # An unconfirmed teardown must not remove the live session's policy or workspace.
        resources.pop_all()
        raise


def session_command(tools, resources, *, bindir=Path("/usr/bin"), libdir=Path("/usr/lib")):
    """Keep an alternatives-based awk reachable in the sandbox's read-only system view."""
    awk = bindir / "awk"
    if "awk" not in tools or not awk.is_symlink() or os.readlink(awk) != "/etc/alternatives/awk":
        return ["cosh"]
    target = awk.resolve(strict=True)
    if target.parent != bindir or target.name not in {"gawk", "mawk", "nawk", "original-awk"}:
        raise RuntimeError("The selected awk implementation must be an installed system binary")
    for path in (bindir, libdir, target):
        info = path.lstat()
        kind = stat.S_ISREG if path == target else stat.S_ISDIR
        if (
            not kind(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
            or not info.st_mode & 1
        ):
            raise RuntimeError(f"Expected a root-controlled, executable system path at {path}")
    # Only /usr/lib and /usr/bin are already in the launcher view. Never mount /etc/alternatives.
    directory = Path(tempfile.mkdtemp(prefix="asc-playground-", dir=libdir))
    resources.callback(directory.rmdir)
    alias = directory / "awk"
    alias.symlink_to(target)
    resources.callback(alias.unlink)
    directory.chmod(0o755)
    print(f"Session awk links directly to {target} in {directory}", flush=True)
    return ["sh", "-c", 'export PATH="$1:$PATH"; exec cosh', "playground", str(directory)]


def core_launcher(resources, *, core=None, libdir=Path("/usr/lib")):
    """Constrain only the Playground's Cosh Agent. /run may be mounted noexec."""
    if core is None:
        core = Path(shutil.which("cosh") or "/usr/bin/cosh").resolve().with_name("cosh-core")
    for path in (core, *core.parents, libdir, *libdir.parents):
        info = path.lstat()
        kind = stat.S_ISREG if path == core else stat.S_ISDIR
        if not kind(info.st_mode) or info.st_uid or info.st_mode & 0o022 or not info.st_mode & 1:
            raise RuntimeError("Cosh core and its launcher require administrator-controlled paths")
    directory = Path(
        resources.enter_context(
            tempfile.TemporaryDirectory(prefix="asc-playground-core-", dir=libdir)
        )
    )
    wrapper = directory / "cosh-core"
    # Leave registry calls and the built-in bare, zero-tool helper alone.
    binary = shlex.quote(str(core))
    wrapper.write_text(
        "#!/bin/sh\nset -eu\n"
        "for arg do\n"
        '  if [ "$arg" = --cosh-shell-transport ]; then\n'
        f'    exec {binary} "$@" --tools shell,skill\n'
        "  fi\ndone\n"
        f'exec {binary} "$@"\n'
    )
    wrapper.chmod(0o755)
    directory.chmod(0o755)
    return wrapper


def start_cosh(user, row, socket, cleanup, resources, tools):
    tmux = ["tmux", "-L", socket]
    result = subprocess.check_output(
        full.account_command(
            user,
            *tmux,
            "-f",
            "/dev/null",
            "new-session",
            "-d",
            "-x",
            "132",
            "-y",
            "48",
            "-P",
            "-F",
            "#{pid} #{pane_pid}",
            "-c",
            str(row),
            "env",
            "-u",
            "AGENT_SEC_COSH_SANDBOX_RUNTIME_PERMISSIONS",
            "AGENT_SEC_COSH_SANDBOX_ALL_SHELL=1",
            "ASC_DEMO_OBSERVER=1",
            "ASC_DEMO_PROJECTION=1",
            f"COSH_CORE_PATH={core_launcher(resources)}",
            "COSH_SHELL_EVIDENCE_IDLE_TIMEOUT_SECS=60",
            "AGENT_SEC_COSH_SANDBOX_PERMISSION_SOURCE=command",
            "LC_ALL=C.UTF-8",
            *session_command(tools, resources),
        ),
        env=full.LOGIN_ENV,
        timeout=15,
    )
    server_pid, pid = map(int, result.strip().split())
    server = server_pid, process_start(server_pid)
    pane = pid, process_start(pid)
    cleanup.callback(stop_cosh, user, socket, server, pane, resources)
    common.require(None not in (server[1], pane[1]), "Cosh exited during startup")
    return pid


def start_steps_pane(user, row, socket):
    script = row / ".copilot-shell/skills" / SKILL.name / "scripts/demo.py"
    split = subprocess.run(
        full.account_command(
            user,
            "tmux",
            "-L",
            socket,
            "split-window",
            "-P",
            "-F",
            "#{pane_id}",
            "-l",
            "40%",
            sys.executable,
            "-IB",
            str(script),
            "display",
        ),
        env=full.LOGIN_ENV,
        check=True,
        timeout=10,
        stdout=subprocess.PIPE,
        text=True,
    )
    pane = split.stdout.strip()
    common.require(re.fullmatch(r"%[0-9]+", pane), "Unexpected menu pane identifier")
    subprocess.run(
        full.account_command(user, "tmux", "-L", socket, "set-option", "-t", pane, "mouse", "on"),
        env=full.LOGIN_ENV,
        check=True,
        timeout=10,
    )
    # Keep the tmux paste buffer, but never forward selections to the host clipboard.
    subprocess.run(
        full.account_command(
            user, "tmux", "-L", socket, "set-option", "-s", "set-clipboard", "off"
        ),
        env=full.LOGIN_ENV,
        check=True,
        timeout=10,
    )
    # Bind only on this dedicated tmux server. No input ever goes to the approval pane.
    for key, action in (("F2", "Left"), ("F3", "Right")):
        subprocess.run(
            full.account_command(
                user,
                "tmux",
                "-L",
                socket,
                "bind-key",
                "-n",
                key,
                f"select-pane -t {pane} ; send-keys -t {pane} {action}",
            ),
            env=full.LOGIN_ENV,
            check=True,
            timeout=10,
        )


def write_result(path, result, *, mode=0o644):
    pending = path.with_suffix(".tmp")
    pending.write_text(json.dumps(result, ensure_ascii=False) + "\n", encoding="utf-8")
    pending.chmod(mode)
    pending.replace(path)


def cleanup_demo():
    if os.geteuid() != 0:
        raise RuntimeError("Run cleanup as the Linux demo administrator")
    try:
        control = json.loads(CONTROL.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if os.path.lexists(DEMO_WORKSPACE):
            raise RuntimeError(f"{DEMO_WORKSPACE} is present without a demo cleanup record")
        print("No active AgentSecCore demo to clean up.", flush=True)
        return

    report = Path(control["report"])
    info = report.lstat()
    if (
        report.parent != REPORT_ROOT
        or not report.name.startswith("anolisa-task-policy-report-")
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o077
    ):
        raise RuntimeError(
            "The demo cleanup record does not identify a private root-owned report directory"
        )

    # The setup process still owns teardown. Its private report directory identifies this run.
    (report / "stop-requested").touch(mode=0o600)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            result = json.loads((report / "cleanup.json").read_text(encoding="utf-8"))
        except FileNotFoundError:
            time.sleep(0.25)
            continue
        if result["status"] != "cleaned":
            raise RuntimeError(f"The demo supervisor reported a failure. Run report: {report}")
        print(f"AgentSecCore demo cleaned up. Retained report: {report}", flush=True)
        return
    raise RuntimeError(f"The demo supervisor has yet to confirm cleanup. Run report: {report}")


def timestamp_ns(timestamp):
    elapsed = datetime.fromisoformat(timestamp) - EPOCH
    return (elapsed.days * 86400 + elapsed.seconds) * NANOSECONDS + elapsed.microseconds * 1000


def query_receipts(since: str) -> list[dict]:
    """Bound background polls independently of the longer PAP and intent RPCs."""
    command = [
        "agent-sec-cli",
        "events",
        "--since",
        since,
        "--event-type",
        "authorization_receipt",
        "--include-details",
        "-o",
        "json",
    ]
    return json.loads(subprocess.check_output(command, timeout=2))


def matching_receipt(start_ns, uid, decision):
    seconds, nanoseconds = divmod(start_ns, NANOSECONDS)
    since = datetime.fromtimestamp(seconds, timezone.utc).replace(microsecond=nanoseconds // 1000)
    events = query_receipts(since.isoformat())
    receipts = []
    for event in events:
        details = event["details"]
        if (
            event["uid"] == uid
            and details.get("principal", {}).get("agentType") == "cosh"
            and details.get("decision_id") == decision
            and timestamp_ns(event["timestamp"]) >= start_ns
        ):
            receipts.append(event)
    common.require(len(receipts) <= 1, "Multiple receipts match this Cosh decision")
    return receipts[0] if receipts else None


def publish_observation(row, report, result):
    filename = f"{result['attempt']}.json"
    write_result(report / filename, result, mode=0o600)
    write_result(row / ".demo" / filename, result)
    print(f"{result['attempt']}: {result['execution']} / {result['status']}", flush=True)


def setup(user, extension=None, provider="direct"):
    import workshop

    with common.local_run() as (report, cleanup):
        common.require(
            not os.path.lexists(CONTROL),
            "This host already has a demo cleanup record. Run cleanup first.",
        )
        account = preflight(user, extension, provider)
        tools = available_tools(account.pw_name)
        registered = False

        def finish(exc_type, _error, _traceback):
            if registered:
                status = "cleaned" if exc_type is None else "failed"
                if exc_type is None:
                    CONTROL.unlink()
                write_result(report / "cleanup.json", {"status": status}, mode=0o600)

        # ExitStack runs this after the Cosh, policy, and workspace teardown callbacks.
        cleanup.push(finish)
        resources = cleanup.enter_context(ExitStack())
        row = common.create_workspace(resources)
        prepare_files(row, account)
        evidence = row / ".demo"
        evidence.mkdir()
        evidence.chmod(0o755)
        base = evidence / "policy.cedar"
        shutil.copyfile(SKILL / "assets/playground.cedar", base)
        base.chmod(0o644)
        destination = row / ".copilot-shell/skills" / SKILL.name
        shutil.copytree(SKILL, destination)
        for directory in (row / ".copilot-shell", destination.parent):
            directory.chmod(0o755)
        for path in (destination, *destination.rglob("*")):
            path.chmod(0o755 if path.is_dir() else 0o644)
        row.chmod(0o755)
        policy = common.publish(base, report.name, resources)
        scope = sight.scope_for(policy)
        details = common.cli("policy", "get", "--policy-id", policy, "--revision", "1")
        for diagnostic in details.get("automaticDiagnostics", []):
            if diagnostic.get("scopeId") == scope and diagnostic.get("state") == "failed":
                raise RuntimeError(
                    f"ActPlane policy translation failed: {diagnostic.get('reason')}"
                )
        with ExitStack() as session:
            listener = session.enter_context(workshop.listen(row, account.pw_uid))
            pid = start_cosh(account.pw_name, row, report.name, session, resources, tools)
            binding = sight.ready(scope, policy, pid)
            controller = workshop.Session(
                sys.modules[__name__], account, row, policy, binding, report
            )
            session.callback(controller.close)
            write_result(
                evidence / "ready.json",
                {
                    "mode": "playground",
                    "scenario": "disk-cleanup",
                    "tools": tools,
                    "projection": "verify_per_call",
                    "policy_sha256": hashlib.sha256(base.read_bytes()).hexdigest(),
                    "workspace": str(row),
                    "pid": pid,
                    "policy": policy,
                    "revision": 1,
                    "binding": binding,
                },
            )
            start_steps_pane(account.pw_name, row, report.name)
            write_result(CONTROL, {"report": str(report), "pid": pid, "policy": policy}, mode=0o600)
            registered = True
            print(
                shlex.join(["sudo", "-iu", account.pw_name, "tmux", "-L", report.name, "attach"]),
                flush=True,
            )
            print(
                "Cleanup command: "
                + shlex.join(["sudo", "python3", "-IB", str(Path(__file__).resolve()), "cleanup"]),
                flush=True,
            )
            print(
                "Participant entry (already logged in as the demo user): "
                + shlex.join(["tmux", "-L", report.name, "attach"]),
                flush=True,
            )
            print(
                "READY Linux Playground · 磁盘清理 · 下窗 ← 示例，→ 详情，↑↓ 选择或翻页，Enter 发送，Esc 自由输入",
                flush=True,
            )
            print("Permission display pending verification on the first Shell call.", flush=True)
            try:
                controller.run(listener, pid)
            except KeyboardInterrupt:
                print("Ending the demo session and cleaning up its resources.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "setup", "reset", "cleanup", "display"))
    parser.add_argument(
        "--suite", type=Path, help="trusted pinned ANOLISA E2E suite for check and setup"
    )
    parser.add_argument("--user", help="configured non-root account for check and setup")
    parser.add_argument("--extension", type=Path, help="configured Cosh lab extension directory")
    parser.add_argument(
        "--provider",
        choices=("direct", "configured"),
        default="direct",
        help="Check the direct profiles by default. Use configured for a separately verified provider.",
    )
    args = parser.parse_args()
    sys.path.insert(0, str(SKILL / "scripts"))
    if sys.platform != "linux":
        parser.exit(1, "BLOCKED: run this command on the dedicated Linux demo host.\n")
    if args.mode == "display":
        import workshop

        workshop.display(DEMO_WORKSPACE)
        return
    if args.mode == "cleanup":
        if args.suite is not None or args.user is not None or args.extension is not None:
            parser.error(
                "cleanup uses the active demo record and takes no --suite or --user options"
            )
        try:
            cleanup_demo()
        except (OSError, ValueError, KeyError, RuntimeError) as error:
            parser.exit(1, f"FAIL {error}\n")
        return
    if args.suite is None or not args.user:
        parser.error("check and setup require --suite and --user")
    suite = args.suite.resolve()
    if not (suite / "full.py").is_file():
        parser.exit(1, "BLOCKED: --suite must point to the staged ANOLISA E2E suite.\n")
    sys.path.insert(0, str(suite))
    global common, full, sandbox, sight
    import full
    import sandbox
    import sight
    from support import common

    if args.mode == "check":
        common.run(preflight, args.user, args.extension, args.provider)
        print("READY for setup", flush=True)
    else:
        if args.mode == "reset":
            common.run(cleanup_demo)
        common.run(setup, args.user, args.extension, args.provider)


if __name__ == "__main__":
    main()
