"""Set up direct inference for a fresh, dedicated Linux Playground account."""

import argparse
import json
import os
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

BASE_URL = "https://dashscope.aliyuncs.com/compatible-mode/v1"
MODEL = "deepseek-v4.1-flash"
ENV_FILE = Path("/etc/agentseccore-demo/intent.env")


def create_private(path, data):
    """Never overwrite an existing account configuration or follow a destination symlink."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise RuntimeError("Require a private directory owned by the current account")
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
        out.write(data)


def configure(role, key):
    if (
        not key
        or len(key) > 1024
        or not all(c.isascii() and (c.isalnum() or c in "_-.") for c in key)
    ):
        raise ValueError("Missing or malformed dedicated lab key")
    if role == "cosh":
        if os.geteuid() == 0:
            raise RuntimeError("Configure Cosh as the dedicated non-root participant")
        create_private(
            Path.home() / ".copilot-shell/config.toml",
            f"""[ai]
active_provider = "playground"

[ai.providers.playground]
type = "generic"
base_url = "{BASE_URL}"
model = "{MODEL}"
api_key = {json.dumps(key)}
extra_params = {{ enable_thinking = false }}

[hooks]
enabled = true
""",
        )
    else:
        if os.geteuid() != 0:
            raise RuntimeError("Configure the daemon as the administrator")
        create_private(
            ENV_FILE,
            f"ASC_INTENT_ENABLED=true\nASC_INTENT_BASE_URL={BASE_URL}\n"
            f"ASC_INTENT_MODEL={MODEL}\nASC_INTENT_THINKING=disabled\n"
            f"DASHSCOPE_API_KEY={key}\n",
        )


def check_cosh():
    """Check as the participant. Do not return config contents to the supervisor."""
    path = Path.home() / ".copilot-shell/config.toml"
    if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_mode & 0o077:
        raise RuntimeError("Expected private Cosh configuration")
    with path.open("rb") as src:
        config = tomllib.load(src)
    ai = config["ai"]
    provider = ai["providers"][ai["active_provider"]]
    if not (
        provider.get("type") == "generic"
        and provider.get("base_url") == BASE_URL
        and provider.get("model") == MODEL
        and provider.get("api_key")
        and provider.get("extra_params", {}).get("enable_thinking") is False
        and config.get("hooks", {}).get("enabled") is True
    ):
        raise RuntimeError("Cosh does not use the direct Playground profile")


def check_daemon():
    """Check the active service without printing or persisting the environment."""
    pid = int(
        subprocess.check_output(
            ["systemctl", "show", "-p", "MainPID", "--value", "agent-sec-core.service"],
            timeout=5,
        )
    )
    if pid <= 1:
        raise RuntimeError("Start the AgentSecCore service before setup")
    env = dict(
        item.split(b"=", 1)
        for item in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
        if b"=" in item and item.startswith(b"ASC_INTENT_")
    )
    expected = {
        b"ASC_INTENT_BASE_URL": BASE_URL.encode(),
        b"ASC_INTENT_MODEL": MODEL.encode(),
        b"ASC_INTENT_THINKING": b"disabled",
    }
    if env.get(b"ASC_INTENT_ENABLED") != b"true" or any(
        env.get(name, default) != default for name, default in expected.items()
    ):
        raise RuntimeError("Configure direct ASC inference and restart agent-sec-core.service")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("cosh", "intent", "check-cosh"))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.role == "check-cosh":
            check_cosh()
        else:
            if sys.stdin.isatty():
                parser.error("Pipe the dedicated lab key through a private channel")
            configure(args.role, sys.stdin.read(1026).strip())
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError):
        parser.exit(
            1,
            "Check the private direct profile, account and file permissions. Existing files are preserved.\n",
        )


if __name__ == "__main__":
    main()
