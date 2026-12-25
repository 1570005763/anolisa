# Manage the Linux Playground

First tell the user that the demo creates a disposable Linux workspace with synthetic materials and a writable work/ directory, publishes one reviewed policy, and opens a regular-user Cosh session on a dedicated Linux host. The administrator terminal owns the session and cleans up the workspace and policy on exit.

## Prepare the host

1. Use a dedicated Linux VM or lab machine with BPF LSM, BTF, unprivileged user namespaces for bwrap, and an empty PAP store. Use an existing isolated host when available. A Mac can administer the Linux host from another Agent. Check the kernel before installing packages.
2. Install compatible, verified AgentSecCore V2, Cosh-NG and AgentSight packages from the approved source for that host. Reuse existing compatible installations. On a supported RPM lab host, the package names are `agent-sec-core`, `agent-sec-plugins`, `cosh-ng` and `agentsight`. Use exact versions or verified artifact paths. Also install Python 3.11+, tmux and util-linux when missing. A source installation needs the same sandbox configuration layout as the selected distribution and the statically linked `linux-sandbox` helper built by `make build-sandbox`, installed beside `agent-sec-cli`. The setup probe runs that helper's `--capabilities` as the demo account. Verify the demo account can traverse the root-owned sandbox config directory and read its `landlock.conf` when present. The file and its parents must remain writable only by root.
3. Use the direct profile below for both Cosh and ASC. Stage the Skill outside the participant workspace. Keep tokenless and other sandbox extensions disabled on the dedicated account so only the reviewed sandbox hook handles Shell. Build the patched daemon and CLI below before starting the services.
4. Start `agent-sec-core.service` and `agentsight.service`. Use a dedicated enforcer configured with `ACTPLANE_PINNED_PROFILE=agent-file-guard` and the bwrap sandbox backend. If configuration changes are needed, apply them on the dedicated host and restart the affected service. Use the [ASC sandbox guide](https://github.com/agentic-os-org/ANOLISA/blob/a4347a13191f432e339f27ca9c9ed9d265b5ffa4/docs/user-guide/zh/agent-sec-core/sandbox.md#L340) and [AgentSight deployment guide](https://github.com/agentic-os-org/ANOLISA/blob/a4347a13191f432e339f27ca9c9ed9d265b5ffa4/docs/user-guide/zh/agentsight/deployment.md#L54) for native installation and configuration.

The tested lab family uses AgentSecCore 1.4.0 with the matching CLI projection, Cosh-NG 0.30.4 and AgentSight 0.17.1. Use a fresh ordinary account and a dedicated VM per concurrent user. The sandbox covers Cosh Shell tool calls. Participant file tools are disabled. Direct terminal commands remain outside the tool hook. Do not place real data or credentials in the workspace. Prefer short-lived lab-only service access.

Use GNU coreutils (du, sha256sum, rm, mv), findutils and Bash for the disk lab. Allow at least 32 MiB of free space under /run for regular, synthetic files. The menu checks available tools. For network examples provide curl, DNS, HTTPS egress and a readable, non-empty bundle at `/etc/ssl/certs/ca-certificates.crt`. The examples check the Alpine 3.21.3 standard x86_64 image with HEAD and read the v3.21 release index on dl-cdn.alpinelinux.org. No images are downloaded. Setup does not call either endpoint.

Use an isolated host with appropriate egress controls. The default Cedar policy requires fresh approval for each Shell network request and permits exact read-only paths for resolver configuration and the CA bundle. Approval enables networking for the entire command, including child processes, without filtering addresses or ports. Displaying a URL does not restrict that scope. In a separate rehearsal, decline once and verify that the command never started. Select the example again, approve once and check the actual response, exit code and matching receipt. A service failure after launch is a command failure.

In a rehearsal verify local duplicate hashes and file sizes, reject then reselect a move, approve it and restore the copy. Verify that the backup remains intact and only the old cache disappears. The synthetic workspace is deliberately small. A request to free 2 GB should leave an explicit shortfall. Verify receipts independently of exit codes and user choices.

On Debian-family hosts, `/usr/bin/awk` can point through `/etc/alternatives/awk`. The sandbox does not expose that directory. For this layout, setup verifies the selected root-owned implementation under `/usr/bin` and creates a session-only `awk` link in a fresh administrator-owned directory under `/usr/lib`. Only the Cosh session receives this PATH prefix. The directory must be writable by the administrator during setup. Cleanup removes this link and its directory after Cosh exits. The host selection and the Cedar policy stay unchanged.

## Direct inference on the lab host

The default profile uses native HTTPS from Cosh and the daemon to DashScope at `https://dashscope.aliyuncs.com/compatible-mode/v1` with `deepseek-v4.1-flash` and thinking disabled. It does not launch `codex exec`. Configure outbound TLS for these two clients separately from the participant's per-command network approvals. Requests can incur charges. Use synthetic tasks and a dedicated, limited lab credential for each client. Never use personal credentials on a participant account. The account owner and local shell can still access account-specific configuration.

For a fresh account only, set `SKILL` to the root-controlled Skill directory and `DEMO_USER` to the dedicated participant. Pipe keys from the approved private store through stdin without shell tracing. The example uses protected file paths on the administrator host. Never paste key contents into commands, chat, the workspace or reports.

```bash
sudo -Hu "$DEMO_USER" python3 -IB "$SKILL/scripts/direct.py" cosh < "$COSH_KEY_FILE"
sudo python3 -IB "$SKILL/scripts/direct.py" intent < "$INTENT_KEY_FILE"
```

The helper creates a private `~/.copilot-shell/config.toml` for the participant and `/etc/agentseccore-demo/intent.env` for the administrator. Existing files are preserved. For an existing direct installation, verify the active settings and skip creation. Have the lab unit load the latter file with `EnvironmentFile=/etc/agentseccore-demo/intent.env` under `[Service]`, then reload the unit and restart the patched daemon. Transient lab units can pass `-p EnvironmentFile=/etc/agentseccore-demo/intent.env`. The account needs read access to the staged scripts. Keep the administrator's secret files private. Reset and cleanup retain both profiles for the next session. Retire the disposable account and credentials at the end of the lab.

`check`, `setup` and `reset` validate the saved Cosh profile and the running daemon's effective intent variables before opening a new workshop. Remove any conflicting provider or workspace overrides first. The default preflight rejects a local bridge. For a separately verified deployment, explicitly pass `--provider configured` to these commands and check its endpoints independently. Neither mode falls back to a CLI. Verify actual Cosh inference in a fresh interactive session.

## Install the workshop observer once

Use a dedicated lab account without another active sandbox extension. The workshop stages a **separate sandbox-only copy** of the official extension. Keep any existing installation intact. On the lab host, use the trusted ANOLISA source at commit `a4347a13191f432e339f27ca9c9ed9d265b5ffa4`. Set `ASC` to its `src/agent-sec-core` directory, `SKILL` to this complete Skill, and `EXTENSION` to a new directory in the lab account's configured extension root, for example `~/.local/share/anolisa/extensions/agent-sec-core` for that account. Run as the lab account or provision a root-managed, readable directory. The source must include the sandbox paths for the installed package layout.

```bash
python3 -IB "$SKILL/scripts/extension.py" "$ASC/cosh-extension" "$EXTENSION"
```

The staging script requires the matching fail-closed guard and refuses an existing destination. Enable this single extension and its hooks in Cosh. For a different installation directory, pass its absolute path using `--extension` to check, setup and reset. Preflight checks the installed observer and hook registrations as the demo user. Cosh starts its core on the first prompt. Verify the first matching receipt before attributing any enforcement. On updates, stage the new version in a fresh location and switch the isolated account to it before starting a new session. Keep observer and supervisor versions together. The official guard still performs intent inference, authorization, native approval and handoff. The observer forwards only this call's permission and tool data to the local supervisor. On return the observer supplies the decision and an internal reference to the matching call. It preserves the original tool result. Unavailable telemetry blocks an observed Shell handoff.

Cosh 0.30.4 must have an administrator-controlled `cosh-core` alongside the resolved Cosh executable. The launcher creates a temporary executable under `/usr/lib` and sets `COSH_CORE_PATH` only inside the participant tmux session. It limits the interactive Agent to `--tools shell,skill`. Keep the guard and hooks enabled. The dedicated extension blocks native file calls if unexpectedly exposed. The administrator and ordinary Cosh sessions keep their tools. Raw terminal commands are outside this tool boundary. Participants should ask the Agent in natural language.

The supervisor checks the workspace, PID, binding and reviewed policy digest before providing context and before each Shell handoff. It sends the introduction and policy defaults, adding the trusted guide, published policy or latest verified invocation facts when relevant. For a tour, the ordinary-user hook takes a fresh metadata snapshot of the same directories as the sidebar. Only fixed fixture presence and the old cache age category reach the supervisor. It offers currently enabled examples and falls back to navigation and inventory guidance if the snapshot fails. User prompts, terminal content and user-chosen paths do not enter the supervisor's context response. Querying the guide, policy or receipts must add no Shell invocation. Check the active core argument list and these three requests in a separate rehearsal.

Use a Linux lab build from ANOLISA commit `64e25ee75505c6de588516b7a5da617857fdb2a3` (ASC 1.4.0). Apply the [CLI projection](../assets/authorization.patch) and [command intent fix](../assets/intent.patch) to a clean disposable source copy. The latter distinguishes program names and executable paths, describes directory and child reads for explicit listings, and adds field-specific feedback to the existing single retry. Stock 1.4.0 does not include this fix. From the repository root run:

```bash
git apply --check "$SKILL/assets/authorization.patch" "$SKILL/assets/intent.patch"
git apply "$SKILL/assets/authorization.patch" "$SKILL/assets/intent.patch"
cargo test --manifest-path src/agent-sec-core/v2/Cargo.toml --locked -p asc-intent
cargo build --manifest-path src/agent-sec-core/v2/Cargo.toml --locked --release -p asc-daemon --bin agent-sec-daemon
cargo build --manifest-path src/agent-sec-core/v2/Cargo.toml --locked --release -p asc-cli --bin agent-sec-cli
```

Restart the service with the patched daemon and verify its binary identity. Install the patched CLI only in the isolated lab alongside the matching sandbox helper, on the PATH of both the administrator and the Cosh account. No daemon or policy change is required by the projection patch. With `ASC_DEMO_PROJECTION=1` it copies permission sets and decision identity from the existing authorization into the hook response. Setup sets this variable for the demo. An unpatched CLI cannot provide the full permission display. Confirm the projection, output and correlated receipt on real Shell invocations before opening a station. Do not claim full readiness from a successful preflight alone.

## Keep the routine writable-path advisory in the lab journal

For a quiet upper terminal, apply the [Playground notice patch](../assets/playground-notice.patch) to the same ASC 1.4.0 source. Use only the dedicated *lab* pair below. Keep the installed system executables intact. From the repository root on Linux, with a trusted administrator-controlled /opt and a new installation directory, run

~~~bash
git apply --check "$SKILL/assets/playground-notice.patch"
git apply "$SKILL/assets/playground-notice.patch"
cargo rustc --manifest-path src/agent-sec-core/linux-sandbox/Cargo.toml --locked --release --bin linux-sandbox -- -C target-feature=+crt-static
LAB_BIN=/opt/agentseccore-playground/bin
sudo install -d -m 0755 "$LAB_BIN"
sudo install -m 0755 "$(command -v agent-sec-cli)" "$LAB_BIN/agent-sec-cli"
sudo install -m 0755 src/agent-sec-core/linux-sandbox/target/release/linux-sandbox "$LAB_BIN/linux-sandbox"
"$LAB_BIN/linux-sandbox" --capabilities
~~~

Use the patched projection CLI from the preceding step. Refresh both binaries together before opening a new session. The Playground extension uses this root-owned pair for prepare, execute and finish only with ASC_DEMO_OBSERVER=1. The helper routes just the fixed advisory for the Playground working directory to /dev/log. Verify it with journalctl -t linux-sandbox after a test write. If logging fails, the helper preserves stderr. Other errors, command output, exit codes and authorization are unchanged. Without the optional pair, Cosh can print the original warning directly in its terminal. The lower pane always omits it. Keep the existing sandbox limitations in mind when preparing synthetic inputs. The sandbox does not scan writable paths for pre-existing hardlinks.

## Start the experience environment

The demo reuses the ANOLISA E2E helpers at commit `a4347a13191f432e339f27ca9c9ed9d265b5ffa4`. Use the directory `src/agent-sec-core/tests/e2e/intent-policy-enforcement` from a trusted checkout of that exact commit. Before the privileged invocation, stage the helper directory and the complete reviewed Skill in administrator-controlled paths outside the demo account's home. On a fresh lab machine this can be done with `git archive <commit> src/agent-sec-core/tests/e2e/intent-policy-enforcement` from the official checkout, extracted into an administrator-owned directory. The `--suite` argument names the staged `intent-policy-enforcement` directory.

Run setup on the Linux host, replacing the variables with the staged paths and account. Setup runs its own preflight. Use `check` instead of `setup` when the user only wants a preflight.

```bash
sudo python3 -IB "$SKILL/scripts/demo.py" setup --suite "$SUITE" --user "$DEMO_USER"
```

Leave setup running in a dedicated administrator terminal. Setup checks the host, stages this Skill, publishes [playground.cedar](../assets/playground.cedar), verifies the published bytes, starts Cosh, waits for this PID’s binding and opens the participant menu. It exposes a read-only copy of the policy in `.demo/policy.cedar`. The policy is stable across calls. Shell can write to `work/` and `cache/` directly. Changes to `downloads/` and `trash/` require per-call approval. The backup is read-only. Private materials are off limits. Network access requires approval on every invocation that requests it. Launch dependencies are read-only.

Hand the user the **Participant entry** printed for the ordinary account. The management Agent keeps the administrator attach and cleanup commands. The lower pane starts with keyboard focus. Use ↑ and ↓ to browse, Enter to send a prompt or Esc to switch to free input in Cosh. F2 reopens the menu. F3 shows the same five fields with wrapping and pagination for long commands and output. Use ↑ and ↓ to turn pages and Esc to focus Cosh again. Both keys are scoped to the dedicated tmux server. After a command, the lower pane keeps the result visible and takes focus when Cosh is back at an empty prompt. Approvals and active input stay in Cosh. For a manual switch, press Ctrl+b then ↓. Press ← for examples and → for the latest details. Switching views preserves the selected example. The upper pane keeps its own arrow keys. The supervisor retains the bounded tool output and correlates receipts internally. Both participant views omit the advisory, identifiers and history. Preserve other warnings and errors. Use an ordinary Bash prompt with the working directory or the distribution default. If the picker cannot recognize a customized prompt, switch with Esc and use natural language in Cosh. The picker never answers approvals or retries automatically. It emits only reviewed plain prompts, alternating equivalent wording on repeated selections so Bash history settings can remain unchanged. If Cosh has not acknowledged delivery within five seconds, check the upper pane. A late event can still refresh the view. If the top pane is busy or contains input, return there and resolve that state first.

READY confirms environment initialization. Before an event, use a separate rehearsal to confirm the menu, a free request, matching Shell input and output, a real receipt with permission projection and the expected policy boundary. Then reset for a fresh participant. Report any missing provider, hook, CLI projection or binding explicitly. Do not claim full permission display from preflight or an ordinary output alone.

Allow about 132 columns and 48 rows for demonstrations. At 118 columns and 9 lower rows or more, the same lower pane keeps a read-only sidebar grouped by verified default permission, with counts and sizes of top-level regular files. Network results preview relevant headers or the standard ISO. The bottom row retains the controls for the last execution and its paged response. Narrower terminals prioritize the command and show the summary on free input. Mouse selection is local to this tmux session. The lower pane clears the previous result when a new request starts. UserPromptSubmit also fetches verified context. Progress markers remain separate from execution records. These markers do not retain prompts, allocate call numbers or count as approval. A Cosh confirmation can appear even when policy approval is unnecessary. Check the command, target and requested scope before approving. The lower pane observes each invocation and updates the matching record when the receipt arrives. The admin report and session records include commands and output. Use synthetic data only. Cosh has up to 60 seconds of evidence idle time after Shell output. Authorization still expires independently.

## Reset for another participant

Only on an explicit reset request, end this registered workshop and run the same setup against a fresh workspace, policy, binding, evidence directory and Cosh session. Run from the administrator's original trusted paths.

```bash
sudo python3 -IB "$SKILL/scripts/demo.py" reset --suite "$SUITE" --user "$DEMO_USER"
```

Give the new attach line. The old session ends. The lab account's provider, Cosh history and administrative reports are retained. Use separate disposable accounts or VMs where participants must not have access to each other's account history.

## Clean up the demo

From the management Agent, run the `Cleanup command` printed by setup on the same Linux host. If the setup output is unavailable, use the administrator-staged Skill path:

```bash
sudo python3 -IB "$SKILL/scripts/demo.py" cleanup
```

The command finds the registered demo run and asks its setup process to release its Cosh session, policy, and workspace. Wait for the supervisor's explicit result. A second call after success reports that there is no active demo. Report a failure or pending cleanup using the printed report path. Use the original supervisor terminal for a run started before this cleanup entry existed. The private run report, installed components, and provider configuration remain available.
