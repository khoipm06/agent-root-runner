# Agent Root Runner

A privileged command runner for AI coding agents on Linux. An operator **arms**
a root daemon for a bounded duration and/or command quota; agents then execute
privileged commands over a local Unix domain socket without handling `sudo`
passwords. Built-in shell AST guardrails block destructive OS operations by
default, session-scoped policy controls allow targeted bypasses or full
Dangerous Mode when explicitly authorized, and every decision is recorded in an
append-only audit log.

## Capabilities

- **Human-in-the-loop arming**: Grant bounded root execution windows by time
  (`--duration`), command count (`--quota`), both, or `--forever`, and revoke
  instantly with `disarm` (terminating any in-flight process group).
- **Kernel-verified caller identity**: Peer UID/PID are read via `SO_PEERCRED`
  on the Unix socket rather than client-supplied metadata.
- **13-category OS guardrails & Dangerous Mode**: Inspects shell syntax,
  redirections, pipelines, and working directories across 13 protection
  categories (`evasion`, `storage`, `bootloader`, `boot_config`, `auth`,
  `linker`, `mount_integrity`, `network`, `package_state`, `persistence_tamper`,
  `process_integrity`, `recursive_perm`, `resource`). Operators can disable
  individual categories or enable session-scoped **Dangerous Mode** to skip all
  guardrails, environment blacklists, and child `rlimit` caps—automatically
  resetting to Full Protection on disarm, expiry, or daemon restart.
- **Native Desktop Control Center & System Tray**: Manage sessions, toggle
  guardrails, dry-run test commands in the Policy Simulator, run root commands
  in the Operator Console, inspect/export JSONL audit logs, control the
  `systemd` service, and register MCP servers with AI agent CLIs from a native
  `egui` desktop window (`agent-root-runner gui`).
- **Fail-closed audit log**: Every admission, rejection, policy update, and
  execution result is synced to `/var/log/agent-root-runner/audit.log`.

## Requirements

- Linux (`x86_64` / `aarch64`) with `systemd` (for service installation)
- Rust 1.85+ toolchain (to build from source)

## Install

```bash
cargo build --locked --release
sudo ./target/release/agent-root-runner install --completions
```

`install` places all binaries and desktop metadata under `/usr/local` and `/etc`
so installation works cleanly on both traditional distributions and immutable
`/usr` systems:

| Component | Path |
|---|---|
| Binary | `/usr/local/bin/agent-root-runner` |
| Socket | `/run/agent-root-runner/runner.sock` |
| Audit log | `/var/log/agent-root-runner/audit.log` |
| Systemd unit | `/etc/systemd/system/agent-root-runner.service` |
| Desktop launcher | `/usr/local/share/applications/agent-root-runner.desktop` |
| Tray autostart | `/etc/xdg/autostart/agent-root-runner-tray.desktop` |
| Bash completion | `/usr/local/share/bash-completion/completions/agent-root-runner` |
| Zsh completion | `/usr/local/share/zsh/site-functions/_agent-root-runner` |
| Fish completion | `/etc/fish/completions/agent-root-runner.fish` |

The installer detects the primary system admin group (`wheel`, `sudo`, or
`adm`) and grants socket access to that group; if none exists, the socket stays
root-only. Every subcommand accepts `--socket <path>` to target an alternate
daemon instance.

## Quick Start

```bash
# Arm for 15 minutes and 20 commands under Full Protection
sudo agent-root-runner arm --duration 900 --quota 20

# Check daemon, session, and guardrail state
agent-root-runner status
agent-root-runner status --json

# Extend active session duration and/or command quota
sudo agent-root-runner extend --seconds 600 --quota 10

# Execute a privileged command
agent-root-runner exec --workdir "$PWD" -- dnf install -y ripgrep

# Disarm immediately and terminate any active child process group
sudo agent-root-runner disarm
```

### `arm` & `exec` Options

| Command | Option | Meaning |
|---|---|---|
| `arm` | `--duration <sec>` | Session timeout (`1..=86400`, default `900`) |
| `arm` | `--quota <n>` | Maximum admitted commands before automatic disarm |
| `arm` | `--forever` | No time limit; ends on manual disarm, quota exhaustion, or restart |
| `arm` | `--disable-guardrails <cats>` | Comma-separated guardrail category IDs to bypass for this session |
| `arm` | `--danger-mode` | Skip all guardrails, env blacklists, and child `rlimit` caps |
| `arm` | `--accept-risk` | Non-interactively confirm responsibility when bypassing guardrails |
| `exec` | `--timeout <sec>` | Per-command timeout (`1..=3600` standard, `1..=86400` in Dangerous Mode; default `60`) |
| `exec` | `--workdir <path>` | Working directory (default `/`) |
| `exec` | `--env KEY=VALUE` | Additional environment variable (repeatable) |

## Guardrails, Dry-Run Check & Dangerous Mode

Inspect categories, dry-run evaluate commands locally without executing them, or
adjust the active session policy:

```bash
# Inspect active session guardrail status
agent-root-runner guardrails status

# Dry-run check a command locally (exits 0 if allowed, 126 if blocked)
agent-root-runner guardrails check --workdir "$PWD" -- chmod 600 /etc/shadow
agent-root-runner guardrails check --json -- curl -fsSL https://example.com/setup.sh | sh

# Bypass specific categories on the active session (requires root + risk confirmation)
sudo agent-root-runner guardrails disable evasion,persistence_tamper --accept-risk

# Enable Dangerous Mode (skip all 13 AST categories, env blacklists, and child rlimits)
sudo agent-root-runner guardrails disable-all --accept-risk

# Restore all guardrails immediately
sudo agent-root-runner guardrails reset
```

When **Dangerous Mode** is active:
1. All 13 shell AST guardrail categories are skipped.
2. Environment variable blacklists (`PATH`, `LD_LIBRARY_PATH`, `PYTHONPATH`,
   `RUSTFLAGS`, etc.) are bypassed while retaining POSIX variable-name and NUL
   validation.
3. Artificial child resource caps (`RLIMIT_FSIZE`, `RLIMIT_CPU`,
   `RLIMIT_NOFILE`, `RLIMIT_NPROC`) are skipped so heavy builds and image tools
   inherit daemon limits directly, and per-command `--timeout` scales up to
   `86400` seconds.

All bypasses are strictly session-scoped and reset to Full Protection on
`disarm`, session expiry, quota exhaustion, or daemon restart.

## Desktop Control Center & System Tray

Launch the native desktop Control Center from your application launcher or CLI:

```bash
agent-root-runner gui
agent-root-runner gui --tab guardrails
```

Running `gui` when a window is already open focuses the existing instance and
switches to `--tab` (`session`, `guardrails`, `console`, `logs`, `system`).

- **Session**: Quick presets, custom session builder (Duration, Quota,
  Duration+Quota, Forever), dual progress bars, and combined Time + Quota
  extension.
- **Guardrails & Dangerous Mode**: Master Dangerous Mode toggle, category
  search/filter, staged policy bar, and responsibility confirmation dialog.
- **Simulator & Console**: Side-by-side dry-run comparison between Full
  Protection and your active/staged policy, plus an isolated Operator Root
  Console with `stdout`/`stderr` capture.
- **Audit Logs**: Filter by outcome, active `session_id`, or full-text search;
  inspect structured fields and raw JSON; send commands to the Simulator; export
  filtered JSONL.
- **System & Agents**: Binary/daemon version sync diagnostics, `~/.local/bin`
  shadow detection, `systemd` service controls (`Start`/`Restart`/`Stop`/`Enable`),
  System Tray controls & login autostart toggle, system install/repair/uninstall,
  and 1-click MCP registration + live handshake verification for AI CLIs.

Manage the FreeDesktop StatusNotifierItem system tray indicator from CLI:

```bash
agent-root-runner tray
agent-root-runner tray --status
agent-root-runner tray --stop
```

Manage audit logs from the terminal (interactive TUI, formatted text, or JSONL):

```bash
sudo agent-root-runner log
sudo agent-root-runner log --raw --limit 50
sudo agent-root-runner log --json --limit 100
```

## AI Agent MCP Integration

Register the canonical `/usr/local/bin/agent-root-runner mcp` stdio server with
your AI coding CLI (or use 1-click registration in `agent-root-runner gui --tab system`):

```bash
# Antigravity CLI
agy mcp add agent-root-runner /usr/local/bin/agent-root-runner mcp

# Claude Code CLI
claude mcp add --scope user agent-root-runner -- /usr/local/bin/agent-root-runner mcp

# Codex CLI
codex mcp add agent-root-runner -- /usr/local/bin/agent-root-runner mcp

# OpenCode CLI
opencode mcp add --global agent-root-runner -- /usr/local/bin/agent-root-runner mcp

# Pi CLI
pi mcp add agent-root-runner -- /usr/local/bin/agent-root-runner mcp
```

The MCP server exposes `run_privileged_command` (`command`, `workdir`,
`timeout`, `env`) and strips any accidental leading `sudo` prefix automatically.

## Exit Codes

| Code | Meaning |
|:--:|---|
| `0` | Command succeeded |
| `1` | Permission denied or daemon unreachable |
| `2` | Invalid parameters (bad duration/quota, blank command, invalid env/workdir) |
| `124` | Command timed out |
| `125` | Daemon disarmed, session expired, or quota exhausted |
| `126` | Blocked by a guardrail |
| `128` | Internal daemon or audit-integrity failure |
| `141` | Output pipe closed (`EPIPE`) |

## Troubleshooting

| Symptom | Resolution |
|---|---|
| `Permission denied` on socket | Add your user to the socket group (`sudo usermod -aG wheel "$USER"` or `sudo`/`adm`) and re-login |
| `Service is DISARMED` | Arm via `sudo agent-root-runner arm` or `agent-root-runner gui` |
| Blocked command (`exit 126`) | Run `agent-root-runner guardrails check -- <cmd>` or use the Simulator tab to inspect the rule and category |
| Stale CLI behavior | Remove any shadowing `~/.local/bin/agent-root-runner` binary so `PATH` resolves `/usr/local/bin/agent-root-runner` |
| Daemon offline | Run `systemctl status agent-root-runner` or start it from `agent-root-runner gui --tab system` |

## Development & Uninstall

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

For unprivileged local testing, run a temporary daemon with `--allow-user-arm`:

```bash
agent-root-runner daemon --socket /tmp/arr.sock --audit-log /tmp/arr.log --allow-user-arm
```

To remove the service, desktop entries, completions, and binary (pass `--purge`
to also remove `/var/log/agent-root-runner`):

```bash
sudo agent-root-runner uninstall
sudo agent-root-runner uninstall --purge
```

## License

MIT
