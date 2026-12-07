mod audit;
mod audit_view;
mod cli_guardrails;
mod daemon;
mod executor;
mod guardrails;
mod gui;
mod installer;
mod mcp;
mod rpc;
mod state;
mod tray;
mod tui;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Map, Value, json};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use cli_guardrails::GuardrailsCmd;
use rpc::{daemon_error_exit, resolve_socket, rpc};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser)]
#[command(
    name = "agent-root-runner",
    version,
    about = "Native privileged command runner with human-in-the-loop arming"
)]
pub(crate) struct Cli {
    #[arg(long, global = true, help = "Override the daemon Unix socket path")]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum ShellType {
    Bash,
    Zsh,
    Fish,
}

#[derive(Subcommand)]
enum Commands {
    #[command(about = "Display daemon status, armed state, and remaining quota/timeout")]
    Status {
        #[arg(long, help = "Output status as JSON")]
        json: bool,
    },
    #[command(about = "Arm the daemon for privileged command execution (requires root)")]
    Arm {
        #[arg(
            long,
            conflicts_with_all = ["forever", "quota"],
            help = "Arming duration in seconds with unlimited commands (default: 900; maximum: 86400)"
        )]
        duration: Option<u64>,
        #[arg(
            long,
            conflicts_with_all = ["duration", "quota"],
            help = "Arm without time or command limits; manual disarm or daemon restart ends the session"
        )]
        forever: bool,
        #[arg(
            long,
            conflicts_with_all = ["duration", "forever"],
            help = "Maximum admitted commands before automatic disarm (unlimited time)"
        )]
        quota: Option<u64>,
        #[arg(
            long,
            help = "Enable Dangerous Mode: skip all guardrails, env filters, and child rlimits for this session"
        )]
        danger_mode: bool,
        #[arg(
            long,
            value_delimiter = ',',
            help = "Comma-separated guardrail categories to disable for this session"
        )]
        disable_guardrails: Vec<String>,
        #[arg(
            long,
            help = "Accept full responsibility when disabling guardrails non-interactively"
        )]
        accept_risk: bool,
        #[arg(
            long,
            conflicts_with = "expect_disarmed",
            help = "Require replacing this exact active ARM session ID"
        )]
        replace_session_id: Option<String>,
        #[arg(
            long,
            conflicts_with = "replace_session_id",
            help = "Require the daemon to be currently disarmed before arming"
        )]
        expect_disarmed: bool,
    },
    #[command(about = "Extend an active arm session's duration or command quota (requires root)")]
    Extend {
        #[arg(
            long,
            conflicts_with = "quota",
            help = "Additional seconds to extend a time-limited arm session"
        )]
        seconds: Option<u64>,
        #[arg(
            long,
            conflicts_with = "seconds",
            help = "Additional command quota to extend a quota-limited arm session"
        )]
        quota: Option<u64>,
    },
    #[command(about = "Disarm the daemon immediately and terminate in-flight commands")]
    Disarm,
    #[command(
        about = "Inspect, dry-run check, or configure session-scoped guardrails and Dangerous Mode"
    )]
    Guardrails {
        #[command(subcommand)]
        action: Option<GuardrailsCmd>,
    },
    #[command(
        visible_alias = "ui",
        about = "Open the native desktop Control Center window"
    )]
    Gui {
        #[arg(long, value_enum, help = "Initial tab to display")]
        tab: Option<gui::GuiTabArg>,
    },
    #[command(about = "Install daemon systemd unit, binary, autostart tray, and shell completions")]
    Install {
        #[arg(
            long,
            conflicts_with = "completions_only",
            help = "Also install shell completions for bash, zsh, and fish to system directories"
        )]
        completions: bool,
        #[arg(
            long,
            conflicts_with = "completions",
            help = "Install only shell completions without reinstalling system files or restarting the daemon"
        )]
        completions_only: bool,
    },
    #[command(about = "Uninstall daemon systemd unit, autostart tray, binary, and optional logs")]
    Uninstall {
        #[arg(long, help = "Purge all audit logs under /var/log/agent-root-runner")]
        purge: bool,
    },
    #[command(about = "Run the privileged daemon process")]
    Daemon {
        #[arg(long, help = "Append-only audit log path")]
        audit_log: Option<PathBuf>,
        #[arg(
            long,
            help = "Development/test-only: allow local users to arm an unprivileged daemon"
        )]
        allow_user_arm: bool,
    },
    #[command(about = "Execute a command as root while the daemon is armed")]
    Exec(ExecArgs),
    #[command(about = "Start Model Context Protocol (MCP) server over stdio for AI agents")]
    Mcp,
    #[command(
        about = "View recent audit log entries from the daemon (interactive TUI by default, or raw/JSON)"
    )]
    Log {
        #[arg(
            long,
            default_value_t = 50,
            help = "Number of recent audit entries to fetch/display"
        )]
        limit: usize,
        #[arg(
            long,
            help = "Output raw plain text logs instead of launching interactive TUI"
        )]
        raw: bool,
        #[arg(long, help = "Output raw JSONL audit records")]
        json: bool,
    },
    #[command(about = "Run or manage the desktop system tray indicator")]
    Tray {
        #[arg(
            long,
            conflicts_with = "status",
            help = "Stop a running tray indicator"
        )]
        stop: bool,
        #[arg(
            long,
            conflicts_with = "stop",
            help = "Show tray indicator running status"
        )]
        status: bool,
        #[arg(long, help = "Output tray status as JSON (with --status)")]
        json: bool,
    },
    #[command(about = "Generate shell completion script for bash, zsh, or fish")]
    Completion {
        #[arg(value_enum, help = "Shell to generate completions for")]
        shell: ShellType,
    },
}

#[derive(Args)]
struct ExecArgs {
    #[arg(
        long,
        default_value_t = 60,
        help = "Execution timeout in seconds (1..3600; up to 86400 in Dangerous Mode)"
    )]
    timeout: u64,
    #[arg(long, default_value = "/", help = "Working directory")]
    workdir: String,
    #[arg(
        long = "env",
        action = clap::ArgAction::Append,
        help = "Additional environment variable KEY=VALUE (repeatable)"
    )]
    env: Vec<String>,
    #[arg(last = true, required = true, num_args = 1.., allow_hyphen_values = true)]
    command: Vec<String>,
}

fn main() -> ExitCode {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    match run() {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(e) => {
            eprintln!("agent-root-runner: {e}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<i32, String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Status { json } => status_cli(cli.socket.as_deref(), json),
        Commands::Arm {
            duration,
            forever,
            quota,
            danger_mode,
            disable_guardrails,
            accept_risk,
            replace_session_id,
            expect_disarmed,
        } => {
            let cleaned = cli_guardrails::validate_category_list(&disable_guardrails)?;
            let mut effective = guardrails::GuardrailPolicy {
                disable_all: danger_mode,
                disabled_categories: cleaned.iter().cloned().collect(),
            };
            effective.normalize();
            let has_bypass = effective.has_any_bypass();
            let ack = if has_bypass {
                cli_guardrails::confirm_guardrail_risk(
                    accept_risk,
                    &cli_guardrails::policy_risk_scope(&effective),
                )?;
                true
            } else {
                false
            };

            let mut p = Map::new();
            p.insert("forever".into(), json!(forever));
            if let Some(q) = quota {
                p.insert("quota".into(), json!(q));
            } else if !forever {
                p.insert("duration_seconds".into(), json!(duration.unwrap_or(900)));
            }
            if has_bypass {
                p.insert("danger_mode".into(), json!(danger_mode));
                p.insert("disabled_categories".into(), json!(cleaned));
                p.insert("acknowledge_risk".into(), json!(ack));
            }
            if expect_disarmed {
                p.insert("expected_session_id".into(), Value::Null);
            } else if let Some(sid) = replace_session_id {
                p.insert("expected_session_id".into(), json!(sid));
            }
            let res = management(cli.socket.as_deref(), "arm", p)?;
            if res == 0 {
                tray::ensure_tray_running();
            }
            Ok(res)
        }
        Commands::Disarm => management(cli.socket.as_deref(), "disarm", Map::new()),
        Commands::Extend { seconds, quota } => extend_cli(cli.socket.as_deref(), seconds, quota),
        Commands::Guardrails { action } => {
            cli_guardrails::guardrails_cli(cli.socket.as_deref(), action)
        }
        Commands::Gui { tab } => gui::run_gui(cli.socket.as_deref(), tab),
        Commands::Install {
            completions,
            completions_only,
        } => {
            if completions_only {
                installer::install_completions_only()
            } else {
                installer::install(completions)
            }
        }
        Commands::Uninstall { purge } => installer::uninstall(purge),
        Commands::Completion { shell } => {
            installer::print_completions(shell);
            Ok(0)
        }
        Commands::Daemon {
            audit_log,
            allow_user_arm,
        } => daemon::run_daemon(
            rpc::resolve_daemon_socket(cli.socket.as_deref()),
            audit_log.as_deref(),
            allow_user_arm,
        ),
        Commands::Exec(args) => exec_cli(cli.socket.as_deref(), args),
        Commands::Mcp => mcp::mcp(cli.socket.as_deref()),
        Commands::Log { limit, raw, json } => log_cli(cli.socket.as_deref(), limit, raw, json),
        Commands::Tray { stop, status, json } => {
            if stop {
                tray::stop_tray()
            } else if status {
                tray::print_tray_status(json)
            } else {
                tray::run_tray(cli.socket.as_deref())
            }
        }
    }
}

fn status_cli(path: Option<&Path>, json_output: bool) -> Result<i32, String> {
    if json_output {
        let socket = resolve_socket(path);
        let resp = rpc(&socket, "status", Map::new(), Duration::from_secs(10))?;
        if let Some(err) = resp.get("error") {
            let msg = err["message"].as_str().unwrap_or("Unknown daemon error");
            eprintln!("Error: {msg}");
            return Ok(daemon_error_exit(err["code"].as_i64().unwrap_or(-32603)));
        }
        let result = resp.get("result").cloned().unwrap_or_else(|| json!({}));
        println!(
            "{}",
            serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".into())
        );
        return Ok(0);
    }
    management(path, "status", Map::new())
}

fn log_cli(path: Option<&Path>, limit: usize, raw: bool, json_output: bool) -> Result<i32, String> {
    let socket = resolve_socket(path);
    if !raw && !json_output && std::io::stdout().is_terminal() {
        return tui::run_log_viewer(&socket, limit.max(100));
    }
    let mut params = Map::new();
    params.insert("limit".into(), json!(limit));
    let resp = rpc(&socket, "logs", params, Duration::from_secs(10))?;
    if let Some(err) = resp.get("error") {
        let msg = err["message"].as_str().unwrap_or("Unknown daemon error");
        eprintln!("Error: {msg}");
        return Ok(daemon_error_exit(err["code"].as_i64().unwrap_or(-32603)));
    }
    let lines = resp["result"]["lines"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
        .unwrap_or_default();
    if json_output {
        for line in lines {
            println!("{line}");
        }
        return Ok(0);
    }
    if lines.is_empty() {
        println!("No audit records found.");
        return Ok(0);
    }
    for line in lines {
        println!("{}", audit_view::format_raw_line(line));
    }
    Ok(0)
}

fn extend_cli(
    path: Option<&Path>,
    seconds: Option<u64>,
    quota: Option<u64>,
) -> Result<i32, String> {
    let socket = resolve_socket(path);
    let mut params = Map::new();
    if let Some(s) = seconds {
        params.insert("seconds".into(), json!(s));
    }
    if let Some(q) = quota {
        params.insert("quota".into(), json!(q));
    }
    let resp = rpc(&socket, "extend", params, Duration::from_secs(10))?;
    if let Some(err) = resp.get("error") {
        let msg = err["message"].as_str().unwrap_or("Unknown daemon error");
        eprintln!(
            "Error: {msg}{}",
            if err["code"] == -32003 {
                " (run with sudo)"
            } else {
                ""
            }
        );
        return Ok(daemon_error_exit(err["code"].as_i64().unwrap_or(-32603)));
    }
    let result = &resp["result"];
    println!("Session extended successfully.");
    if let Some(d) = result["duration_seconds"].as_u64() {
        println!("  Duration: {d}s");
    }
    if let Some(rem) = result["remaining_seconds"].as_f64() {
        println!("  Remaining: {rem:.1}s");
    }
    if let Some(q) = result["quota_remaining"].as_u64() {
        println!("  Quota remaining: {q}");
    }
    Ok(0)
}

fn management(
    path: Option<&Path>,
    method: &str,
    params: Map<String, Value>,
) -> Result<i32, String> {
    let socket = resolve_socket(path);
    let resp = rpc(&socket, method, params, Duration::from_secs(10))?;
    if let Some(err) = resp.get("error") {
        let msg = err["message"].as_str().unwrap_or("Unknown daemon error");
        eprintln!(
            "Error: {msg}{}",
            if err["code"] == -32003 {
                " (run with sudo)"
            } else {
                ""
            }
        );
        return Ok(daemon_error_exit(err["code"].as_i64().unwrap_or(-32603)));
    }
    let result = resp.get("result").cloned().unwrap_or_else(|| json!({}));
    match method {
        "status" => {
            println!("State: {}", result["state"].as_str().unwrap_or("UNKNOWN"));
            println!(
                "Armed: {}",
                py_bool(result["is_armed"].as_bool().unwrap_or(false))
            );
            for (label, key) in [
                ("Session", "session_id"),
                ("Armed at", "armed_at"),
                ("Expires at", "expires_at"),
                ("Remaining", "remaining_seconds"),
                ("Timeout", "timeout_seconds"),
                ("Duration", "duration_seconds"),
                ("Forever", "forever"),
                ("Quota limit", "quota_limit"),
                ("Quota remaining", "quota_remaining"),
                ("Commands executed", "commands_executed"),
                ("Lifetime commands", "lifetime_commands"),
                ("Socket", "socket_path"),
                ("Daemon PID", "daemon_pid"),
            ] {
                if !result[key].is_null() {
                    let val = if key == "forever" {
                        py_bool(result[key].as_bool().unwrap_or(false)).to_string()
                    } else {
                        format_value(&result[key])
                    };
                    println!("{label}: {val}");
                }
            }
            if result["is_armed"].as_bool() == Some(true)
                && let Some(status_sid) = result["session_id"].as_str()
                && let Ok(gr) = rpc(
                    &socket,
                    "guardrails_status",
                    Map::new(),
                    Duration::from_secs(5),
                )
                && let Some(gr_res) = gr.get("result")
                && gr_res["is_armed"].as_bool() == Some(true)
                && gr_res["session_id"].as_str() == Some(status_sid)
            {
                if gr_res["danger_mode"].as_bool() == Some(true) {
                    println!("Guardrails: Dangerous Mode (all guardrails skipped)");
                } else if gr_res["partial_bypass"].as_bool() == Some(true) {
                    let count = gr_res["disabled_categories"]
                        .as_array()
                        .map(Vec::len)
                        .unwrap_or(0);
                    println!("Guardrails: Partial Bypass ({count} disabled)");
                } else {
                    println!("Guardrails: Full Protection");
                }
            }
            if result["state"] == "DISARMED" {
                println!("Daemon is disarmed. Run 'agent-root-runner arm' to enable.");
            } else if result["forever"].as_bool() == Some(true) {
                println!(
                    "ARM has no time limit; disarm manually, exhaust quota, or restart the daemon."
                );
            }
        }
        "arm" => {
            println!(
                "Armed: {}",
                py_bool(result["is_armed"].as_bool().unwrap_or(false))
            );
            if let Some(x) = result["expires_at"].as_str() {
                println!("Expires at: {x}");
            } else if result["forever"].as_bool() == Some(true) {
                println!("Expires: Never (manual disarm, quota exhaustion, or daemon restart)");
            }
            if let Some(q) = result["quota"].as_u64() {
                println!("Quota: {q} commands");
            }
        }
        "disarm" => println!("Disarmed."),
        _ => (),
    };
    Ok(0)
}

fn py_bool(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

fn format_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        _ => v.to_string(),
    }
}

fn exec_cli(path: Option<&Path>, args: ExecArgs) -> Result<i32, String> {
    if !(1..=86_400).contains(&args.timeout) {
        return Err("--timeout must be in range 1..86400".into());
    }
    let command_args = mcp::strip_leading_sudo_argv(&args.command);
    if command_args.is_empty() {
        eprintln!("Error: unsupported sudo option or missing command");
        return Ok(2);
    }
    let command = mcp::shell_join(command_args);
    let mut env = Map::new();
    for item in args.env {
        if let Some((k, v)) = item.split_once('=') {
            env.insert(k.into(), json!(v));
        } else {
            return Err(format!("--env must be KEY=VALUE: {item}"));
        }
    }
    let mut p = Map::new();
    p.insert("command".into(), json!(command));
    p.insert("timeout_seconds".into(), json!(args.timeout));
    p.insert("workdir".into(), json!(args.workdir));
    p.insert("env".into(), Value::Object(env));
    let response = rpc(
        &resolve_socket(path),
        "exec",
        p,
        Duration::from_secs(args.timeout + 10),
    )?;
    if let Some(err) = response.get("error") {
        eprintln!(
            "agent-root-runner exec: {}",
            err["message"].as_str().unwrap_or("daemon error")
        );
        return Ok(daemon_error_exit(err["code"].as_i64().unwrap_or(-32603)));
    }
    let res = &response["result"];
    let out = res["stdout"].as_str().unwrap_or("");
    let err = res["stderr"].as_str().unwrap_or("");
    if !out.is_empty() {
        print!("{out}");
        if !out.ends_with('\n') {
            println!();
        }
    }
    if !err.is_empty() {
        eprint!("{err}");
        if !err.ends_with('\n') {
            eprintln!();
        }
    }
    Ok(res["exit_code"]
        .as_i64()
        .filter(|n| (0..=255).contains(n))
        .unwrap_or(128) as i32)
}
