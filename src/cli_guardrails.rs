use clap::Subcommand;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::time::Duration;

use crate::guardrails::{self, GUARDRAIL_CATEGORIES, GuardrailPolicy};
use crate::mcp;
use crate::rpc::{daemon_error_exit, resolve_socket, rpc};

#[derive(Subcommand)]
pub enum GuardrailsCmd {
    #[command(about = "Show all guardrail categories and current session protection status")]
    Status {
        #[arg(long, help = "Output status as JSON")]
        json: bool,
    },
    #[command(about = "Enable Dangerous Mode: skip all guardrails on the active session")]
    DisableAll {
        #[arg(
            long,
            help = "Accept full responsibility for skipping guardrails non-interactively"
        )]
        accept_risk: bool,
        #[arg(long, help = "Bind the update to a specific active ARM session ID")]
        session_id: Option<String>,
        #[arg(long, help = "Bind the update to a specific policy/session revision")]
        generation: Option<u64>,
    },
    #[command(about = "Restore all guardrails on the active session immediately")]
    Reset,
    #[command(about = "Disable specific guardrail categories on the active session")]
    Disable {
        #[arg(
            required = true,
            value_delimiter = ',',
            help = "Guardrail category IDs to disable (comma-separated or space-separated)"
        )]
        categories: Vec<String>,
        #[arg(
            long,
            help = "Accept full responsibility for disabling guardrails non-interactively"
        )]
        accept_risk: bool,
        #[arg(long, help = "Bind the update to a specific active ARM session ID")]
        session_id: Option<String>,
        #[arg(long, help = "Bind the update to a specific policy/session revision")]
        generation: Option<u64>,
    },
    #[command(about = "Re-enable specific guardrail categories on the active session")]
    Enable {
        #[arg(
            required = true,
            value_delimiter = ',',
            help = "Guardrail category IDs to re-enable"
        )]
        categories: Vec<String>,
        #[arg(long, help = "Bind the update to a specific active ARM session ID")]
        session_id: Option<String>,
        #[arg(long, help = "Bind the update to a specific policy/session revision")]
        generation: Option<u64>,
    },
    #[command(about = "Declaratively set the guardrail policy on the active session")]
    Set {
        #[arg(long, help = "Skip all guardrails (Dangerous Mode)")]
        danger_mode: bool,
        #[arg(
            long,
            value_delimiter = ',',
            help = "Exact comma-separated list of disabled category IDs"
        )]
        disabled: Vec<String>,
        #[arg(
            long,
            help = "Accept full responsibility for disabling guardrails non-interactively"
        )]
        accept_risk: bool,
        #[arg(long, help = "Bind the update to a specific active ARM session ID")]
        session_id: Option<String>,
        #[arg(long, help = "Bind the update to a specific policy/session revision")]
        generation: Option<u64>,
    },
    #[command(
        about = "Dry-run check a command against guardrails locally without executing it (exits 0 or 126)"
    )]
    Check {
        #[arg(
            long,
            default_value = "/",
            help = "Working directory for path analysis"
        )]
        workdir: String,
        #[arg(long, help = "Evaluate under Dangerous Mode (all guardrails skipped)")]
        danger_mode: bool,
        #[arg(
            long,
            value_delimiter = ',',
            help = "Comma-separated guardrail categories to treat as disabled"
        )]
        disable_guardrails: Vec<String>,
        #[arg(long, help = "Output evaluation verdict as JSON")]
        json: bool,
        #[arg(last = true, required = true, num_args = 1.., allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

pub fn validate_category_list(categories: &[String]) -> Result<Vec<String>, String> {
    let mut set = BTreeSet::new();
    for item in categories {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            if !GuardrailPolicy::is_valid_category(trimmed) {
                return Err(format!("Unknown guardrail category '{trimmed}'"));
            }
            set.insert(trimmed.to_string());
        }
    }
    Ok(set.into_iter().collect())
}

pub fn policy_risk_scope(policy: &GuardrailPolicy) -> String {
    let mut effective = policy.clone();
    effective.normalize();
    if effective.disable_all {
        return "Dangerous Mode (skip all 13 guardrail categories, environment variable blacklist, child rlimits, and raise command timeout limit to 24h)"
            .to_string();
    }
    let cats: Vec<&str> = effective
        .disabled_categories
        .iter()
        .map(String::as_str)
        .collect();
    let mut scope = format!("Disable categories: {}", cats.join(", "));
    if effective.bypasses_rlimits() {
        scope.push_str("; also disables child resource limits (RLIMIT_*)");
    }
    if effective.bypasses_env_blacklist() {
        scope.push_str("; also disables environment variable blacklist (except PATH/BASH_ENV/ENV)");
    }
    scope
}

pub fn confirm_guardrail_risk(accept_risk: bool, scope: &str) -> Result<(), String> {
    if accept_risk {
        return Ok(());
    }
    if !io::stdin().is_terminal() {
        return Err(
            "Skipping guardrails requires explicit operator confirmation. \
             Pass '--accept-risk' or run interactively."
                .into(),
        );
    }
    eprintln!("Guardrail override requested: {scope}");
    eprintln!(
        "Agents in this session will execute root commands without the bypassed protections."
    );
    eprintln!("You assume full responsibility for all actions performed during this session.");
    eprint!("Type 'YES' to confirm and continue: ");
    let _ = io::stderr().flush();
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|e| format!("Failed to read confirmation: {e}"))?;
    if input.trim() == "YES" {
        Ok(())
    } else {
        Err("Aborted: operator did not confirm.".into())
    }
}

pub fn print_guardrails_status(res: &Value) {
    let armed = res["is_armed"].as_bool().unwrap_or(false);
    let danger = res["danger_mode"].as_bool().unwrap_or(false);
    let partial = res["partial_bypass"].as_bool().unwrap_or(false);
    println!(
        "Session Armed: {}",
        if armed {
            "Yes"
        } else {
            "No (overrides reset when disarmed)"
        }
    );
    if let Some(sid) = res["session_id"].as_str() {
        println!("Session ID:    {sid}");
    }
    let mode_str = if danger {
        "DANGEROUS MODE (all 13 AST categories, env filter, and child rlimits skipped)"
    } else if partial {
        "PARTIAL BYPASS (selected categories disabled)"
    } else {
        "FULL PROTECTION (all 13 guardrail categories enabled)"
    };
    println!("Protection:    {mode_str}");
    println!();
    println!("{:<22} {:<12} TITLE", "CATEGORY", "STATUS");
    println!("{}", "-".repeat(72));
    if let Some(cats) = res["categories"].as_array() {
        for cat in cats {
            let id = cat["id"].as_str().unwrap_or("-");
            let title = cat["title"].as_str().unwrap_or("-");
            let enabled = cat["enabled"].as_bool().unwrap_or(true);
            let status = if enabled { "PROTECTED" } else { "BYPASSED" };
            println!("{id:<22} {status:<12} {title}");
        }
    }
}

pub fn guardrails_cli(path: Option<&Path>, action: Option<GuardrailsCmd>) -> Result<i32, String> {
    let cmd = action.unwrap_or(GuardrailsCmd::Status { json: false });
    match cmd {
        GuardrailsCmd::Check {
            workdir,
            danger_mode,
            disable_guardrails,
            json: json_out,
            command,
        } => check_cli(
            &workdir,
            danger_mode,
            disable_guardrails,
            json_out,
            &command,
        ),
        other => {
            let socket = resolve_socket(path);
            dispatch_daemon_guardrails(&socket, other)
        }
    }
}

fn check_cli(
    workdir: &str,
    danger_mode: bool,
    disable_guardrails: Vec<String>,
    json_out: bool,
    argv: &[String],
) -> Result<i32, String> {
    let mut disabled_categories = BTreeSet::new();
    for item in disable_guardrails {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            if !GuardrailPolicy::is_valid_category(trimmed) {
                return Err(format!("Unknown guardrail category '{trimmed}'"));
            }
            disabled_categories.insert(trimmed.to_string());
        }
    }
    let mut policy = GuardrailPolicy {
        disable_all: danger_mode,
        disabled_categories,
    };
    policy.normalize();

    let raw_cmd = if argv.len() == 1 {
        mcp::strip_leading_sudo(&argv[0]).to_string()
    } else {
        let stripped = mcp::strip_leading_sudo_argv(argv);
        if stripped.is_empty() {
            return Err("unsupported sudo option or missing command".into());
        }
        mcp::shell_join(stripped)
    };
    if raw_cmd.trim().is_empty() {
        return Err("command must not be blank".into());
    }

    let cwd_path = std::fs::canonicalize(workdir).unwrap_or_else(|_| Path::new(workdir).into());
    // Dry-run matches the production root daemon identity even when invoked
    // unprivileged, so root-only path and executable trust checks are surfaced.
    let verdict = guardrails::evaluate_at_with_policy_as_uid(&raw_cmd, &cwd_path, &policy, 0);
    if json_out {
        let payload = json!({
            "allowed": verdict.allowed,
            "rule": verdict.rule,
            "category": verdict.category,
            "reason": verdict.reason,
            "command": raw_cmd,
            "workdir": cwd_path,
            "danger_mode": policy.disable_all,
            "disabled_categories": policy.disabled_categories,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
        );
    } else if verdict.allowed {
        println!("ALLOWED: {}", verdict.reason);
    } else {
        println!(
            "BLOCKED [{}] (category: {}): {}",
            verdict.rule.unwrap_or("RULE_GUARDRAIL"),
            verdict.category.unwrap_or("unknown"),
            verdict.reason
        );
    }
    Ok(if verdict.allowed { 0 } else { 126 })
}

fn dispatch_daemon_guardrails(socket: &Path, cmd: GuardrailsCmd) -> Result<i32, String> {
    match cmd {
        GuardrailsCmd::Status { json: json_out } => {
            let resp = rpc(
                socket,
                "guardrails_status",
                Map::new(),
                Duration::from_secs(10),
            )?;
            if let Some(err) = resp.get("error") {
                let msg = err["message"].as_str().unwrap_or("Unknown daemon error");
                eprintln!("Error: {msg}");
                return Ok(daemon_error_exit(err["code"].as_i64().unwrap_or(-32603)));
            }
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp["result"]).unwrap_or_else(|_| "{}".into())
                );
            } else {
                print_guardrails_status(&resp["result"]);
            }
            Ok(0)
        }
        GuardrailsCmd::DisableAll {
            accept_risk,
            session_id,
            generation,
        } => {
            let (bound_sid, bound_gen) =
                resolve_session_binding(socket, session_id, generation, !accept_risk)?;
            let policy = GuardrailPolicy {
                disable_all: true,
                disabled_categories: BTreeSet::new(),
            };
            confirm_guardrail_risk(accept_risk, &policy_risk_scope(&policy))?;
            let mut p = Map::new();
            p.insert("disable_all".into(), json!(true));
            p.insert("disabled_categories".into(), json!(Vec::<String>::new()));
            p.insert("acknowledge_risk".into(), json!(true));
            insert_expected_binding(&mut p, bound_sid.as_deref(), bound_gen);
            apply_guardrails_rpc(socket, p)
        }
        GuardrailsCmd::Reset => {
            let mut p = Map::new();
            p.insert("disable_all".into(), json!(false));
            p.insert("disabled_categories".into(), json!(Vec::<String>::new()));
            p.insert("acknowledge_risk".into(), json!(false));
            apply_guardrails_rpc(socket, p)
        }
        GuardrailsCmd::Set {
            danger_mode,
            disabled,
            accept_risk,
            session_id,
            generation,
        } => {
            let cleaned = validate_category_list(&disabled)?;
            let mut effective = GuardrailPolicy {
                disable_all: danger_mode,
                disabled_categories: cleaned.iter().cloned().collect(),
            };
            effective.normalize();
            let has_bypass = effective.has_any_bypass();
            let (bound_sid, bound_gen) = resolve_session_binding(
                socket,
                session_id,
                generation,
                has_bypass && !accept_risk,
            )?;
            if has_bypass {
                confirm_guardrail_risk(accept_risk, &policy_risk_scope(&effective))?;
            }
            let mut p = Map::new();
            p.insert("disable_all".into(), json!(danger_mode));
            p.insert("disabled_categories".into(), json!(cleaned));
            p.insert("acknowledge_risk".into(), json!(has_bypass));
            insert_expected_binding(&mut p, bound_sid.as_deref(), bound_gen);
            apply_guardrails_rpc(socket, p)
        }
        GuardrailsCmd::Disable {
            categories,
            accept_risk,
            session_id,
            generation,
        } => {
            let requested = validate_category_list(&categories)?;
            if requested.is_empty() {
                return Err("At least one guardrail category must be specified".into());
            }
            let current = rpc(
                socket,
                "guardrails_status",
                Map::new(),
                Duration::from_secs(10),
            )?;
            if let Some(err) = current.get("error") {
                let msg = err["message"].as_str().unwrap_or("Unknown daemon error");
                eprintln!("Error: {msg}");
                return Ok(daemon_error_exit(err["code"].as_i64().unwrap_or(-32603)));
            }
            if current["result"]["is_armed"].as_bool() != Some(true) {
                eprintln!(
                    "Error: No active ARM session; guardrail overrides are session-scoped. Arm the daemon first."
                );
                return Ok(2);
            }
            let bound_sid =
                session_id.or_else(|| current["result"]["session_id"].as_str().map(str::to_string));
            let bound_gen = generation.or_else(|| current["result"]["generation"].as_u64());
            let was_danger = current["result"]["danger_mode"].as_bool().unwrap_or(false);
            let mut set: BTreeSet<String> = if was_danger {
                GUARDRAIL_CATEGORIES
                    .iter()
                    .map(|c| c.id.to_string())
                    .collect()
            } else {
                current["result"]["disabled_categories"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            for c in requested {
                set.insert(c);
            }
            let mut effective = GuardrailPolicy {
                disable_all: false,
                disabled_categories: set,
            };
            effective.normalize();
            let list: Vec<String> = effective.disabled_categories.iter().cloned().collect();
            confirm_guardrail_risk(accept_risk, &policy_risk_scope(&effective))?;
            let mut p = Map::new();
            p.insert("disable_all".into(), json!(effective.disable_all));
            p.insert("disabled_categories".into(), json!(list));
            p.insert("acknowledge_risk".into(), json!(true));
            insert_expected_binding(&mut p, bound_sid.as_deref(), bound_gen);
            apply_guardrails_rpc(socket, p)
        }
        GuardrailsCmd::Enable {
            categories,
            session_id,
            generation,
        } => {
            let requested = validate_category_list(&categories)?;
            if requested.is_empty() {
                return Err("At least one guardrail category must be specified".into());
            }
            let current = rpc(
                socket,
                "guardrails_status",
                Map::new(),
                Duration::from_secs(10),
            )?;
            if let Some(err) = current.get("error") {
                let msg = err["message"].as_str().unwrap_or("Unknown daemon error");
                eprintln!("Error: {msg}");
                return Ok(daemon_error_exit(err["code"].as_i64().unwrap_or(-32603)));
            }
            if current["result"]["is_armed"].as_bool() != Some(true) {
                eprintln!(
                    "Error: No active ARM session; guardrail overrides are session-scoped. Arm the daemon first."
                );
                return Ok(2);
            }
            let bound_sid =
                session_id.or_else(|| current["result"]["session_id"].as_str().map(str::to_string));
            let bound_gen = generation.or_else(|| current["result"]["generation"].as_u64());
            let was_danger = current["result"]["danger_mode"].as_bool().unwrap_or(false);
            let mut set: BTreeSet<String> = if was_danger {
                GUARDRAIL_CATEGORIES
                    .iter()
                    .map(|c| c.id.to_string())
                    .collect()
            } else {
                current["result"]["disabled_categories"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            for c in requested {
                set.remove(&c);
            }
            let list: Vec<String> = set.into_iter().collect();
            let has_remaining_bypass = !list.is_empty();
            let mut p = Map::new();
            p.insert("disable_all".into(), json!(false));
            p.insert("disabled_categories".into(), json!(list));
            p.insert("acknowledge_risk".into(), json!(has_remaining_bypass));
            insert_expected_binding(&mut p, bound_sid.as_deref(), bound_gen);
            apply_guardrails_rpc(socket, p)
        }
        GuardrailsCmd::Check { .. } => unreachable!(),
    }
}

fn resolve_session_binding(
    socket: &Path,
    session_id: Option<String>,
    generation: Option<u64>,
    fetch_if_missing: bool,
) -> Result<(Option<String>, Option<u64>), String> {
    if !fetch_if_missing || (session_id.is_some() && generation.is_some()) {
        return Ok((session_id, generation));
    }
    let current = rpc(
        socket,
        "guardrails_status",
        Map::new(),
        Duration::from_secs(10),
    )?;
    if let Some(err) = current.get("error") {
        let msg = err["message"].as_str().unwrap_or("Unknown daemon error");
        return Err(msg.to_string());
    }
    if current["result"]["is_armed"].as_bool() != Some(true) {
        return Err(
            "No active ARM session; guardrail overrides are session-scoped. Arm the daemon first."
                .into(),
        );
    }
    let sid = session_id.or_else(|| current["result"]["session_id"].as_str().map(str::to_string));
    let rev = generation.or_else(|| current["result"]["generation"].as_u64());
    Ok((sid, rev))
}

fn insert_expected_binding(
    params: &mut Map<String, Value>,
    session_id: Option<&str>,
    generation: Option<u64>,
) {
    if let Some(sid) = session_id {
        params.insert("expected_session_id".into(), json!(sid));
    }
    if let Some(rev) = generation {
        params.insert("expected_generation".into(), json!(rev));
    }
}

fn apply_guardrails_rpc(socket: &Path, params: Map<String, Value>) -> Result<i32, String> {
    let resp = rpc(socket, "guardrails", params, Duration::from_secs(10))?;
    if let Some(err) = resp.get("error") {
        let msg = err["message"].as_str().unwrap_or("Unknown daemon error");
        eprintln!("Error: {msg}");
        return Ok(daemon_error_exit(err["code"].as_i64().unwrap_or(-32603)));
    }
    print_guardrails_status(&resp["result"]);
    Ok(0)
}
