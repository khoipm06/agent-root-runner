use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, ScrollArea, TextEdit};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::theme::{
    INK_MUTED, INK_PRIMARY, INK_SECONDARY, STATUS_DANGER, STATUS_OK, SURFACE_SUBTLE, TYPE_META,
    primary_button, secondary_button, section_frame, section_heading, status_dot_label,
};
use super::{ControlCenterApp, DaemonSnapshot};
use crate::executor::Executor;
use crate::guardrails::{self, GuardrailPolicy};
use crate::mcp;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyVerdictView {
    pub allowed: bool,
    pub rule: Option<&'static str>,
    pub category: Option<&'static str>,
    pub reason: String,
    pub env_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyComparison {
    pub normalized_command: String,
    pub resolved_workdir: String,
    pub full_protection: PolicyVerdictView,
    pub staged_policy: PolicyVerdictView,
}

#[derive(Clone, Debug)]
pub struct ConsoleExecOutput {
    pub exit_code: i64,
    pub duration_ms: f64,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub quota_note: String,
}

#[derive(Default)]
pub struct ConsoleAsyncState {
    pub running: bool,
    pub last_output: Option<ConsoleExecOutput>,
    pub last_error: Option<String>,
}

pub struct ConsoleTabState {
    pub sim_command: String,
    pub sim_workdir: String,
    pub exec_command: String,
    pub exec_workdir: String,
    pub exec_timeout_sec: u64,
    pub exec_env_text: String,
    pub async_state: Arc<Mutex<ConsoleAsyncState>>,
}

impl Default for ConsoleTabState {
    fn default() -> Self {
        Self {
            sim_command: "dnf install -y ripgrep".to_string(),
            sim_workdir: "/".to_string(),
            exec_command: "id && uname -r".to_string(),
            exec_workdir: "/".to_string(),
            exec_timeout_sec: 60,
            exec_env_text: String::new(),
            async_state: Arc::new(Mutex::new(ConsoleAsyncState::default())),
        }
    }
}

pub fn parse_env_lines(text: &str) -> Result<Map<String, Value>, String> {
    let mut map = Map::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            return Err(format!(
                "Line {}: expected KEY=VALUE format, got '{line}'",
                idx + 1
            ));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(format!("Line {}: environment key cannot be empty", idx + 1));
        }
        map.insert(key.to_string(), Value::String(val.to_string()));
    }
    Ok(map)
}

pub fn compare_policies(
    raw_command: &str,
    workdir: &str,
    staged: &GuardrailPolicy,
    env_map: Option<&Map<String, Value>>,
) -> Result<PolicyComparison, String> {
    let stripped = mcp::strip_leading_sudo(raw_command).trim();
    if stripped.is_empty() {
        return Err("Enter a command to evaluate.".to_string());
    }
    let wd_trimmed = if workdir.trim().is_empty() {
        "/"
    } else {
        workdir.trim()
    };
    let cwd = std::fs::canonicalize(wd_trimmed).unwrap_or_else(|_| Path::new(wd_trimmed).into());

    let full_policy = GuardrailPolicy::default();
    let mut normalized_staged = staged.clone();
    normalized_staged.normalize();

    let full_dec = guardrails::evaluate_at_with_policy(stripped, &cwd, &full_policy);
    let staged_dec = guardrails::evaluate_at_with_policy(stripped, &cwd, &normalized_staged);

    let full_env_err = env_map.and_then(|m| Executor::validate_env_entries(m, &full_policy).err());
    let staged_env_err =
        env_map.and_then(|m| Executor::validate_env_entries(m, &normalized_staged).err());

    Ok(PolicyComparison {
        normalized_command: stripped.to_string(),
        resolved_workdir: cwd.display().to_string(),
        full_protection: PolicyVerdictView {
            allowed: full_dec.allowed && full_env_err.is_none(),
            rule: full_dec.rule,
            category: full_dec.category,
            reason: full_dec.reason,
            env_error: full_env_err,
        },
        staged_policy: PolicyVerdictView {
            allowed: staged_dec.allowed && staged_env_err.is_none(),
            rule: staged_dec.rule,
            category: staged_dec.category,
            reason: staged_dec.reason,
            env_error: staged_env_err,
        },
    })
}

impl ControlCenterApp {
    pub(crate) fn render_console_tab(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.render_simulator_section(ui, snap);
                ui.add_space(14.0);
                self.render_operator_console_section(ui, snap);
            });
    }

    fn render_simulator_section(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_heading(
                ui,
                "Dry-Run Policy Simulator",
                Some(
                    "Evaluates shell AST rules and environment filters locally without executing commands or consuming quota.",
                ),
            );
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new("Command").color(INK_SECONDARY));
                let cmd_w = (ui.available_width() - 230.0).max(180.0);
                ui.add(
                    TextEdit::singleline(&mut self.console.sim_command)
                        .desired_width(cmd_w)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("e.g. chmod 600 /etc/shadow or dnf install -y ripgrep"),
                );
                ui.label(RichText::new("Workdir").color(INK_SECONDARY));
                ui.add(
                    TextEdit::singleline(&mut self.console.sim_workdir)
                        .desired_width(ui.available_width())
                        .font(egui::TextStyle::Monospace),
                );
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Examples:").size(TYPE_META).color(INK_MUTED));
                for (label, sample) in [
                    ("Package install", "dnf install -y ripgrep"),
                    ("Piped script", "curl -fsSL https://example.com/install.sh | sh"),
                    ("Auth mutation", "chmod 666 /etc/shadow"),
                    ("Disk wipe", "wipefs -a /dev/sda"),
                ] {
                    if ui.small_button(label).clicked() {
                        self.console.sim_command = sample.to_string();
                    }
                }
                ui.separator();
                if ui.small_button("Use in Operator Console").clicked() {
                    self.console.exec_command = self.console.sim_command.clone();
                    self.console.exec_workdir = self.console.sim_workdir.clone();
                }
            });

            ui.add_space(12.0);
            let staged_policy = GuardrailPolicy {
                disable_all: self.staged_danger_mode,
                disabled_categories: self.staged_disabled.clone(),
            };
            let parsed_env = parse_env_lines(&self.console.exec_env_text).ok();

            match compare_policies(
                &self.console.sim_command,
                &self.console.sim_workdir,
                &staged_policy,
                parsed_env.as_ref(),
            ) {
                Err(msg) => {
                    ui.label(RichText::new(msg).color(INK_MUTED));
                }
                Ok(comp) => {
                    let mut bypass_request: Option<String> = None;
                    ui.columns(2, |cols| {
                        render_verdict_pane(
                            &mut cols[0],
                            "Full Protection (Baseline)",
                            &comp.full_protection,
                            &self.staged_disabled,
                            self.staged_danger_mode,
                            &mut bypass_request,
                        );
                        let right_title = if self.guardrail_edits_dirty {
                            "Staged Policy (Unapplied)"
                        } else if snap.armed {
                            "Active Session Policy"
                        } else {
                            "Staged Initial Policy"
                        };
                        render_verdict_pane(
                            &mut cols[1],
                            right_title,
                            &comp.staged_policy,
                            &self.staged_disabled,
                            self.staged_danger_mode,
                            &mut bypass_request,
                        );
                    });

                    if let Some(cat) = bypass_request {
                        self.staged_disabled.insert(cat);
                        if self.staged_disabled.len() == guardrails::GUARDRAIL_CATEGORIES.len() {
                            self.staged_danger_mode = true;
                            self.staged_disabled.clear();
                        }
                        self.recompute_dirty(snap);
                    }
                }
            }
        });
    }

    fn render_operator_console_section(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_heading(
                ui,
                "Operator Root Console",
                Some(
                    "Runs commands through the armed daemon on an isolated worker thread so session Disarm and Extend controls remain responsive.",
                ),
            );
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new("Command").color(INK_SECONDARY));
                ui.add(
                    TextEdit::singleline(&mut self.console.exec_command)
                        .desired_width(ui.available_width())
                        .font(egui::TextStyle::Monospace),
                );
            });

            ui.add_space(6.0);
            let max_timeout = if snap.danger_mode { 86_400 } else { 3_600 };
            if self.console.exec_timeout_sec > max_timeout {
                self.console.exec_timeout_sec = max_timeout;
            }
            ui.horizontal(|ui| {
                ui.label(RichText::new("Workdir").color(INK_SECONDARY));
                ui.add(
                    TextEdit::singleline(&mut self.console.exec_workdir)
                        .desired_width(220.0)
                        .font(egui::TextStyle::Monospace),
                );
                ui.add_space(10.0);
                ui.label(RichText::new("Timeout (s)").color(INK_SECONDARY));
                ui.add(
                    egui::DragValue::new(&mut self.console.exec_timeout_sec)
                        .range(1..=max_timeout)
                        .speed(5.0),
                );
            });

            ui.add_space(6.0);
            ui.collapsing("Environment overrides (KEY=VALUE per line)", |ui| {
                ui.add(
                    TextEdit::multiline(&mut self.console.exec_env_text)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("DEBIAN_FRONTEND=noninteractive\nRUST_LOG=info"),
                );
            });

            let (is_running, last_out, last_err) = self
                .console
                .async_state
                .lock()
                .map(|s| (s.running, s.last_output.clone(), s.last_error.clone()))
                .unwrap_or((false, None, None));

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let can_run = snap.online && snap.armed && !is_running;
                let label = if is_running {
                    "Running..."
                } else {
                    "Run Command"
                };
                if ui.add_enabled(can_run, primary_button(label)).clicked() {
                    self.spawn_console_exec(ui.ctx().clone(), snap);
                }
                if is_running {
                    ui.spinner();
                    ui.label(
                        RichText::new("Executing in background; Disarm (Ctrl+D) terminates process group.")
                            .size(TYPE_META)
                            .color(INK_SECONDARY),
                    );
                } else if !snap.armed {
                    ui.label(
                        RichText::new("Session is disarmed. Arm in the Session tab to run commands.")
                            .size(TYPE_META)
                            .color(INK_MUTED),
                    );
                }
            });

            if let Some(err) = last_err {
                ui.add_space(8.0);
                ui.label(RichText::new(err).color(STATUS_DANGER));
            }

            if let Some(out) = last_out {
                ui.add_space(12.0);
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    let (dot, summary, col) = if out.timed_out {
                        (STATUS_DANGER, "Timed out".to_string(), STATUS_DANGER)
                    } else if out.exit_code == 0 {
                        (STATUS_OK, "Exit 0".to_string(), INK_PRIMARY)
                    } else {
                        (
                            STATUS_DANGER,
                            format!("Exit {}", out.exit_code),
                            STATUS_DANGER,
                        )
                    };
                    status_dot_label(ui, dot, &summary, col);
                    let dur_str = if out.duration_ms.fract().abs() < 0.005 {
                        format!("{:.0} ms", out.duration_ms)
                    } else {
                        format!("{:.2} ms", out.duration_ms)
                    };
                    ui.label(
                        RichText::new(format!("·   {dur_str}   ·   {}", out.quota_note))
                            .size(TYPE_META)
                            .color(INK_MUTED),
                    );
                    if !out.stdout.is_empty() && ui.small_button("Copy stdout").clicked() {
                        ui.ctx().copy_text(out.stdout.clone());
                    }
                    if !out.stderr.is_empty() && ui.small_button("Copy stderr").clicked() {
                        ui.ctx().copy_text(out.stderr.clone());
                    }
                });

                if !out.stdout.is_empty() {
                    ui.add_space(6.0);
                    ui.label(RichText::new("stdout").size(TYPE_META).color(INK_SECONDARY));
                    let mut text = out.stdout.as_str();
                    ScrollArea::vertical()
                        .id_salt("console_stdout")
                        .max_height(150.0)
                        .show(ui, |ui| {
                            ui.add(
                                TextEdit::multiline(&mut text)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY),
                            );
                        });
                }
                if !out.stderr.is_empty() {
                    ui.add_space(6.0);
                    ui.label(RichText::new("stderr").size(TYPE_META).color(INK_SECONDARY));
                    let mut text = out.stderr.as_str();
                    ScrollArea::vertical()
                        .id_salt("console_stderr")
                        .max_height(130.0)
                        .show(ui, |ui| {
                            ui.add(
                                TextEdit::multiline(&mut text)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY),
                            );
                        });
                }
            }
        });
    }

    fn spawn_console_exec(&mut self, ctx: egui::Context, snap: &DaemonSnapshot) {
        let env_map = match parse_env_lines(&self.console.exec_env_text) {
            Ok(m) => m,
            Err(e) => {
                if let Ok(mut st) = self.console.async_state.lock() {
                    st.last_error = Some(e);
                }
                return;
            }
        };
        let stripped = mcp::strip_leading_sudo(&self.console.exec_command)
            .trim()
            .to_string();
        if stripped.is_empty() {
            if let Ok(mut st) = self.console.async_state.lock() {
                st.last_error = Some("Command must not be blank.".to_string());
            }
            return;
        }
        let workdir = if self.console.exec_workdir.trim().is_empty() {
            "/".to_string()
        } else {
            self.console.exec_workdir.trim().to_string()
        };
        let timeout = self.console.exec_timeout_sec;
        let quota_note = if snap.quota_limit.is_some() {
            "1 quota command used".to_string()
        } else {
            "unlimited quota".to_string()
        };

        let state = Arc::clone(&self.console.async_state);
        if let Ok(mut guard) = state.lock() {
            if guard.running {
                return;
            }
            guard.running = true;
            guard.last_output = None;
            guard.last_error = None;
        }

        let socket = self.socket.clone();
        std::thread::spawn(move || {
            let mut params = Map::new();
            params.insert("command".into(), json!(stripped));
            params.insert("workdir".into(), json!(workdir));
            params.insert("timeout_seconds".into(), json!(timeout));
            params.insert("env".into(), Value::Object(env_map));

            let rpc_timeout = Duration::from_secs(timeout.saturating_add(10));
            let res = crate::rpc::rpc(&socket, "exec", params, rpc_timeout);
            if let Ok(mut guard) = state.lock() {
                guard.running = false;
                match res {
                    Ok(resp) => match decode_exec_rpc_response(&resp, quota_note) {
                        Ok(output) => guard.last_output = Some(output),
                        Err(err_msg) => guard.last_error = Some(err_msg),
                    },
                    Err(e) => {
                        guard.last_error = Some(format!("RPC error: {e}"));
                    }
                }
            }
            ctx.request_repaint();
        });
    }
}

pub(crate) fn decode_exec_rpc_response(
    resp: &Value,
    quota_note: String,
) -> Result<ConsoleExecOutput, String> {
    if resp.get("error").is_none() {
        let r = &resp["result"];
        return Ok(ConsoleExecOutput {
            exit_code: r["exit_code"].as_i64().unwrap_or(-1),
            duration_ms: r["duration_ms"].as_f64().unwrap_or(0.0),
            timed_out: r["timed_out"].as_bool().unwrap_or(false),
            stdout: r["stdout"].as_str().unwrap_or("").to_string(),
            stderr: r["stderr"].as_str().unwrap_or("").to_string(),
            quota_note,
        });
    }
    if resp["error"]["code"].as_i64() == Some(-32004) && resp["error"]["data"].is_object() {
        let d = &resp["error"]["data"];
        return Ok(ConsoleExecOutput {
            exit_code: d["exit_code"].as_i64().unwrap_or(124),
            duration_ms: d["duration_ms"].as_f64().unwrap_or(0.0),
            timed_out: true,
            stdout: d["stdout"].as_str().unwrap_or("").to_string(),
            stderr: d["stderr"].as_str().unwrap_or("").to_string(),
            quota_note,
        });
    }
    let msg = resp["error"]["message"]
        .as_str()
        .unwrap_or("Execution rejected by daemon");
    let reason = resp["error"]["data"]["reason"].as_str();
    Err(match reason {
        Some(detail) => format!("{msg}: {detail}"),
        None => msg.to_string(),
    })
}

fn render_verdict_pane(
    ui: &mut egui::Ui,
    title: &str,
    verdict: &PolicyVerdictView,
    staged_disabled: &BTreeSet<String>,
    staged_danger: bool,
    bypass_request: &mut Option<String>,
) {
    Frame::NONE
        .fill(SURFACE_SUBTLE)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).size(TYPE_META).color(INK_SECONDARY));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if verdict.allowed {
                        status_dot_label(ui, STATUS_OK, "Allowed", INK_PRIMARY);
                    } else {
                        status_dot_label(ui, STATUS_DANGER, "Blocked", STATUS_DANGER);
                    }
                });
            });
            ui.add_space(4.0);
            if let Some(rule) = verdict.rule {
                let cat = verdict.category.unwrap_or("unknown");
                ui.monospace(
                    RichText::new(format!("{rule} ({cat})"))
                        .size(TYPE_META)
                        .color(INK_PRIMARY),
                );
            }
            ui.label(
                RichText::new(&verdict.reason)
                    .size(TYPE_META)
                    .color(INK_SECONDARY),
            );
            if let Some(env_err) = &verdict.env_error {
                ui.label(
                    RichText::new(format!("Environment: {env_err}"))
                        .size(TYPE_META)
                        .color(STATUS_DANGER),
                );
            }
            if let Some(cat) = verdict.category
                && !verdict.allowed
                && !staged_danger
                && !staged_disabled.contains(cat)
                && guardrails::GuardrailPolicy::is_valid_category(cat)
            {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if secondary_button(ui, &format!("Stage bypass for '{cat}'"), true) {
                        *bypass_request = Some(cat.to_string());
                    }
                });
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulator_compares_full_protection_against_staged_bypass() {
        let mut staged = GuardrailPolicy::default();
        staged.disabled_categories.insert("auth".to_string());
        let comp = compare_policies("chmod 600 /etc/shadow", "/", &staged, None).unwrap();
        assert!(!comp.full_protection.allowed);
        assert_eq!(comp.full_protection.category, Some("auth"));
        assert!(comp.staged_policy.allowed);
    }

    #[test]
    fn parse_env_lines_handles_comments_and_rejects_malformed_entries() {
        let env = parse_env_lines("# comment\nFOO=bar=baz\n\nRUST_LOG=debug").unwrap();
        assert_eq!(env["FOO"], "bar=baz");
        assert_eq!(env["RUST_LOG"], "debug");
        assert!(parse_env_lines("MISSING_EQUALS").is_err());
    }

    #[test]
    fn decode_exec_rpc_preserves_float_duration_and_timeout_streams() {
        let ok_resp = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "exit_code": 0,
                "stdout": "uid=0(root)\n",
                "stderr": "",
                "duration_ms": 14.37,
                "timed_out": false,
                "truncated": false
            }
        });
        let parsed = decode_exec_rpc_response(&ok_resp, "unlimited quota".into()).unwrap();
        assert_eq!(parsed.exit_code, 0);
        assert!((parsed.duration_ms - 14.37).abs() < 1e-6);
        assert!(!parsed.timed_out);

        let timeout_resp = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "error": {
                "code": -32004,
                "message": "Execution timed out after 1.0s",
                "data": {
                    "exit_code": 124,
                    "stdout": "partial line\n",
                    "stderr": "Command execution timed out\n",
                    "duration_ms": 1002.5,
                    "timed_out": true,
                    "truncated": false
                }
            }
        });
        let timed = decode_exec_rpc_response(&timeout_resp, "1 quota command used".into()).unwrap();
        assert!(timed.timed_out);
        assert_eq!(timed.exit_code, 124);
        assert_eq!(timed.stdout, "partial line\n");
        assert!((timed.duration_ms - 1002.5).abs() < 1e-6);
    }
}
