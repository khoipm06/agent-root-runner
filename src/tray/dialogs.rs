use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::Map;

use super::{spawn_reaped, spawn_user_unit};
use crate::installer::resolve_executable_path;

fn spawn_pkexec_subcmd(socket: &Path, subcmd: &str, extra_args: &[&str]) {
    // Pin the running executable's absolute path (pkexec uses root's secure PATH)
    // and disable pkexec's tty fallback since tray actions have no controlling terminal.
    let exe = resolve_executable_path();
    let sock = socket.to_path_buf();
    let subcmd_owned = subcmd.to_string();
    let args_owned: Vec<String> = extra_args.iter().map(|s| (*s).to_string()).collect();
    std::thread::spawn(move || {
        let mut cmd = Command::new("pkexec");
        cmd.arg("--disable-internal-agent")
            .arg(exe)
            .arg("--socket")
            .arg(&sock)
            .arg(&subcmd_owned)
            .args(&args_owned)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        match cmd.output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                // Exit code 126 is standard Polkit user dismissal.
                if out.status.code() == Some(126) {
                    return;
                }
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let detail = if !stderr.is_empty() {
                    stderr
                } else if !stdout.is_empty() {
                    stdout
                } else {
                    format!(
                        "Command '{subcmd_owned}' failed with exit status {:?}.",
                        out.status.code()
                    )
                };
                send_desktop_notification(
                    &format!("Agent Root Runner: {subcmd_owned} failed"),
                    &detail,
                    "critical",
                );
            }
            Err(e) => {
                send_desktop_notification(
                    &format!("Agent Root Runner: {subcmd_owned} failed"),
                    &format!("Failed to launch pkexec: {e}"),
                    "critical",
                );
            }
        }
    });
}

pub(crate) fn parse_custom_duration_minutes(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "0" {
        return Ok(0);
    }
    match trimmed.parse::<u64>() {
        Ok(mins) if mins > 0 && mins <= 1440 => Ok(mins.saturating_mul(60)),
        Ok(_) => {
            Err("Duration must be between 1 and 1440 minutes (or 0 / empty for unlimited).".into())
        }
        Err(_) => Err(format!(
            "Invalid duration '{trimmed}'. Enter a whole number of minutes (or 0 / empty for unlimited)."
        )),
    }
}

fn show_validation_error(title: &str, message: &str) {
    if Path::new("/usr/bin/kdialog").exists() {
        let _ = Command::new("kdialog")
            .args(["--title", title, "--error", message])
            .status();
    } else if Path::new("/usr/bin/zenity").exists() {
        let _ = Command::new("zenity")
            .args([
                "--error",
                &format!("--title={title}"),
                &format!("--text={message}"),
            ])
            .status();
    } else {
        send_desktop_notification(title, message, "critical");
    }
}

pub(super) fn spawn_extend(socket: &Path, extra_args: &[&str]) {
    spawn_pkexec_subcmd(socket, "extend", extra_args);
}

pub(super) fn prompt_custom_arm(socket: PathBuf) {
    std::thread::spawn(move || {
        if let Some((duration, quota)) = show_custom_arm_dialog("Agent Root Runner - Custom ARM") {
            let mut args = Vec::new();
            if let Some(d) = duration {
                if d == 0 {
                    args.push("--forever".to_string());
                } else {
                    args.push("--duration".to_string());
                    args.push(d.to_string());
                }
            } else if let Some(q) = quota {
                args.push("--quota".to_string());
                args.push(q.to_string());
            } else {
                return;
            }
            let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            spawn_arm(&socket, &args_ref);
        }
    });
}

pub(super) fn prompt_custom_extend(socket: PathBuf, is_duration: bool) {
    std::thread::spawn(move || {
        let title = if is_duration {
            "Agent Root Runner - Extend Time"
        } else {
            "Agent Root Runner - Extend Quota"
        };
        let prompt = if is_duration {
            "Additional minutes to add:"
        } else {
            "Additional command quota to add:"
        };
        let default_val = if is_duration { "10" } else { "5" };
        if let Some(val) = prompt_positive_number(title, prompt, default_val) {
            if is_duration {
                let secs = val.saturating_mul(60).to_string();
                spawn_extend(&socket, &["--seconds", &secs]);
            } else {
                let q = val.to_string();
                spawn_extend(&socket, &["--quota", &q]);
            }
        }
    });
}

fn prompt_positive_number(title: &str, prompt: &str, default_val: &str) -> Option<u64> {
    let raw = if Path::new("/usr/bin/kdialog").exists() {
        let out = Command::new("kdialog")
            .args(["--title", title, "--inputbox", prompt, default_val])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    } else if Path::new("/usr/bin/zenity").exists() {
        let out = Command::new("zenity")
            .args([
                "--entry",
                &format!("--title={title}"),
                &format!("--text={prompt}"),
                &format!("--entry-text={default_val}"),
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    } else {
        send_desktop_notification(
            title,
            "Please use 'sudo agent-root-runner extend' in terminal.",
            "normal",
        );
        return None;
    };
    raw.parse::<u64>().ok().filter(|&v| v > 0)
}

pub(super) fn show_custom_arm_dialog(title: &str) -> Option<(Option<u64>, Option<u64>)> {
    if Path::new("/usr/bin/kdialog").exists() {
        let type_out = Command::new("kdialog")
            .args([
                "--title",
                title,
                "--radiolist",
                "Select limit type (mutually exclusive):",
                "time",
                "Duration (Minutes, unlimited commands)",
                "on",
                "quota",
                "Command Quota (Count, unlimited time)",
                "off",
            ])
            .output()
            .ok()?;
        if !type_out.status.success() {
            return None;
        }
        let choice = String::from_utf8_lossy(&type_out.stdout).trim().to_string();

        if choice == "quota" {
            let quota = prompt_positive_number(
                title,
                "Command quota limit (number of commands, unlimited time):",
                "10",
            )?;
            Some((None, Some(quota)))
        } else {
            let out = Command::new("kdialog")
                .args([
                    "--title",
                    title,
                    "--inputbox",
                    "Duration in minutes (0 or empty for unlimited):",
                    "15",
                ])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let dur_str = String::from_utf8_lossy(&out.stdout);
            match parse_custom_duration_minutes(&dur_str) {
                Ok(secs) => Some((Some(secs), None)),
                Err(msg) => {
                    show_validation_error(title, &msg);
                    None
                }
            }
        }
    } else if Path::new("/usr/bin/zenity").exists() {
        let type_out = Command::new("zenity")
            .args([
                "--list",
                "--radiolist",
                &format!("--title={title}"),
                "--text=Select limit type (mutually exclusive):",
                "--column=",
                "--column=Type",
                "--column=ID",
                "--hide-column=3",
                "--print-column=3",
                "TRUE",
                "Duration (Minutes, unlimited commands)",
                "time",
                "FALSE",
                "Command Quota (Count, unlimited time)",
                "quota",
            ])
            .output()
            .ok()?;
        if !type_out.status.success() {
            return None;
        }
        let choice = String::from_utf8_lossy(&type_out.stdout).trim().to_string();

        if choice == "quota" {
            let quota = prompt_positive_number(
                title,
                "Command quota limit (number of commands, unlimited time):",
                "10",
            )?;
            Some((None, Some(quota)))
        } else {
            let out = Command::new("zenity")
                .args([
                    "--entry",
                    &format!("--title={title}"),
                    "--text=Duration in minutes (0 or empty for unlimited):",
                    "--entry-text=15",
                ])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let dur_str = String::from_utf8_lossy(&out.stdout);
            match parse_custom_duration_minutes(&dur_str) {
                Ok(secs) => Some((Some(secs), None)),
                Err(msg) => {
                    show_validation_error(title, &msg);
                    None
                }
            }
        }
    } else {
        send_desktop_notification(
            title,
            "Please use 'sudo agent-root-runner arm' in terminal.",
            "normal",
        );
        None
    }
}

pub(super) fn spawn_arm(socket: &Path, extra_args: &[&str]) {
    spawn_pkexec_subcmd(socket, "arm", extra_args);
}

pub(super) fn send_desktop_notification(summary: &str, body: &str, urgency: &str) {
    let _ = spawn_reaped(Command::new("notify-send").args([
        "-a",
        "Agent Root Runner",
        "-u",
        urgency,
        "-i",
        "security-high",
        summary,
        body,
    ]));
}

pub(super) fn spawn_gui(socket: &Path) {
    let exe = resolve_executable_path();
    let args = vec![
        OsString::from("--socket"),
        socket.as_os_str().to_os_string(),
        OsString::from("gui"),
    ];

    let uid = unsafe { libc::getuid() };
    if spawn_user_unit(uid, &exe, &args, "Agent Root Runner Control Center", &[]) {
        return;
    }

    let mut cmd = Command::new(exe);
    cmd.args(&args);
    let _ = spawn_reaped(&mut cmd);
}

pub(super) fn spawn_guardrails(socket: &Path, extra_args: &[&str]) {
    spawn_pkexec_subcmd(socket, "guardrails", extra_args);
}

pub(super) fn prompt_tray_danger_mode(socket: PathBuf) {
    std::thread::spawn(move || {
        // Capture the active session identity and revision BEFORE prompting so
        // the confirmation can never apply to a later re-armed session.
        let snapshot = match crate::rpc::rpc(
            &socket,
            "guardrails_status",
            Map::new(),
            Duration::from_secs(3),
        ) {
            Ok(resp) if resp.get("error").is_none() => resp["result"].clone(),
            Ok(resp) => {
                let msg = resp["error"]["message"]
                    .as_str()
                    .unwrap_or("Unable to query active session.");
                send_desktop_notification("Agent Root Runner — Dangerous Mode", msg, "critical");
                return;
            }
            Err(e) => {
                send_desktop_notification(
                    "Agent Root Runner — Dangerous Mode",
                    &format!("Cannot query daemon before confirming Dangerous Mode: {e}"),
                    "critical",
                );
                return;
            }
        };
        if snapshot["is_armed"].as_bool() != Some(true) {
            send_desktop_notification(
                "Agent Root Runner — Dangerous Mode",
                "No active ARM session; arm the daemon first.",
                "normal",
            );
            return;
        }
        let Some(session_id) = snapshot["session_id"].as_str().map(str::to_string) else {
            send_desktop_notification(
                "Agent Root Runner — Dangerous Mode",
                "Could not determine active session ID.",
                "critical",
            );
            return;
        };
        let Some(generation) = snapshot["generation"].as_u64().map(|g| g.to_string()) else {
            send_desktop_notification(
                "Agent Root Runner — Dangerous Mode",
                "Could not determine active guardrail policy revision.",
                "critical",
            );
            return;
        };

        let warning_text = format!(
            "Enable Dangerous Mode for session {session_id}?\n\n\
            All 13 OS safety guardrails, environment filters, and child resource limits will be skipped, and command timeouts can run up to 24 hours instead of 1 hour.\n\
            Confirm only if you accept full responsibility for agent actions in this session."
        );
        let confirmed = if Path::new("/usr/bin/kdialog").exists() {
            Command::new("kdialog")
                .args([
                    "--title",
                    "Agent Root Runner — Dangerous Mode",
                    "--warningyesno",
                    &warning_text,
                    "--yes-label",
                    "Accept & Enable",
                    "--no-label",
                    "Cancel",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else if Path::new("/usr/bin/zenity").exists() {
            Command::new("zenity")
                .args([
                    "--question",
                    "--title=Agent Root Runner — Dangerous Mode",
                    &format!("--text={warning_text}"),
                    "--ok-label=Accept & Enable",
                    "--cancel-label=Cancel",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            spawn_gui(&socket);
            false
        };

        if confirmed {
            let args = vec![
                "disable-all",
                "--accept-risk",
                "--session-id",
                &session_id,
                "--generation",
                &generation,
            ];
            spawn_guardrails(&socket, &args);
        }
    });
}
