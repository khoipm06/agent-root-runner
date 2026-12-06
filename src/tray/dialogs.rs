use std::path::{Path, PathBuf};
use std::process::Command;

use super::spawn_reaped;
use crate::installer::resolve_executable_path;

pub(super) fn spawn_extend(socket: &Path, extra_args: &[&str]) {
    let exe = resolve_executable_path();
    let mut args = vec![exe.to_string_lossy().into_owned()];
    if socket != Path::new("/run/agent-root-runner/runner.sock") {
        args.push("--socket".to_string());
        args.push(socket.to_string_lossy().into_owned());
    }
    args.push("extend".to_string());
    for arg in extra_args {
        args.push(arg.to_string());
    }
    let _ = spawn_reaped(Command::new("pkexec").args(&args));
}

pub(super) fn prompt_custom_arm(socket: PathBuf) {
    std::thread::spawn(move || {
        if let Some((duration, quota)) = show_custom_dialog("Agent Root Runner - Custom ARM", true)
        {
            let mut args = Vec::new();
            if let Some(d) = duration {
                if d == 0 {
                    args.push("--forever".to_string());
                } else {
                    args.push("--duration".to_string());
                    args.push(d.to_string());
                }
            } else if let Some(q) = quota {
                args.push("--forever".to_string());
                args.push("--quota".to_string());
                args.push(q.to_string());
            } else {
                args.push("--forever".to_string());
            }
            let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            spawn_arm(&socket, &args_ref);
        }
    });
}

pub(super) fn prompt_custom_extend(socket: PathBuf) {
    std::thread::spawn(move || {
        if let Some((seconds, quota)) = show_custom_dialog("Agent Root Runner - Extend ARM", false)
        {
            let mut args = Vec::new();
            if let Some(s) = seconds {
                if s > 0 {
                    args.push("--seconds".to_string());
                    args.push(s.to_string());
                }
            } else if let Some(q) = quota
                && q > 0
            {
                args.push("--quota".to_string());
                args.push(q.to_string());
            }
            if !args.is_empty() {
                let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                spawn_extend(&socket, &args_ref);
            }
        }
    });
}

pub(super) fn show_custom_dialog(title: &str, is_arm: bool) -> Option<(Option<u64>, Option<u64>)> {
    if Path::new("/usr/bin/kdialog").exists() {
        let type_out = Command::new("kdialog")
            .args([
                "--title",
                title,
                "--radiolist",
                "Select limit type:",
                "time",
                "Duration (Minutes)",
                "on",
                "quota",
                "Command Quota (Count)",
                "off",
            ])
            .output()
            .ok()?;
        if !type_out.status.success() {
            return None;
        }
        let choice = String::from_utf8_lossy(&type_out.stdout).trim().to_string();

        if choice == "quota" {
            let prompt = if is_arm {
                "Command quota limit (number of commands):"
            } else {
                "Additional command quota to add:"
            };
            let out = Command::new("kdialog")
                .args([
                    "--title",
                    title,
                    "--inputbox",
                    prompt,
                    if is_arm { "10" } else { "5" },
                ])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let quota_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let quota = quota_str.parse::<u64>().ok().filter(|&q| q > 0);
            Some((None, quota))
        } else {
            let prompt = if is_arm {
                "Duration in minutes (0 or empty for forever):"
            } else {
                "Additional minutes to add:"
            };
            let out = Command::new("kdialog")
                .args([
                    "--title",
                    title,
                    "--inputbox",
                    prompt,
                    if is_arm { "15" } else { "10" },
                ])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let dur_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let duration = if dur_str.is_empty() || dur_str == "0" {
                if is_arm { Some(0) } else { None }
            } else if let Ok(mins) = dur_str.parse::<u64>() {
                Some(mins.saturating_mul(60))
            } else {
                None
            };
            Some((duration, None))
        }
    } else if Path::new("/usr/bin/zenity").exists() {
        let type_out = Command::new("zenity")
            .args([
                "--list",
                "--radiolist",
                &format!("--title={title}"),
                "--text=Select limit type:",
                "--column=",
                "--column=Type",
                "--column=ID",
                "--hide-column=3",
                "--print-column=3",
                "TRUE",
                "Duration (Minutes)",
                "time",
                "FALSE",
                "Command Quota (Count)",
                "quota",
            ])
            .output()
            .ok()?;
        if !type_out.status.success() {
            return None;
        }
        let choice = String::from_utf8_lossy(&type_out.stdout).trim().to_string();

        if choice == "quota" {
            let prompt = if is_arm {
                "Command quota limit (number of commands):"
            } else {
                "Additional command quota to add:"
            };
            let out = Command::new("zenity")
                .args([
                    "--entry",
                    &format!("--title={title}"),
                    &format!("--text={prompt}"),
                    &format!("--entry-text={}", if is_arm { "10" } else { "5" }),
                ])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let quota_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let quota = quota_str.parse::<u64>().ok().filter(|&q| q > 0);
            Some((None, quota))
        } else {
            let prompt = if is_arm {
                "Duration in minutes (0 or empty for forever):"
            } else {
                "Additional minutes to add:"
            };
            let out = Command::new("zenity")
                .args([
                    "--entry",
                    &format!("--title={title}"),
                    &format!("--text={prompt}"),
                    &format!("--entry-text={}", if is_arm { "15" } else { "10" }),
                ])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let dur_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let duration = if dur_str.is_empty() || dur_str == "0" {
                if is_arm { Some(0) } else { None }
            } else if let Ok(mins) = dur_str.parse::<u64>() {
                Some(mins.saturating_mul(60))
            } else {
                None
            };
            Some((duration, None))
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
    // pkexec resolves its command against root's secure PATH, not the desktop
    // session's, so a bare name can hit a stale /usr/local/bin binary that
    // predates `tray`/`arm`. Pin the running executable's absolute path.
    let exe = resolve_executable_path();
    let mut args = vec![exe.to_string_lossy().into_owned()];
    if socket != Path::new("/run/agent-root-runner/runner.sock") {
        args.push("--socket".to_string());
        args.push(socket.to_string_lossy().into_owned());
    }
    args.push("arm".to_string());
    for arg in extra_args {
        args.push(arg.to_string());
    }
    let _ = spawn_reaped(Command::new("pkexec").args(&args));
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

pub(super) fn spawn_guardrails(socket: &Path, extra_args: &[&str]) {
    let exe = resolve_executable_path();
    let mut args = vec![exe.to_string_lossy().into_owned()];
    if socket != Path::new("/run/agent-root-runner/runner.sock") {
        args.push("--socket".to_string());
        args.push(socket.to_string_lossy().into_owned());
    }
    args.push("guardrails".to_string());
    for arg in extra_args {
        args.push(arg.to_string());
    }
    let _ = spawn_reaped(Command::new("pkexec").args(&args));
}

pub(super) fn prompt_tray_danger_mode(socket: PathBuf) {
    std::thread::spawn(move || {
        let warning_text = "Enable Dangerous Mode for the active session?\n\n\
            All 13 OS safety guardrails, environment filters, and child resource limits will be skipped until disarm.\n\
            Confirm only if you accept full responsibility for agent actions in this session.";
        let confirmed = if Path::new("/usr/bin/kdialog").exists() {
            Command::new("kdialog")
                .args([
                    "--title",
                    "Agent Root Runner — Dangerous Mode",
                    "--warningyesno",
                    warning_text,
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
            send_desktop_notification(
                "Agent Root Runner — Dangerous Mode",
                "Run 'sudo agent-root-runner guardrails disable-all --accept-risk' in terminal.",
                "normal",
            );
            false
        };

        if confirmed {
            spawn_guardrails(&socket, &["disable-all", "--accept-risk"]);
        }
    });
}
