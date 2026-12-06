use eframe::egui;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use super::{ActiveTab, DaemonSnapshot, WorkerFeedback};
use crate::rpc::RpcClient;

pub struct GuiInstanceLock {
    _file: fs::File,
    focus_path: PathBuf,
}

impl Drop for GuiInstanceLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.focus_path);
    }
}

fn gui_runtime_base_for_uid(uid: u32) -> PathBuf {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        let p = PathBuf::from(runtime_dir);
        if uid == unsafe { libc::getuid() } || fs::metadata(&p).is_ok_and(|m| m.uid() == uid) {
            return p;
        }
    }
    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    if run_user.exists() {
        run_user
    } else {
        std::env::temp_dir()
    }
}

pub fn gui_lock_and_focus_paths(uid: u32) -> (PathBuf, PathBuf) {
    let base = gui_runtime_base_for_uid(uid);
    if base == std::env::temp_dir() {
        (
            base.join(format!("agent-root-runner-gui-{uid}.lock")),
            base.join(format!("agent-root-runner-gui-{uid}.focus")),
        )
    } else {
        (
            base.join("agent-root-runner-gui.lock"),
            base.join("agent-root-runner-gui.focus"),
        )
    }
}

pub(crate) fn try_acquire_gui_lock_at(
    lock_path: &Path,
    focus_path: &Path,
    requested_tab: Option<ActiveTab>,
) -> Result<Option<GuiInstanceLock>, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|e| format!("Cannot open GUI lock {}: {e}", lock_path.display()))?;
    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        let mut f = file;
        let _ = f.set_len(0);
        let _ = f.seek(SeekFrom::Start(0));
        let _ = writeln!(f, "{}", std::process::id());
        let _ = f.flush();
        let _ = fs::remove_file(focus_path);
        Ok(Some(GuiInstanceLock {
            _file: f,
            focus_path: focus_path.to_path_buf(),
        }))
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            let payload = requested_tab.map(ActiveTab::as_token).unwrap_or("focus");
            let tmp_focus = focus_path.with_extension(format!("focus.tmp.{}", std::process::id()));
            if fs::write(&tmp_focus, payload).is_ok() && fs::rename(&tmp_focus, focus_path).is_err()
            {
                let _ = fs::remove_file(&tmp_focus);
                let _ = fs::write(focus_path, payload);
            }
            Ok(None)
        } else {
            Err(format!("Failed to lock {}: {err}", lock_path.display()))
        }
    }
}

pub(super) fn poll_daemon_loop(
    socket: PathBuf,
    focus_path: PathBuf,
    snapshot: Arc<Mutex<DaemonSnapshot>>,
    feedback: Arc<Mutex<WorkerFeedback>>,
    stop: Arc<AtomicBool>,
    ctx: egui::Context,
) {
    let mut client = RpcClient::new(socket);
    while !stop.load(Ordering::Relaxed) {
        let mut needs_repaint = false;

        if let Ok(token) = fs::read_to_string(&focus_path) {
            let _ = fs::remove_file(&focus_path);
            let requested = ActiveTab::from_token(&token);
            if let Ok(mut fb) = feedback.lock() {
                fb.focus_requested = Some(requested);
            }
            needs_repaint = true;
        }

        let next = fetch_snapshot(&mut client);
        if let Ok(mut guard) = snapshot.lock()
            && *guard != next
        {
            *guard = next;
            needs_repaint = true;
        }

        if needs_repaint {
            ctx.request_repaint();
        }
        std::thread::sleep(Duration::from_millis(350));
    }
}

fn fetch_snapshot(client: &mut RpcClient) -> DaemonSnapshot {
    let status_resp = match client.call("status", Map::new(), Duration::from_secs(2)) {
        Ok(v) => v,
        Err(e) => {
            return DaemonSnapshot {
                online: false,
                error: Some(e),
                ..Default::default()
            };
        }
    };
    if let Some(err) = status_resp.get("error") {
        return DaemonSnapshot {
            online: false,
            error: Some(
                err["message"]
                    .as_str()
                    .unwrap_or("Daemon RPC error")
                    .to_string(),
            ),
            ..Default::default()
        };
    }

    let ping_resp = client.call("ping", Map::new(), Duration::from_secs(2)).ok();
    let gr_resp = client
        .call("guardrails_status", Map::new(), Duration::from_secs(2))
        .ok();

    let res = &status_resp["result"];
    let mut disabled_categories = BTreeSet::new();
    let mut danger_mode = false;
    let mut partial_bypass = false;

    if let Some(gr) = gr_resp.as_ref().and_then(|v| v.get("result")) {
        danger_mode = gr["danger_mode"].as_bool().unwrap_or(false);
        partial_bypass = gr["partial_bypass"].as_bool().unwrap_or(false);
        if let Some(arr) = gr["disabled_categories"].as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    disabled_categories.insert(s.to_string());
                }
            }
        }
    }

    DaemonSnapshot {
        online: true,
        error: None,
        version: ping_resp
            .as_ref()
            .and_then(|p| p["result"]["version"].as_str())
            .unwrap_or(crate::VERSION)
            .to_string(),
        daemon_pid: res["daemon_pid"].as_u64(),
        uptime_sec_display: ping_resp
            .as_ref()
            .and_then(|p| p["result"]["uptime_sec"].as_f64())
            .unwrap_or(0.0) as u64,
        armed: res["is_armed"].as_bool().unwrap_or(false),
        forever: res["forever"].as_bool().unwrap_or(false),
        session_id: res["session_id"].as_str().map(str::to_string),
        remaining_sec_display: res["remaining_seconds"]
            .as_f64()
            .map(|v| v.max(0.0).ceil() as u64),
        duration_seconds: res["duration_seconds"].as_u64(),
        quota_limit: res["quota_limit"].as_u64(),
        quota_remaining: res["quota_remaining"].as_u64(),
        commands_executed: res["commands_executed"].as_u64().unwrap_or(0),
        lifetime_commands: res["lifetime_commands"].as_u64().unwrap_or(0),
        danger_mode,
        partial_bypass,
        disabled_categories,
    }
}

pub(crate) fn build_rpc_arm_params(
    base_args: &[String],
    danger_mode: bool,
    disabled: &BTreeSet<String>,
    ack: bool,
) -> Map<String, Value> {
    let mut p = Map::new();
    let mut forever = false;
    let mut i = 0;
    while i < base_args.len() {
        match base_args[i].as_str() {
            "--forever" => {
                forever = true;
                i += 1;
            }
            "--duration" => {
                if let Some(d) = base_args.get(i + 1).and_then(|v| v.parse::<u64>().ok()) {
                    p.insert("duration_seconds".into(), json!(d));
                }
                i += 2;
            }
            "--quota" => {
                if let Some(q) = base_args.get(i + 1).and_then(|v| v.parse::<u64>().ok()) {
                    p.insert("quota".into(), json!(q));
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    p.insert("forever".into(), json!(forever));
    if danger_mode || !disabled.is_empty() {
        let cats: Vec<String> = disabled.iter().cloned().collect();
        p.insert("danger_mode".into(), json!(danger_mode));
        p.insert("disabled_categories".into(), json!(cats));
        p.insert("acknowledge_risk".into(), json!(ack));
    }
    p
}

pub(crate) fn format_privileged_cmd_error(
    code: Option<i32>,
    stderr: &str,
    stdout: &str,
    fallback: &str,
) -> String {
    let err_trim = stderr.trim();
    if code == Some(126) || err_trim.contains("Request dismissed") {
        return "Authentication cancelled.".to_string();
    }
    if code == Some(127) && err_trim.contains("No authentication agent") {
        return "No Polkit authentication agent is active in this desktop session.".to_string();
    }
    if let Some(stripped) = err_trim.strip_prefix("Error executing command as another user: ") {
        let clean = stripped.trim();
        if !clean.is_empty() {
            return clean.to_string();
        }
    }
    if !err_trim.is_empty() {
        return err_trim.to_string();
    }
    let out_trim = stdout.trim();
    if !out_trim.is_empty() {
        return out_trim.to_string();
    }
    match code {
        Some(c) => format!("{fallback} (exit {c})"),
        None => fallback.to_string(),
    }
}

pub(crate) fn build_pkexec_command(program: &OsStr) -> Command {
    let mut cmd = Command::new("pkexec");
    // GUI workers invoke pkexec with piped stdio; disabling the internal textual
    // agent avoids `/dev/tty` errors or hangs when no graphical Polkit agent responds.
    cmd.arg("--disable-internal-agent");
    cmd.arg(program);
    cmd
}

pub(crate) fn run_root_cli(socket: &Path, subcmd_args: &[String]) -> Result<String, String> {
    let exe = crate::installer::resolve_executable_path();
    let mut cmd = if unsafe { libc::geteuid() } == 0 {
        Command::new(&exe)
    } else {
        build_pkexec_command(exe.as_os_str())
    };
    if socket != Path::new(crate::rpc::DEFAULT_SOCKET) {
        cmd.arg("--socket").arg(socket);
    }
    for arg in subcmd_args {
        cmd.arg(arg);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("Failed to invoke authorization helper: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(format_privileged_cmd_error(
            out.status.code(),
            &stderr,
            &stdout,
            "Authorization cancelled or command failed",
        ))
    }
}
