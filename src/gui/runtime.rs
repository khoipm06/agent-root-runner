use eframe::egui;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

use super::ActiveTab;
use crate::rpc::RpcClient;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DaemonSnapshot {
    pub(crate) online: bool,
    pub(crate) socket_path: Option<PathBuf>,
    pub(crate) error: Option<String>,
    pub(crate) version: String,
    pub(crate) daemon_pid: Option<u64>,
    pub(crate) uptime_sec_display: u64,
    pub(crate) armed: bool,
    pub(crate) forever: bool,
    pub(crate) session_id: Option<String>,
    pub(crate) remaining_sec_display: Option<u64>,
    pub(crate) duration_seconds: Option<u64>,
    pub(crate) quota_limit: Option<u64>,
    pub(crate) quota_remaining: Option<u64>,
    pub(crate) commands_executed: u64,
    pub(crate) lifetime_commands: u64,
    pub(crate) policy_known: bool,
    pub(crate) policy_generation: Option<u64>,
    pub(crate) danger_mode: bool,
    pub(crate) partial_bypass: bool,
    pub(crate) disabled_categories: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArmLimitMode {
    DurationOnly,
    QuotaOnly,
    Forever,
}

#[derive(Clone)]
pub(crate) enum PendingRiskyAction {
    Arm {
        target_socket: PathBuf,
        expected_session_id: Option<String>,
        extra_args: Vec<String>,
        danger_mode: bool,
        disabled: BTreeSet<String>,
    },
    UpdateGuardrails {
        target_socket: PathBuf,
        danger_mode: bool,
        disabled: BTreeSet<String>,
        expected_session_id: String,
        expected_generation: u64,
    },
}

pub(crate) const NOTICE_INFO_TTL: Duration = Duration::from_secs(4);
pub(crate) const NOTICE_ERROR_TTL: Duration = Duration::from_secs(7);

#[derive(Clone, Debug)]
pub(crate) struct StatusNotice {
    pub(crate) text: String,
    pub(crate) is_err: bool,
    pub(crate) expires_at: Instant,
}

impl StatusNotice {
    pub(crate) fn new(text: impl Into<String>, is_err: bool) -> Self {
        let ttl = if is_err {
            NOTICE_ERROR_TTL
        } else {
            NOTICE_INFO_TTL
        };
        Self::with_ttl(text, is_err, Instant::now(), ttl)
    }

    pub(crate) fn with_ttl(
        text: impl Into<String>,
        is_err: bool,
        now: Instant,
        ttl: Duration,
    ) -> Self {
        let cleaned = collapse_whitespace_single_line(&text.into());
        Self {
            text: cleaned,
            is_err,
            expires_at: now + ttl,
        }
    }

    pub(crate) fn remaining(&self, now: Instant) -> Option<Duration> {
        self.expires_at
            .checked_duration_since(now)
            .filter(|d| !d.is_zero())
    }
}

#[derive(Default)]
pub(crate) struct WorkerFeedback {
    pub(crate) busy: bool,
    pub(crate) busy_label: Option<String>,
    pub(crate) status_msg: Option<StatusNotice>,
    pub(crate) focus_requested: Option<Option<ActiveTab>>,
    pub(crate) clear_guardrail_dirty: bool,
}

impl WorkerFeedback {
    pub(crate) fn set_notice(&mut self, text: impl Into<String>, is_err: bool) {
        self.status_msg = Some(StatusNotice::new(text, is_err));
    }

    pub(crate) fn try_begin_privileged(&mut self, label: impl Into<String>) -> bool {
        if self.busy {
            return false;
        }
        self.busy = true;
        self.busy_label = Some(label.into());
        self.status_msg = None;
        true
    }

    pub(crate) fn finish_privileged(&mut self, msg: Option<(String, bool)>) {
        self.busy = false;
        self.busy_label = None;
        if let Some((text, is_err)) = msg {
            self.set_notice(text, is_err);
        }
    }
}

pub struct GuiInstanceLock {
    _file: fs::File,
    focus_path: PathBuf,
}

impl Drop for GuiInstanceLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.focus_path);
    }
}

fn dir_is_owned_safe_for_uid(path: &Path, uid: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == uid
            && (m.permissions().mode() & 0o022) == 0
    })
}

fn validate_and_fchmod_dir_0700(dir: &Path, uid: u32) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| format!("Invalid runtime directory path: {}", dir.display()))?;
    // Open with O_PATH so search-only (e.g. 0311) owner directories can be
    // validated and repaired via `/proc/self/fd/<fd>` without following symlinks.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "Refusing unsafe runtime directory {}: {}",
            dir.display(),
            std::io::Error::last_os_error()
        ));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe { libc::fstat(fd, &mut st) };
    if stat_rc != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || st.st_uid != uid {
        unsafe { libc::close(fd) };
        return Err(format!(
            "Refusing unsafe runtime directory {} (must be a real directory owned by uid {uid})",
            dir.display()
        ));
    }
    if (st.st_mode & 0o777) != 0o700 {
        let proc_fd = format!("/proc/self/fd/{fd}\0");
        let rc = unsafe { libc::chmod(proc_fd.as_ptr().cast::<libc::c_char>(), 0o700) };
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        if rc != 0 {
            return Err(format!(
                "Cannot restrict runtime directory {}: {err}",
                dir.display()
            ));
        }
        return Ok(());
    }
    unsafe { libc::close(fd) };
    Ok(())
}

fn ensure_private_fallback_runtime_dir(uid: u32) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("agent-root-runner-runtime-{uid}"));
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(format!(
                "Cannot create runtime directory {}: {e}",
                dir.display()
            ));
        }
    }
    validate_and_fchmod_dir_0700(&dir, uid)?;
    Ok(dir)
}

fn gui_runtime_base_for_uid(uid: u32) -> Result<PathBuf, String> {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        let p = PathBuf::from(runtime_dir);
        if dir_is_owned_safe_for_uid(&p, uid) {
            return Ok(p);
        }
    }
    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    if dir_is_owned_safe_for_uid(&run_user, uid) {
        return Ok(run_user);
    }
    ensure_private_fallback_runtime_dir(uid)
}

pub fn gui_lock_and_focus_paths(uid: u32) -> Result<(PathBuf, PathBuf), String> {
    let base = gui_runtime_base_for_uid(uid)?;
    Ok((
        base.join("agent-root-runner-gui.lock"),
        base.join("agent-root-runner-gui.focus"),
    ))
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
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(lock_path)
        .map_err(|e| format!("Cannot open GUI lock {}: {e}", lock_path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Cannot inspect GUI lock {}: {e}", lock_path.display()))?;
    let euid = unsafe { libc::geteuid() };
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(format!(
            "Refusing unsafe GUI lock {} (must be a regular file owned by uid {euid})",
            lock_path.display()
        ));
    }
    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        let mut f = file;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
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
            if let Ok(mut tf) = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp_focus)
            {
                let wrote = tf.write_all(payload.as_bytes()).is_ok();
                drop(tf);
                if !wrote || fs::rename(&tmp_focus, focus_path).is_err() {
                    let _ = fs::remove_file(&tmp_focus);
                }
            }
            Ok(None)
        } else {
            Err(format!("Failed to lock {}: {err}", lock_path.display()))
        }
    }
}

pub(super) fn poll_daemon_loop(
    socket_override: Option<PathBuf>,
    focus_path: PathBuf,
    snapshot: Arc<Mutex<DaemonSnapshot>>,
    feedback: Arc<Mutex<WorkerFeedback>>,
    stop: Arc<AtomicBool>,
    ctx: egui::Context,
) {
    let mut client = RpcClient::from_override(socket_override.as_deref());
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
                socket_path: Some(client.socket_path().to_path_buf()),
                error: Some(e),
                ..Default::default()
            };
        }
    };
    if let Some(err) = status_resp.get("error") {
        return DaemonSnapshot {
            online: false,
            socket_path: Some(client.socket_path().to_path_buf()),
            error: Some(
                err["message"]
                    .as_str()
                    .unwrap_or("Daemon RPC error")
                    .to_string(),
            ),
            ..Default::default()
        };
    }

    let status_socket = client.socket_path().to_path_buf();
    let ping_resp = client
        .call("ping", Map::new(), Duration::from_secs(2))
        .ok()
        .filter(|_| client.socket_path() == status_socket.as_path());
    let gr_resp = client
        .call("guardrails_status", Map::new(), Duration::from_secs(2))
        .ok()
        .filter(|_| client.socket_path() == status_socket.as_path());

    let res = &status_resp["result"];
    let armed = res["is_armed"].as_bool().unwrap_or(false);
    let session_id = res["session_id"].as_str().map(str::to_string);
    let mut disabled_categories = BTreeSet::new();
    let mut danger_mode = false;
    let mut partial_bypass = false;
    let mut policy_known = !armed;
    let mut policy_generation = None;

    if let Some(gr) = gr_resp.as_ref().and_then(|v| v.get("result")) {
        let gr_armed = gr["is_armed"].as_bool().unwrap_or(false);
        let gr_sid = gr["session_id"].as_str().map(str::to_string);
        if gr_armed == armed && (!armed || (session_id.is_some() && gr_sid == session_id)) {
            policy_known = true;
            policy_generation = gr["generation"].as_u64();
            danger_mode = armed && gr["danger_mode"].as_bool().unwrap_or(false);
            partial_bypass = armed && gr["partial_bypass"].as_bool().unwrap_or(false);
            if armed && let Some(arr) = gr["disabled_categories"].as_array() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        disabled_categories.insert(s.to_string());
                    }
                }
            }
        }
    }

    DaemonSnapshot {
        online: true,
        socket_path: Some(status_socket),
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
        armed,
        forever: res["forever"].as_bool().unwrap_or(false),
        session_id,
        remaining_sec_display: res["remaining_seconds"]
            .as_f64()
            .map(|v| v.max(0.0).ceil() as u64),
        duration_seconds: res["duration_seconds"].as_u64(),
        quota_limit: res["quota_limit"].as_u64(),
        quota_remaining: res["quota_remaining"].as_u64(),
        commands_executed: res["commands_executed"].as_u64().unwrap_or(0),
        lifetime_commands: res["lifetime_commands"].as_u64().unwrap_or(0),
        policy_known,
        policy_generation,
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

pub(crate) const AUTH_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Default)]
pub(crate) struct PrivilegedAuthHandle {
    active_pid: Arc<Mutex<Option<u32>>>,
    cancelled: Arc<AtomicBool>,
}

impl PrivilegedAuthHandle {
    pub(crate) fn reset(&self) {
        self.cancelled.store(false, Ordering::SeqCst);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn has_active_child(&self) -> bool {
        self.active_pid.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(guard) = self.active_pid.lock()
            && let Some(pid) = *guard
        {
            signal_helper_process(pid, libc::SIGTERM);
        }
    }

    pub(crate) fn run_command(
        &self,
        mut cmd: Command,
        timeout: Duration,
        fallback_err: &str,
    ) -> Result<String, String> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err("Authorization cancelled.".to_string());
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to invoke authorization helper: {e}"))?;
        let pid = child.id();
        if let Ok(mut slot) = self.active_pid.lock() {
            *slot = Some(pid);
        }
        // Re-check cancellation after registering PID so a Cancel arriving
        // concurrently with spawn terminates the helper promptly.
        if self.cancelled.load(Ordering::SeqCst) {
            signal_helper_process(pid, libc::SIGTERM);
        }

        let out_rx = child.stdout.take().map(|mut pipe| {
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                let _ = tx.send(buf);
            });
            rx
        });
        let err_rx = child.stderr.take().map(|mut pipe| {
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                let _ = tx.send(buf);
            });
            rx
        });

        let deadline = Instant::now() + timeout;
        let mut killed_reason: Option<&'static str> = None;
        let mut kill_sent_at: Option<Instant> = None;

        let wait_result = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Ok(st),
                Ok(None) => {
                    if killed_reason.is_none() {
                        if self.cancelled.load(Ordering::SeqCst) {
                            killed_reason = Some("cancelled");
                            signal_helper_process(pid, libc::SIGTERM);
                            kill_sent_at = Some(Instant::now());
                        } else if Instant::now() >= deadline {
                            killed_reason = Some("timeout");
                            signal_helper_process(pid, libc::SIGTERM);
                            kill_sent_at = Some(Instant::now());
                        }
                    } else if let Some(sent) = kill_sent_at
                        && sent.elapsed() >= Duration::from_millis(300)
                    {
                        signal_helper_process(pid, libc::SIGKILL);
                        let _ = child.kill();
                        if sent.elapsed() >= Duration::from_secs(2) {
                            break Err("Timed out waiting for privileged helper to exit.".into());
                        }
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => break Err(format!("Failed waiting for authorization helper: {e}")),
            }
        };

        if let Ok(mut slot) = self.active_pid.lock()
            && *slot == Some(pid)
        {
            *slot = None;
        }

        // Bound pipe-drain collection to the deadline (or a brief grace after exit)
        // so a stray descendant holding stdout/stderr open cannot wedge busy state.
        let drain_deadline = if killed_reason.is_some() {
            Instant::now() + Duration::from_millis(150)
        } else {
            deadline.min(Instant::now() + Duration::from_secs(2))
        };
        let stdout_result = out_rx.and_then(|rx| recv_until(&rx, drain_deadline));
        let stderr_bytes = err_rx
            .and_then(|rx| recv_until(&rx, drain_deadline))
            .unwrap_or_default();

        if killed_reason == Some("cancelled") || self.cancelled.load(Ordering::SeqCst) {
            return Err("Authorization cancelled.".to_string());
        }
        if killed_reason == Some("timeout") {
            return Err("Authorization timed out waiting for Polkit confirmation.".to_string());
        }

        let status = wait_result?;
        if status.success() {
            match stdout_result {
                Some(stdout_bytes) => Ok(String::from_utf8_lossy(&stdout_bytes).into_owned()),
                None => Err(
                    "Timed out draining output from privileged helper; result incomplete.".into(),
                ),
            }
        } else {
            let stderr = String::from_utf8_lossy(&stderr_bytes);
            let stdout = stdout_result
                .as_deref()
                .map(String::from_utf8_lossy)
                .unwrap_or_default();
            Err(format_privileged_cmd_error(
                status.code(),
                &stderr,
                &stdout,
                fallback_err,
            ))
        }
    }
}

fn signal_helper_process(pid: u32, sig: libc::c_int) {
    let raw = pid as libc::pid_t;
    if raw <= 0 {
        return;
    }
    unsafe {
        // When the helper started its own session/process group (e.g. systemctl
        // via setsid), signal the full group so descendants close pipes too.
        if libc::getpgid(raw) == raw {
            libc::kill(-raw, sig);
        }
        libc::kill(raw, sig);
    }
}

fn recv_until<T>(rx: &mpsc::Receiver<T>, deadline: Instant) -> Option<T> {
    let rem = deadline.saturating_duration_since(Instant::now());
    rx.recv_timeout(rem).ok()
}

pub(crate) fn collapse_whitespace_single_line(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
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
    if err_trim.contains("Not authorized")
        || err_trim.contains("Authentication failed")
        || err_trim.contains("Access denied")
        || err_trim.contains("Interactive authentication required")
    {
        return "Authorization rejected by Polkit (cancelled, wrong password, or another authorization prompt is already open).".to_string();
    }
    if let Some(stripped) = err_trim.strip_prefix("Error executing command as another user: ") {
        let clean = collapse_whitespace_single_line(stripped);
        if !clean.is_empty() {
            return clean;
        }
    }
    if !err_trim.is_empty() {
        return collapse_whitespace_single_line(err_trim);
    }
    let out_trim = collapse_whitespace_single_line(stdout);
    if !out_trim.is_empty() {
        return out_trim;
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

pub(crate) fn build_systemctl_command(systemctl_path: &str, verb: &str) -> Command {
    let mut cmd = Command::new(systemctl_path);
    cmd.arg(verb).arg("agent-root-runner.service");
    // Detach any controlling terminal so systemctl uses the desktop Polkit agent
    // (org.freedesktop.systemd1.manage-units / manage-unit-files with auth_admin_keep)
    // instead of attempting to open a tty password agent.
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }
    cmd
}

pub(crate) fn run_root_cli(
    auth: &PrivilegedAuthHandle,
    socket: &Path,
    subcmd_args: &[String],
) -> Result<String, String> {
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
    auth.run_command(
        cmd,
        AUTH_TIMEOUT,
        "Authorization cancelled or command failed",
    )
}
