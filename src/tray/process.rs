use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;
use signal_hook::consts::SIGTERM;

use crate::installer::{BIN_PATH, resolve_executable_path};

const DESKTOP_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "XDG_RUNTIME_DIR",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "DBUS_SESSION_BUS_ADDRESS",
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "DESKTOP_SESSION",
    "KDE_FULL_SESSION",
    "KDE_SESSION_VERSION",
    "QT_QPA_PLATFORM",
    "QT_SCALE_FACTOR",
    "GDK_BACKEND",
    "GDK_SCALE",
    "GTK_THEME",
    "XCURSOR_THEME",
    "XCURSOR_SIZE",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "AGENT_ROOT_RUNNER_SOCKET",
];

// Environment variables forwarded via `systemd-run --user --setenv` so minimal
// window managers inherit display hints without overriding systemd's own session
// metadata (`XDG_SESSION_ID`, `XDG_SESSION_CLASS`, `XDG_RUNTIME_DIR`, `PATH`).
const SYSTEMD_USER_SETENV_ALLOWLIST: &[&str] = &[
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "DESKTOP_SESSION",
    "KDE_FULL_SESSION",
    "KDE_SESSION_VERSION",
    "QT_QPA_PLATFORM",
    "QT_SCALE_FACTOR",
    "GDK_BACKEND",
    "GDK_SCALE",
    "GTK_THEME",
    "XCURSOR_THEME",
    "XCURSOR_SIZE",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "AGENT_ROOT_RUNNER_SOCKET",
];

const ROOT_SESSION_ENV_VARS: &[&str] = &[
    "SUDO_UID",
    "SUDO_GID",
    "SUDO_USER",
    "SUDO_COMMAND",
    "PKEXEC_UID",
    "LD_PRELOAD",
    "XDG_SESSION_ID",
    "XDG_SESSION_CLASS",
    "XDG_SESSION_PATH",
    "XDG_SESSION_DESKTOP",
    "XDG_SEAT",
    "XDG_SEAT_PATH",
    "XDG_VTNR",
];

pub struct TrayLock {
    _file: std::fs::File,
}

pub fn tray_lock_path_for_uid(uid: u32) -> PathBuf {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        let p = PathBuf::from(&runtime_dir);
        if uid == unsafe { libc::getuid() } || fs::metadata(&p).is_ok_and(|m| m.uid() == uid) {
            return p.join("agent-root-runner-tray.lock");
        }
    }
    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    if run_user.exists() {
        run_user.join("agent-root-runner-tray.lock")
    } else {
        std::env::temp_dir().join(format!("agent-root-runner-tray-{uid}.lock"))
    }
}

pub fn try_acquire_tray_lock() -> Result<Option<TrayLock>, String> {
    let uid = unsafe { libc::getuid() };
    let path = tray_lock_path_for_uid(uid);
    try_acquire_tray_lock_at(&path)
}

pub(crate) fn try_acquire_tray_lock_at(path: &Path) -> Result<Option<TrayLock>, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| format!("Cannot open lock file {}: {e}", path.display()))?;

    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        let mut f = file;
        let _ = f.set_len(0);
        let _ = f.seek(SeekFrom::Start(0));
        let _ = writeln!(f, "{}", std::process::id());
        let _ = f.flush();
        Ok(Some(TrayLock { _file: f }))
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            Ok(None)
        } else {
            Err(format!("Failed to lock {}: {err}", path.display()))
        }
    }
}

pub fn is_tray_running_for_uid(uid: u32) -> bool {
    is_lock_held(&tray_lock_path_for_uid(uid))
}

pub(crate) fn is_lock_held(path: &Path) -> bool {
    let Ok(file) = OpenOptions::new().read(true).open(path) else {
        return false;
    };
    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        unsafe { libc::flock(fd, libc::LOCK_UN) };
        false
    } else {
        true
    }
}

pub(crate) fn is_tray_cmdline(cmdline: &[u8]) -> bool {
    let mut args: Vec<&[u8]> = cmdline.split(|&b| b == 0).collect();
    while args.last().is_some_and(|s| s.is_empty()) {
        args.pop();
    }
    let Some(&arg0) = args.first() else {
        return false;
    };
    if Path::new(OsStr::from_bytes(arg0)).file_name() != Some(OsStr::new("agent-root-runner")) {
        return false;
    }

    let mut i = 1;
    let mut subcommand: Option<&[u8]> = None;
    while i < args.len() {
        let tok = args[i];
        if tok == b"--" {
            break;
        }
        if tok == b"--socket" {
            i += 2;
            continue;
        }
        if tok.starts_with(b"--socket=") {
            i += 1;
            continue;
        }
        if tok.starts_with(b"-") {
            return false;
        }
        subcommand = Some(tok);
        i += 1;
        break;
    }
    if subcommand != Some(b"tray") {
        return false;
    }

    while i < args.len() {
        let tok = args[i];
        if tok == b"--socket" {
            i += 2;
            continue;
        }
        if tok.starts_with(b"--socket=") {
            i += 1;
            continue;
        }
        if matches!(
            tok,
            b"--stop" | b"--status" | b"--json" | b"-h" | b"--help" | b"-V" | b"--version"
        ) {
            return false;
        }
        i += 1;
    }
    true
}

fn proc_status_matches_live_uid(status_text: &str, expected_uid: u32) -> bool {
    let mut alive = false;
    let mut uid_matches = false;
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            let state = rest.trim_start();
            if state.starts_with('Z') || state.starts_with('X') {
                return false;
            }
            alive = true;
        } else if let Some(rest) = line.strip_prefix("Uid:")
            && let Some(real_uid) = rest.split_whitespace().next()
            && real_uid.parse::<u32>().ok() == Some(expected_uid)
        {
            uid_matches = true;
        }
    }
    alive && uid_matches
}

fn proc_entry_is_alive_for_uid(proc_root: &Path, pid: i32, uid: u32, self_pid: i32) -> bool {
    if pid <= 1 || pid == self_pid {
        return false;
    }
    let dir = proc_root.join(pid.to_string());
    let Ok(meta) = fs::symlink_metadata(&dir) else {
        return false;
    };
    if meta.uid() != uid {
        return false;
    }
    let Ok(status) = fs::read_to_string(dir.join("status")) else {
        return false;
    };
    proc_status_matches_live_uid(&status, uid)
}

fn proc_entry_is_tray_for_uid(proc_root: &Path, pid: i32, uid: u32, self_pid: i32) -> bool {
    proc_entry_is_alive_for_uid(proc_root, pid, uid, self_pid)
        && fs::read(proc_root.join(pid.to_string()).join("cmdline"))
            .is_ok_and(|cmdline| is_tray_cmdline(&cmdline))
}

fn scan_proc_for_tray_pids_at(proc_root: &Path, uid: u32, self_pid: i32) -> Vec<i32> {
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir(proc_root) else {
        return pids;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        if proc_entry_is_tray_for_uid(proc_root, pid, uid, self_pid) {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

pub fn find_tray_pids_for_uid(uid: u32) -> Vec<i32> {
    if uid == 0 {
        return Vec::new();
    }
    scan_proc_for_tray_pids_at(Path::new("/proc"), uid, std::process::id() as i32)
}

pub fn has_running_tray_for_uid(uid: u32) -> bool {
    uid != 0 && (is_tray_running_for_uid(uid) || !find_tray_pids_for_uid(uid).is_empty())
}

pub(crate) fn resolve_tray_pid_at(
    lock_path: &Path,
    proc_root: &Path,
    uid: u32,
    self_pid: i32,
) -> Option<i32> {
    if !is_lock_held(lock_path) {
        return None;
    }
    if let Ok(txt) = fs::read_to_string(lock_path)
        && let Ok(pid) = txt.trim().parse::<i32>()
        && proc_entry_is_tray_for_uid(proc_root, pid, uid, self_pid)
    {
        return Some(pid);
    }
    scan_proc_for_tray_pids_at(proc_root, uid, self_pid)
        .into_iter()
        .next()
}

pub fn tray_running_pid(uid: u32) -> Option<i32> {
    resolve_tray_pid_at(
        &tray_lock_path_for_uid(uid),
        Path::new("/proc"),
        uid,
        std::process::id() as i32,
    )
}

pub fn print_tray_status(json_out: bool) -> Result<i32, String> {
    let uid = unsafe { libc::getuid() };
    let running = is_tray_running_for_uid(uid);
    let pid = tray_running_pid(uid);
    let lock_path = tray_lock_path_for_uid(uid);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "running": running,
                "pid": pid,
                "lock_path": lock_path,
            }))
            .unwrap_or_else(|_| "{}".into())
        );
    } else if running {
        match pid {
            Some(p) => println!(
                "Tray indicator: running (PID {p}, lock: {})",
                lock_path.display()
            ),
            None => println!("Tray indicator: running (lock: {})", lock_path.display()),
        }
    } else {
        println!("Tray indicator: stopped");
    }
    Ok(0)
}

pub fn stop_tray() -> Result<i32, String> {
    let uid = unsafe { libc::getuid() };
    if !is_tray_running_for_uid(uid) {
        println!("Tray indicator is not running.");
        return Ok(0);
    }
    let Some(pid) = tray_running_pid(uid) else {
        return Err("Tray lock is held, but tray PID could not be resolved.".into());
    };
    if unsafe { libc::kill(pid, SIGTERM) } != 0 {
        return Err(format!(
            "Failed to signal tray process {pid}: {}",
            io::Error::last_os_error()
        ));
    }
    let self_pid = std::process::id() as i32;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !is_tray_running_for_uid(uid)
            && !proc_entry_is_alive_for_uid(Path::new("/proc"), pid, uid, self_pid)
        {
            println!("Stopped tray indicator (PID {pid}).");
            return Ok(0);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err(format!("Tray process {pid} did not exit within timeout."))
}

pub fn stop_tray_for_uid(uid: u32) -> Result<bool, String> {
    if uid == 0 {
        return Ok(false);
    }
    let mut targets = BTreeSet::new();
    if let Some(pid) = tray_running_pid(uid) {
        targets.insert(pid);
    }
    for pid in find_tray_pids_for_uid(uid) {
        targets.insert(pid);
    }
    if targets.is_empty() {
        return Ok(false);
    }

    for &pid in &targets {
        let _ = unsafe { libc::kill(pid, SIGTERM) };
    }

    let self_pid = std::process::id() as i32;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let any_alive = targets
            .iter()
            .any(|&pid| proc_entry_is_alive_for_uid(Path::new("/proc"), pid, uid, self_pid));
        if !any_alive && !is_tray_running_for_uid(uid) {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    for &pid in &targets {
        if proc_entry_is_tray_for_uid(Path::new("/proc"), pid, uid, self_pid) {
            let _ = unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    let hard_deadline = Instant::now() + Duration::from_millis(250);
    while Instant::now() < hard_deadline {
        if !is_tray_running_for_uid(uid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(true)
}

fn parse_desktop_environ(raw: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in raw.split(|&b| b == 0) {
        let Ok(s) = std::str::from_utf8(entry) else {
            continue;
        };
        let Some((k, v)) = s.split_once('=') else {
            continue;
        };
        if !v.is_empty() && DESKTOP_ENV_ALLOWLIST.contains(&k) {
            out.push((k.to_string(), v.to_string()));
        }
    }
    out
}

pub fn capture_tray_env_for_uid(uid: u32) -> Vec<(String, String)> {
    let pid = tray_running_pid(uid).or_else(|| find_tray_pids_for_uid(uid).into_iter().next());
    let Some(pid) = pid else {
        return Vec::new();
    };
    let Ok(raw) = fs::read(format!("/proc/{pid}/environ")) else {
        return Vec::new();
    };
    parse_desktop_environ(&raw)
}

struct UserPasswd {
    uid: u32,
    gid: u32,
    name: String,
    home: PathBuf,
}

fn supplementary_groups_for_user(name: &str, primary_gid: u32) -> Vec<libc::gid_t> {
    let Ok(c_name) = std::ffi::CString::new(name) else {
        return vec![primary_gid];
    };
    let mut ngroups: libc::c_int = 32;
    let mut groups = vec![0 as libc::gid_t; ngroups as usize];
    let rc = unsafe {
        libc::getgrouplist(
            c_name.as_ptr(),
            primary_gid,
            groups.as_mut_ptr(),
            &mut ngroups,
        )
    };
    if rc == -1 && ngroups > 0 {
        groups.resize(ngroups as usize, 0);
        let rc2 = unsafe {
            libc::getgrouplist(
                c_name.as_ptr(),
                primary_gid,
                groups.as_mut_ptr(),
                &mut ngroups,
            )
        };
        if rc2 >= 0 {
            groups.truncate(ngroups as usize);
            return groups;
        }
    } else if rc >= 0 {
        groups.truncate(ngroups as usize);
        return groups;
    }
    vec![primary_gid]
}

fn get_user_by_uid(uid: u32) -> Option<UserPasswd> {
    unsafe {
        let passwd = libc::getpwuid(uid);
        if passwd.is_null() || (*passwd).pw_name.is_null() || (*passwd).pw_dir.is_null() {
            return None;
        }
        let name = std::ffi::CStr::from_ptr((*passwd).pw_name)
            .to_string_lossy()
            .into_owned();
        let home = PathBuf::from(
            std::ffi::CStr::from_ptr((*passwd).pw_dir)
                .to_string_lossy()
                .into_owned(),
        );
        Some(UserPasswd {
            uid,
            gid: (*passwd).pw_gid,
            name,
            home,
        })
    }
}

pub(crate) fn spawn_reaped(cmd: &mut Command) -> io::Result<()> {
    let mut child = cmd.spawn()?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

fn find_systemd_run() -> Option<PathBuf> {
    for candidate in ["/usr/bin/systemd-run", "/bin/systemd-run"] {
        let path = Path::new(candidate);
        if path.is_file() {
            return Some(path.to_path_buf());
        }
    }
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join("systemd-run");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn has_custom_runtime_dir_override(
    standard_runtime_dir: &Path,
    extra_env: &[(String, String)],
    current_xdg_runtime: Option<&OsStr>,
    euid: u32,
) -> bool {
    if extra_env.iter().any(|(k, v)| {
        k == "XDG_RUNTIME_DIR" && !v.is_empty() && Path::new(v) != standard_runtime_dir
    }) {
        return true;
    }
    if euid != 0
        && let Some(cur) = current_xdg_runtime
        && !cur.is_empty()
        && Path::new(cur) != standard_runtime_dir
    {
        return true;
    }
    false
}

pub(crate) fn build_systemd_user_run_args(
    exe: &Path,
    args: &[String],
    description: &str,
    extra_env: &[(String, String)],
    env_socket: Option<&str>,
) -> Vec<OsString> {
    let mut out = vec![
        OsString::from("--user"),
        OsString::from("--quiet"),
        OsString::from("--no-block"),
        OsString::from("--collect"),
        OsString::from("--property=Slice=app.slice"),
        // Keep detached child processes (GUI, pkexec) alive when the tray unit stops or restarts.
        OsString::from("--property=KillMode=process"),
        OsString::from(format!("--property=Description={description}")),
    ];

    let mut has_socket = false;
    for (k, v) in extra_env {
        if !SYSTEMD_USER_SETENV_ALLOWLIST.contains(&k.as_str())
            || v.is_empty()
            || v.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
        {
            continue;
        }
        if k == "AGENT_ROOT_RUNNER_SOCKET" {
            has_socket = true;
        }
        out.push(OsString::from(format!("--setenv={k}={v}")));
    }
    if !has_socket
        && let Some(sock) = env_socket
        && !sock.is_empty()
        && !sock.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
    {
        out.push(OsString::from(format!(
            "--setenv=AGENT_ROOT_RUNNER_SOCKET={sock}"
        )));
    }

    out.push(OsString::from("--"));
    out.push(exe.as_os_str().to_os_string());
    for arg in args {
        out.push(OsString::from(arg));
    }
    out
}

/// Launch a user desktop process inside `user@<uid>.service/app.slice` via `systemd-run --user`.
///
/// Spawning directly from a root `sudo` invocation leaves the child trapped in root's PAM session
/// cgroup (`session-*.scope`), where `polkitd` cannot associate `pkexec` requests with the user's
/// graphical authentication agent and `sudo`'s session lingers in `State=closing`.
pub(crate) fn spawn_user_unit(
    target_uid: u32,
    exe: &Path,
    args: &[String],
    description: &str,
    extra_env: &[(String, String)],
) -> bool {
    if target_uid == 0 {
        return false;
    }
    let euid = unsafe { libc::geteuid() };
    if euid != 0 && euid != target_uid {
        return false;
    }
    let Some(systemd_run) = find_systemd_run() else {
        return false;
    };

    let runtime_dir = PathBuf::from(format!("/run/user/{target_uid}"));
    let current_xdg = std::env::var_os("XDG_RUNTIME_DIR");
    if has_custom_runtime_dir_override(&runtime_dir, extra_env, current_xdg.as_deref(), euid) {
        return false;
    }
    if !fs::metadata(&runtime_dir).is_ok_and(|m| m.is_dir() && m.uid() == target_uid) {
        return false;
    }
    let bus_socket = runtime_dir.join("bus");
    let private_socket = runtime_dir.join("systemd/private");
    let has_bus = fs::symlink_metadata(&bus_socket).is_ok_and(|m| m.file_type().is_socket());
    let has_private =
        fs::symlink_metadata(&private_socket).is_ok_and(|m| m.file_type().is_socket());
    if !has_bus && !has_private {
        return false;
    }

    let pw = get_user_by_uid(target_uid);
    let drop_target = if euid == 0 {
        let Some(ref pw) = pw else {
            return false;
        };
        let groups = supplementary_groups_for_user(&pw.name, pw.gid);
        Some((pw.uid, pw.gid, groups))
    } else {
        None
    };

    let abs_exe = if exe.is_absolute() {
        exe.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(exe))
            .unwrap_or_else(|_| exe.to_path_buf())
    };
    let env_socket = std::env::var("AGENT_ROOT_RUNNER_SOCKET").ok();
    let run_args = build_systemd_user_run_args(
        &abs_exe,
        args,
        description,
        extra_env,
        env_socket.as_deref(),
    );

    let mut cmd = Command::new(systemd_run);
    cmd.args(run_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin");
    if has_bus {
        cmd.env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", bus_socket.display()),
        );
    }
    if let Some(ref pw) = pw {
        cmd.env("HOME", &pw.home)
            .env("USER", &pw.name)
            .env("LOGNAME", &pw.name);
    }

    unsafe {
        cmd.pre_exec(move || {
            const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
            let _ = libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                CLOSE_RANGE_CLOEXEC,
            );
            if let Some((uid, gid, ref groups)) = drop_target {
                if libc::setgroups(groups.len(), groups.as_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setgid(gid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

pub fn spawn_tray_for_uid(target_uid: u32, exe: &Path, extra_env: &[(String, String)]) {
    if target_uid == 0 {
        return;
    }
    if spawn_user_unit(
        target_uid,
        exe,
        &["tray".to_string()],
        "Agent Root Runner System Tray",
        extra_env,
    ) {
        return;
    }

    let mut cmd = Command::new(exe);
    cmd.arg("tray")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for var in ROOT_SESSION_ENV_VARS {
        cmd.env_remove(var);
    }

    let has_captured_display = extra_env
        .iter()
        .any(|(k, _)| k == "WAYLAND_DISPLAY" || k == "DISPLAY");
    let runtime_dir = PathBuf::from(format!("/run/user/{target_uid}"));
    if runtime_dir.is_dir() {
        cmd.env("XDG_RUNTIME_DIR", &runtime_dir);
        let bus = runtime_dir.join("bus");
        if bus.exists() {
            cmd.env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", bus.display()),
            );
        }
        if !has_captured_display && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            for candidate in ["wayland-0", "wayland-1"] {
                if fs::symlink_metadata(runtime_dir.join(candidate))
                    .is_ok_and(|m| m.file_type().is_socket())
                {
                    cmd.env("WAYLAND_DISPLAY", candidate);
                    break;
                }
            }
        }
    }

    if !extra_env.iter().any(|(k, _)| k == "PATH") {
        let base_path = std::env::var("PATH")
            .unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".into());
        if !base_path.split(':').any(|p| p == "/usr/local/bin") {
            cmd.env("PATH", format!("/usr/local/bin:{base_path}"));
        }
    }

    for (k, v) in extra_env {
        if k == "XDG_RUNTIME_DIR" && !fs::metadata(v).is_ok_and(|m| m.uid() == target_uid) {
            continue;
        }
        cmd.env(k, v);
    }

    let euid = unsafe { libc::geteuid() };
    let drop_target = if euid == 0 {
        let Some(pw) = get_user_by_uid(target_uid) else {
            return;
        };
        let groups = supplementary_groups_for_user(&pw.name, pw.gid);
        cmd.env("HOME", &pw.home)
            .env("USER", &pw.name)
            .env("LOGNAME", &pw.name);
        Some((pw.uid, pw.gid, groups))
    } else {
        None
    };

    unsafe {
        cmd.pre_exec(move || {
            const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
            let _ = libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                CLOSE_RANGE_CLOEXEC,
            );
            let _ = libc::setsid();
            if let Some((uid, gid, ref groups)) = drop_target {
                if libc::setgroups(groups.len(), groups.as_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setgid(gid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    if let Err(e) = spawn_reaped(&mut cmd) {
        eprintln!("Warning: failed to spawn tray indicator: {e}");
    }
}

fn invoking_target_uid() -> u32 {
    if let Ok(user) = std::env::var("SUDO_USER")
        && user != "root"
        && let Ok(c_name) = std::ffi::CString::new(user)
    {
        let pw = unsafe { libc::getpwnam(c_name.as_ptr()) };
        if !pw.is_null() {
            let uid = unsafe { (*pw).pw_uid };
            if uid != 0 {
                return uid;
            }
        }
    }
    if let Ok(sudo_uid) = std::env::var("SUDO_UID")
        && let Ok(uid) = sudo_uid.parse::<u32>()
    {
        return uid;
    }
    if let Ok(pk_uid) = std::env::var("PKEXEC_UID")
        && let Ok(uid) = pk_uid.parse::<u32>()
    {
        return uid;
    }
    unsafe { libc::getuid() }
}

pub fn ensure_tray_running_with_exe(exe: &Path) {
    let target_uid = invoking_target_uid();
    if target_uid == 0 || is_tray_running_for_uid(target_uid) {
        return;
    }

    spawn_tray_for_uid(target_uid, exe, &[]);
}

pub fn ensure_tray_running() {
    ensure_tray_running_with_exe(&resolve_executable_path());
}

pub fn restart_tray_for_uid(target_uid: u32, preserved_env: &[(String, String)]) {
    if target_uid == 0 {
        return;
    }
    let captured = if preserved_env.is_empty() {
        capture_tray_env_for_uid(target_uid)
    } else {
        preserved_env.to_vec()
    };
    let _ = stop_tray_for_uid(target_uid);
    spawn_tray_for_uid(target_uid, Path::new(BIN_PATH), &captured);

    let custom_lock = captured
        .iter()
        .find(|(k, _)| k == "XDG_RUNTIME_DIR")
        .map(|(_, v)| PathBuf::from(v))
        .filter(|p| fs::metadata(p).is_ok_and(|m| m.uid() == target_uid))
        .map(|p| p.join("agent-root-runner-tray.lock"));

    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        if is_tray_running_for_uid(target_uid) || custom_lock.as_deref().is_some_and(is_lock_held) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
#[path = "process_tests.rs"]
mod tests;
