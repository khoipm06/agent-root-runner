use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;
use signal_hook::consts::SIGTERM;

use super::lock::{
    ValidatedProcHandle, dir_is_owned_safe_for_uid, is_tray_running_for_uid,
    parse_lock_pid_and_ready, parse_tray_cmdline, proc_entry_is_tray_for_uid,
    read_held_lock_contents, scan_proc_for_tray_pids_at, tray_lock_path_for_uid,
};
#[cfg(test)]
use super::lock::{
    ensure_private_dir_at_for_uid, is_lock_held, is_tray_cmdline, try_acquire_tray_lock_at,
};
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
    let txt = read_held_lock_contents(lock_path)?;
    if let (Some(pid), _) = parse_lock_pid_and_ready(&txt)
        && proc_entry_is_tray_for_uid(proc_root, pid, uid, self_pid)
    {
        return Some(pid);
    }
    scan_proc_for_tray_pids_at(proc_root, uid, self_pid)
        .into_iter()
        .next()
}

pub(crate) fn resolve_ready_tray_pid_at(
    lock_path: &Path,
    proc_root: &Path,
    uid: u32,
    self_pid: i32,
) -> Option<i32> {
    let txt = read_held_lock_contents(lock_path)?;
    let (Some(pid), true) = parse_lock_pid_and_ready(&txt) else {
        return None;
    };
    proc_entry_is_tray_for_uid(proc_root, pid, uid, self_pid).then_some(pid)
}

pub fn tray_running_pid(uid: u32) -> Option<i32> {
    let lock_path = tray_lock_path_for_uid(uid)?;
    resolve_tray_pid_at(
        &lock_path,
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
        let lock_display = lock_path
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "unavailable".into());
        match pid {
            Some(p) => println!("Tray indicator: running (PID {p}, lock: {lock_display})"),
            None => println!("Tray indicator: running (lock: {lock_display})"),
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
    let self_pid = std::process::id() as i32;
    let Some(handle) = ValidatedProcHandle::open_validated_tray(pid, uid, self_pid) else {
        if !is_tray_running_for_uid(uid) {
            println!("Stopped tray indicator (PID {pid}).");
            return Ok(0);
        }
        return Err(format!(
            "Tray process {pid} could not be validated as a running tray handle."
        ));
    };
    match handle.send_signal(SIGTERM) {
        Ok(_) => {}
        Err(e) => return Err(format!("Failed to signal tray process {pid}: {e}")),
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if handle.has_exited() && !is_tray_running_for_uid(uid) {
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
    let self_pid = std::process::id() as i32;
    let mut candidate_pids = BTreeSet::new();
    if let Some(pid) = tray_running_pid(uid) {
        candidate_pids.insert(pid);
    }
    for pid in find_tray_pids_for_uid(uid) {
        candidate_pids.insert(pid);
    }
    let handles: Vec<ValidatedProcHandle> = candidate_pids
        .into_iter()
        .filter_map(|pid| ValidatedProcHandle::open_validated_tray(pid, uid, self_pid))
        .collect();
    if handles.is_empty() {
        if is_tray_running_for_uid(uid) {
            return Err("Tray lock is held by an unrecognized or unresolvable process.".into());
        }
        return Ok(false);
    }

    for handle in &handles {
        let _ = handle.send_signal(SIGTERM);
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let all_exited = handles.iter().all(ValidatedProcHandle::has_exited);
        if all_exited && !is_tray_running_for_uid(uid) {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    for handle in &handles {
        if !handle.has_exited() {
            let _ = handle.send_signal(libc::SIGKILL);
        }
    }
    let hard_deadline = Instant::now() + Duration::from_millis(750);
    while Instant::now() < hard_deadline {
        let all_exited = handles.iter().all(ValidatedProcHandle::has_exited);
        if all_exited && !is_tray_running_for_uid(uid) {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err("Previous tray process did not exit or release its lock within timeout.".into())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayRestartContext {
    pub env: Vec<(String, String)>,
    pub socket_arg: Option<OsString>,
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

pub(crate) fn resolve_captured_socket_arg(arg: OsString, cwd: Option<&Path>) -> OsString {
    let path = PathBuf::from(&arg);
    if path.is_absolute() {
        return arg;
    }
    match cwd {
        Some(dir) if dir.is_absolute() => dir.join(&path).into_os_string(),
        _ => arg,
    }
}

pub(crate) fn parse_raw_env_socket(raw: &[u8]) -> Option<OsString> {
    let mut found = None;
    for entry in raw.split(|&b| b == 0) {
        if let Some(val) = entry.strip_prefix(b"AGENT_ROOT_RUNNER_SOCKET=")
            && !val.is_empty()
        {
            found = Some(OsString::from_vec(val.to_vec()));
        }
    }
    found
}

pub(crate) fn resolve_captured_env_sockets(
    env: Vec<(String, String)>,
    cwd: Option<&Path>,
) -> (Vec<(String, String)>, Option<OsString>) {
    let mut resolved_env = Vec::with_capacity(env.len());
    let mut non_utf8_socket = None;
    for (k, v) in env {
        if k == "AGENT_ROOT_RUNNER_SOCKET" {
            let resolved = resolve_captured_socket_arg(OsString::from(v), cwd);
            if let Some(utf8) = resolved.to_str() {
                resolved_env.push((k, utf8.to_owned()));
                non_utf8_socket = None;
            } else {
                non_utf8_socket = Some(resolved);
            }
        } else {
            resolved_env.push((k, v));
        }
    }
    (resolved_env, non_utf8_socket)
}

pub(crate) fn build_tray_restart_context(
    raw_environ: Option<&[u8]>,
    raw_cmdline: Option<&[u8]>,
    cwd: Option<&Path>,
) -> TrayRestartContext {
    let (mut env, mut env_fallback_socket) = raw_environ
        .map(|raw| resolve_captured_env_sockets(parse_desktop_environ(raw), cwd))
        .unwrap_or_default();
    if let Some(raw) = raw_environ
        && let Some(raw_sock) = parse_raw_env_socket(raw)
    {
        let resolved = resolve_captured_socket_arg(raw_sock, cwd);
        if resolved.to_str().is_none() {
            env.retain(|(k, _)| k != "AGENT_ROOT_RUNNER_SOCKET");
            env_fallback_socket = Some(resolved);
        }
    }
    let cli_socket = raw_cmdline
        .and_then(parse_tray_cmdline)
        .flatten()
        .map(|arg| resolve_captured_socket_arg(arg, cwd));
    TrayRestartContext {
        env,
        socket_arg: cli_socket.or(env_fallback_socket),
    }
}

pub fn capture_tray_restart_context_for_uid(uid: u32) -> TrayRestartContext {
    let pid = tray_running_pid(uid).or_else(|| find_tray_pids_for_uid(uid).into_iter().next());
    let Some(pid) = pid else {
        return TrayRestartContext::default();
    };
    let cwd = fs::read_link(format!("/proc/{pid}/cwd")).ok();
    let raw_environ = fs::read(format!("/proc/{pid}/environ")).ok();
    let raw_cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok();
    build_tray_restart_context(
        raw_environ.as_deref(),
        raw_cmdline.as_deref(),
        cwd.as_deref(),
    )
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
    args: &[OsString],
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
        out.push(arg.clone());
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
    args: &[OsString],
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

pub fn spawn_tray_for_uid_with_socket(
    target_uid: u32,
    exe: &Path,
    extra_env: &[(String, String)],
    socket_arg: Option<&OsStr>,
) {
    if target_uid == 0 {
        return;
    }
    let mut tray_args = Vec::new();
    if let Some(sock) = socket_arg
        && !sock.is_empty()
    {
        tray_args.push(OsString::from("--socket"));
        tray_args.push(sock.to_os_string());
    }
    tray_args.push(OsString::from("tray"));

    if spawn_user_unit(
        target_uid,
        exe,
        &tray_args,
        "Agent Root Runner System Tray",
        extra_env,
    ) {
        return;
    }

    let mut cmd = Command::new(exe);
    cmd.args(&tray_args)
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

    spawn_tray_for_uid_with_socket(target_uid, exe, &[], None);
}

pub fn ensure_tray_running() {
    ensure_tray_running_with_exe(&resolve_executable_path());
}

pub fn restart_tray_for_uid(
    target_uid: u32,
    preserved: &TrayRestartContext,
) -> Result<bool, String> {
    if target_uid == 0 {
        return Ok(false);
    }
    let captured = if preserved.env.is_empty() && preserved.socket_arg.is_none() {
        capture_tray_restart_context_for_uid(target_uid)
    } else {
        preserved.clone()
    };
    let mut old_pids = BTreeSet::new();
    if let Some(pid) = tray_running_pid(target_uid) {
        old_pids.insert(pid);
    }
    for pid in find_tray_pids_for_uid(target_uid) {
        old_pids.insert(pid);
    }

    stop_tray_for_uid(target_uid)?;
    spawn_tray_for_uid_with_socket(
        target_uid,
        Path::new(BIN_PATH),
        &captured.env,
        captured.socket_arg.as_deref(),
    );

    let custom_lock = captured
        .env
        .iter()
        .find(|(k, _)| k == "XDG_RUNTIME_DIR")
        .map(|(_, v)| PathBuf::from(v))
        .filter(|p| dir_is_owned_safe_for_uid(p, target_uid))
        .map(|p| p.join("agent-root-runner-tray.lock"));
    let self_pid = std::process::id() as i32;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let default_lock = tray_lock_path_for_uid(target_uid);
        let new_pid = default_lock
            .as_deref()
            .and_then(|p| resolve_ready_tray_pid_at(p, Path::new("/proc"), target_uid, self_pid))
            .or_else(|| {
                custom_lock.as_deref().and_then(|p| {
                    resolve_ready_tray_pid_at(p, Path::new("/proc"), target_uid, self_pid)
                })
            });
        if let Some(pid) = new_pid
            && !old_pids.contains(&pid)
        {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err("Replacement tray indicator did not finish desktop tray startup within timeout.".into())
}

#[cfg(test)]
#[path = "process_tests.rs"]
mod tests;
