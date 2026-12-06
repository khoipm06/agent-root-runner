use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use ksni::blocking::TrayMethods;
use ksni::menu::*;
use ksni::{Category, Status, ToolTip};
use serde_json::Map;

pub struct TrayLock {
    _file: std::fs::File,
}

pub fn tray_lock_path_for_uid(uid: u32) -> PathBuf {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
        PathBuf::from(runtime_dir).join("agent-root-runner-tray.lock")
    } else {
        let run_user = PathBuf::from(format!("/run/user/{uid}"));
        if run_user.exists() {
            run_user.join("agent-root-runner-tray.lock")
        } else {
            std::env::temp_dir().join(format!("agent-root-runner-tray-{uid}.lock"))
        }
    }
}

pub fn try_acquire_tray_lock() -> Result<Option<TrayLock>, String> {
    let uid = unsafe { libc::getuid() };
    let path = tray_lock_path_for_uid(uid);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("Cannot open lock file {}: {e}", path.display()))?;

    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(Some(TrayLock { _file: file }))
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
    let path = tray_lock_path_for_uid(uid);
    if !path.exists() {
        return false;
    }
    match OpenOptions::new().read(true).write(true).open(&path) {
        Ok(file) => {
            let fd = file.as_raw_fd();
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                unsafe { libc::flock(fd, libc::LOCK_UN) };
                false
            } else {
                true
            }
        }
        Err(_) => false,
    }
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

pub fn ensure_tray_running() {
    let target_uid = if let Ok(sudo_uid) = std::env::var("SUDO_UID") {
        sudo_uid.parse::<u32>().unwrap_or(0)
    } else if let Ok(pk_uid) = std::env::var("PKEXEC_UID") {
        pk_uid.parse::<u32>().unwrap_or(0)
    } else {
        unsafe { libc::getuid() }
    };

    if target_uid == 0 || is_tray_running_for_uid(target_uid) {
        return;
    }

    let exe = std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/agent-root-runner"));
    let mut cmd = Command::new(exe);
    cmd.arg("tray")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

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
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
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

#[derive(Clone, Debug)]
pub struct RootRunnerTray {
    socket: PathBuf,
    available: bool,
    armed: bool,
    forever: bool,
    remaining_seconds: Option<u64>,
    quota_remaining: Option<u64>,
    commands_executed: u64,
}

impl RootRunnerTray {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            available: false,
            armed: false,
            forever: false,
            remaining_seconds: None,
            quota_remaining: None,
            commands_executed: 0,
        }
    }
}

impl ksni::Tray for RootRunnerTray {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "agent-root-runner-tray".into()
    }

    fn category(&self) -> Category {
        Category::SystemServices
    }

    fn title(&self) -> String {
        if !self.available {
            "Agent Root Runner (Offline)".into()
        } else if self.armed {
            if self.forever {
                "ARMED (Forever)".into()
            } else if let Some(rem) = self.remaining_seconds {
                format!("ARMED ({rem}s)")
            } else {
                "ARMED".into()
            }
        } else {
            "DISARMED".into()
        }
    }

    fn icon_name(&self) -> String {
        if self.armed {
            "security-high".into()
        } else {
            "security-low".into()
        }
    }

    fn status(&self) -> Status {
        Status::Active
    }

    fn tool_tip(&self) -> ToolTip {
        let description = if !self.available {
            "Daemon is unreachable".into()
        } else if self.armed {
            let time_str = if self.forever {
                "No time limit".into()
            } else {
                format!("{}s remaining", self.remaining_seconds.unwrap_or(0))
            };
            let quota_str = match self.quota_remaining {
                Some(q) => format!("{q} commands left"),
                None => "Unlimited quota".into(),
            };
            format!("Privileged execution enabled\n{time_str}\n{quota_str}")
        } else {
            "Privileged execution is disabled".into()
        };

        ToolTip {
            icon_name: self.icon_name(),
            icon_pixmap: Vec::new(),
            title: "Agent Root Runner".into(),
            description,
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = Vec::new();

        let status_label = if !self.available {
            "Status: Daemon Offline".to_string()
        } else if self.armed {
            if self.forever {
                "Status: ARMED (Forever)".to_string()
            } else {
                format!(
                    "Status: ARMED ({}s left)",
                    self.remaining_seconds.unwrap_or(0)
                )
            }
        } else {
            "Status: DISARMED".to_string()
        };

        items.push(
            StandardItem {
                label: status_label,
                enabled: false,
                ..Default::default()
            }
            .into(),
        );

        if self.armed
            && let Some(quota) = self.quota_remaining
        {
            items.push(
                StandardItem {
                    label: format!("Quota: {quota} remaining"),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);

        if self.armed {
            let sock_5 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "Extend (+5 minutes)".into(),
                    icon_name: "document-revert".into(),
                    enabled: !self.forever,
                    activate: Box::new(move |_| {
                        spawn_extend(&sock_5, &["--seconds", "300"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_15 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "Extend (+15 minutes)".into(),
                    icon_name: "document-revert".into(),
                    enabled: !self.forever,
                    activate: Box::new(move |_| {
                        spawn_extend(&sock_15, &["--seconds", "900"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_q5 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "Extend (+5 commands)".into(),
                    icon_name: "list-add".into(),
                    activate: Box::new(move |_| {
                        spawn_extend(&sock_q5, &["--quota", "5"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_q10 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "Extend (+10 commands)".into(),
                    icon_name: "list-add".into(),
                    activate: Box::new(move |_| {
                        spawn_extend(&sock_q10, &["--quota", "10"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_ext_custom = self.socket.clone();
            items.push(
                StandardItem {
                    label: "Extend (Custom...)".into(),
                    icon_name: "configure".into(),
                    activate: Box::new(move |_| {
                        prompt_custom_extend(sock_ext_custom.clone());
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock = self.socket.clone();
            items.push(
                StandardItem {
                    label: "Disarm".into(),
                    icon_name: "security-low".into(),
                    activate: Box::new(move |_| {
                        let _ = crate::rpc(&sock, "disarm", Map::new(), Duration::from_secs(5));
                    }),
                    ..Default::default()
                }
                .into(),
            );
        } else {
            let sock_5 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (5 minutes)".into(),
                    icon_name: "security-high".into(),
                    activate: Box::new(move |_| {
                        spawn_arm(&sock_5, &["--duration", "300"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_15 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (15 minutes)".into(),
                    icon_name: "security-high".into(),
                    activate: Box::new(move |_| {
                        spawn_arm(&sock_15, &["--duration", "900"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_q5 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (5 commands)".into(),
                    icon_name: "security-high".into(),
                    activate: Box::new(move |_| {
                        spawn_arm(&sock_q5, &["--forever", "--quota", "5"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_q10 = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (10 commands)".into(),
                    icon_name: "security-high".into(),
                    activate: Box::new(move |_| {
                        spawn_arm(&sock_q10, &["--forever", "--quota", "10"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_forever = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (Forever)".into(),
                    icon_name: "security-high".into(),
                    activate: Box::new(move |_| {
                        spawn_arm(&sock_forever, &["--forever"]);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let sock_custom = self.socket.clone();
            items.push(
                StandardItem {
                    label: "ARM (Custom...)".into(),
                    icon_name: "configure".into(),
                    activate: Box::new(move |_| {
                        prompt_custom_arm(sock_custom.clone());
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);

        items.push(
            StandardItem {
                label: "Quit Tray".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(|_| {
                    std::process::exit(0);
                }),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}

fn spawn_extend(socket: &Path, extra_args: &[&str]) {
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/agent-root-runner"));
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

fn prompt_custom_arm(socket: PathBuf) {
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

fn prompt_custom_extend(socket: PathBuf) {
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

fn show_custom_dialog(title: &str, is_arm: bool) -> Option<(Option<u64>, Option<u64>)> {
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

fn spawn_arm(socket: &Path, extra_args: &[&str]) {
    // pkexec resolves its command against root's secure PATH, not the desktop
    // session's, so a bare name can hit a stale /usr/local/bin binary that
    // predates `tray`/`arm`. Pin the running executable's absolute path.
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/agent-root-runner"));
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

fn send_desktop_notification(summary: &str, body: &str, urgency: &str) {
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

pub fn run_tray(socket: &Path) -> Result<i32, String> {
    let _lock = match try_acquire_tray_lock()? {
        Some(lock) => lock,
        None => {
            println!("Agent Root Runner tray indicator is already running.");
            return Ok(0);
        }
    };

    let tray = RootRunnerTray::new(socket.to_path_buf());

    let handle = tray
        .spawn()
        .map_err(|e| format!("Failed to spawn system tray indicator: {e}"))?;

    println!("Agent Root Runner system tray indicator started.");

    let mut notified_session_id: Option<String> = None;
    let mut notified_expiry = false;

    let sock = socket.to_path_buf();
    loop {
        if handle.is_closed() {
            break;
        }

        let resp = crate::rpc(&sock, "status", Map::new(), Duration::from_secs(2));

        if let Ok(v) = &resp
            && let Some(res) = v.get("result")
        {
            let is_armed = res["is_armed"].as_bool().unwrap_or(false);
            let session_id = res["session_id"].as_str().map(|s| s.to_string());
            if session_id != notified_session_id {
                notified_session_id = session_id;
                notified_expiry = false;
            }

            if is_armed
                && !res["forever"].as_bool().unwrap_or(false)
                && let Some(rem) = res["remaining_seconds"].as_f64()
            {
                if rem <= 60.0 && !notified_expiry {
                    send_desktop_notification(
                        "Agent Root Runner: ARM Expiring Soon",
                        "Privileged access will expire in less than 1 minute. Click tray to extend.",
                        "critical",
                    );
                    notified_expiry = true;
                } else if rem > 60.0 {
                    notified_expiry = false;
                }
            }
        }

        let updated = handle.update(|tray| match resp {
            Ok(v) => {
                if let Some(res) = v.get("result") {
                    tray.available = true;
                    tray.armed = res["is_armed"].as_bool().unwrap_or(false);
                    tray.forever = res["forever"].as_bool().unwrap_or(false);
                    tray.remaining_seconds =
                        res["remaining_seconds"].as_f64().map(|v| v.round() as u64);
                    tray.quota_remaining = res["quota_remaining"].as_u64();
                    tray.commands_executed = res["commands_executed"].as_u64().unwrap_or(0);
                } else {
                    tray.available = false;
                    tray.armed = false;
                    tray.forever = false;
                    tray.remaining_seconds = None;
                    tray.quota_remaining = None;
                }
            }
            Err(_) => {
                tray.available = false;
                tray.armed = false;
                tray.forever = false;
                tray.remaining_seconds = None;
                tray.quota_remaining = None;
            }
        });

        if updated.is_none() {
            break;
        }

        std::thread::sleep(Duration::from_secs(2));
    }

    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksni::Tray;

    #[test]
    fn spawn_reaped_reaps_short_lived_child_without_zombie() {
        let marker = std::env::temp_dir().join(format!(
            "arr-reap-{}-{}.pid",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(format!("printf '%s' \"$$\" > {}", marker.display()));
        spawn_reaped(&mut cmd).unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let pid: i32 = std::fs::read_to_string(&marker)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let _ = std::fs::remove_file(&marker);

        while std::time::Instant::now() < deadline {
            if !Path::new(&format!("/proc/{pid}")).exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("child pid {pid} remained un-reaped in /proc");
    }

    #[test]
    fn forever_session_disables_time_extension_items_in_menu() {
        let mut tray = RootRunnerTray::new(PathBuf::from("/tmp/arr-test.sock"));
        tray.available = true;
        tray.armed = true;
        tray.forever = true;

        let menu = tray.menu();
        let mut checked = 0;
        for item in menu {
            if let MenuItem::Standard(std_item) = item
                && (std_item.label == "Extend (+5 minutes)"
                    || std_item.label == "Extend (+15 minutes)")
            {
                assert!(
                    !std_item.enabled,
                    "time extension '{}' should be disabled in forever mode",
                    std_item.label
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 2);
    }

    #[test]
    fn supplementary_group_lookup_includes_current_user_primary_gid() {
        let uid = unsafe { libc::getuid() };
        if let Some(pw) = get_user_by_uid(uid) {
            let groups = supplementary_groups_for_user(&pw.name, pw.gid);
            assert!(
                groups.contains(&pw.gid),
                "group list for {} should include primary gid {}",
                pw.name,
                pw.gid
            );
        }
    }
}
