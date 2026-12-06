use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub struct TrayLock {
    file: fs::File,
}

impl TrayLock {
    /// Records that the StatusNotifierItem tray service finished spawning so
    /// restart callers wait for actual tray readiness rather than lock open.
    pub fn mark_ready(&mut self) {
        let _ = self.file.set_len(0);
        let _ = self.file.seek(SeekFrom::Start(0));
        let _ = writeln!(self.file, "{}\nready", std::process::id());
        let _ = self.file.flush();
    }
}

pub(crate) fn parse_lock_pid_and_ready(contents: &str) -> (Option<i32>, bool) {
    let mut lines = contents.lines();
    let pid = lines.next().and_then(|l| l.trim().parse::<i32>().ok());
    let ready = lines.any(|l| l.trim() == "ready");
    (pid, ready)
}

pub(crate) fn dir_is_owned_safe_for_uid(path: &Path, uid: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == uid
            && (m.permissions().mode() & 0o022) == 0
    })
}

fn dir_is_private_for_uid(path: &Path, uid: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == uid
            && (m.permissions().mode() & 0o077) == 0
    })
}

/// Open `dir` via `O_PATH | O_DIRECTORY | O_NOFOLLOW` so even a search-only
/// (e.g. `0311`) owner directory can be validated by descriptor and repaired
/// via `/proc/self/fd/<fd>` without following symlinks or pathname races.
pub(crate) fn validate_and_repair_private_dir_0700(
    dir: &Path,
    uid: u32,
    label: &str,
) -> Result<(), String> {
    let c_path = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| format!("Invalid {label} path: {}", dir.display()))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "Refusing unsafe {label} {}: {}",
            dir.display(),
            io::Error::last_os_error()
        ));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe { libc::fstat(fd, &mut st) };
    if stat_rc != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || st.st_uid != uid {
        unsafe { libc::close(fd) };
        return Err(format!(
            "Refusing unsafe {label} {} (must be a real directory owned by uid {uid})",
            dir.display()
        ));
    }
    if (st.st_mode & 0o777) != 0o700 {
        let proc_fd = format!("/proc/self/fd/{fd}\0");
        let chmod_rc = unsafe { libc::chmod(proc_fd.as_ptr().cast::<libc::c_char>(), 0o700) };
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        if chmod_rc != 0 {
            return Err(format!("Cannot restrict {label} {}: {err}", dir.display()));
        }
        return Ok(());
    }
    unsafe { libc::close(fd) };
    Ok(())
}

pub(crate) fn ensure_private_dir_at_for_uid(dir: &Path, uid: u32) -> Result<(), String> {
    if unsafe { libc::geteuid() } != uid {
        return Err(format!(
            "Refusing to create or modify tray fallback runtime directory for uid {uid}"
        ));
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(format!(
                "Cannot create tray runtime directory {}: {e}",
                dir.display()
            ));
        }
    }
    validate_and_repair_private_dir_0700(dir, uid, "tray runtime directory")
}

fn ensure_private_fallback_dir_for_self(uid: u32) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("agent-root-runner-runtime-{uid}"));
    ensure_private_dir_at_for_uid(&dir, uid)?;
    Ok(dir)
}

/// Read-only validated lock path lookup for `uid`. Never creates or modifies
/// directories and returns `None` when no runtime directory passes validation.
pub fn tray_lock_path_for_uid(uid: u32) -> Option<PathBuf> {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        let p = PathBuf::from(&runtime_dir);
        if dir_is_owned_safe_for_uid(&p, uid) {
            return Some(p.join("agent-root-runner-tray.lock"));
        }
    }
    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    if dir_is_owned_safe_for_uid(&run_user, uid) {
        return Some(run_user.join("agent-root-runner-tray.lock"));
    }
    let fallback = std::env::temp_dir().join(format!("agent-root-runner-runtime-{uid}"));
    if dir_is_private_for_uid(&fallback, uid) {
        return Some(fallback.join("agent-root-runner-tray.lock"));
    }
    None
}

pub fn try_acquire_tray_lock() -> Result<Option<TrayLock>, String> {
    let euid = unsafe { libc::geteuid() };
    let uid = unsafe { libc::getuid() };
    if euid == 0 || uid == 0 {
        return Err("System tray indicator cannot run as root.".into());
    }
    let path = match tray_lock_path_for_uid(uid) {
        Some(p) => p,
        None => ensure_private_fallback_dir_for_self(uid)?.join("agent-root-runner-tray.lock"),
    };
    try_acquire_tray_lock_at(&path)
}

pub(crate) fn try_acquire_tray_lock_at(path: &Path) -> Result<Option<TrayLock>, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("Cannot open lock file {}: {e}", path.display()))?;

    let meta = file
        .metadata()
        .map_err(|e| format!("Cannot inspect lock file {}: {e}", path.display()))?;
    let euid = unsafe { libc::geteuid() };
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(format!(
            "Refusing unsafe lock file {} (must be a regular file owned by uid {euid})",
            path.display()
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
        Ok(Some(TrayLock { file: f }))
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            Ok(None)
        } else {
            Err(format!("Failed to lock {}: {err}", path.display()))
        }
    }
}

pub fn is_tray_running_for_uid(uid: u32) -> bool {
    tray_lock_path_for_uid(uid).is_some_and(|p| is_lock_held(&p))
}

/// Nonblocking, no-follow lock probe that rejects FIFOs, symlinks, and
/// non-regular files before calling `flock`, and reads bounded lock contents
/// directly from that validated file descriptor when the lock is held.
pub(crate) fn read_held_lock_contents(path: &Path) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        unsafe { libc::flock(fd, libc::LOCK_UN) };
        return None;
    }
    let mut contents = String::new();
    let _ = file.take(256).read_to_string(&mut contents);
    Some(contents)
}

pub(crate) fn is_lock_held(path: &Path) -> bool {
    read_held_lock_contents(path).is_some()
}

pub(crate) fn is_tray_cmdline(cmdline: &[u8]) -> bool {
    parse_tray_cmdline(cmdline).is_some()
}

/// Returns `Some(explicit_socket)` when `cmdline` invokes the live `tray` daemon
/// (and `None` for non-tray invocations or `--stop`/`--status`/`--help`).
pub(crate) fn parse_tray_cmdline(cmdline: &[u8]) -> Option<Option<OsString>> {
    let mut args: Vec<&[u8]> = cmdline.split(|&b| b == 0).collect();
    while args.last().is_some_and(|s| s.is_empty()) {
        args.pop();
    }
    let &arg0 = args.first()?;
    if Path::new(OsStr::from_bytes(arg0)).file_name() != Some(OsStr::new("agent-root-runner")) {
        return None;
    }

    let mut i = 1;
    let mut subcommand: Option<&[u8]> = None;
    let mut explicit_socket: Option<OsString> = None;
    while i < args.len() {
        let tok = args[i];
        if tok == b"--" {
            break;
        }
        if tok == b"--socket" {
            if let Some(&val) = args.get(i + 1)
                && !val.is_empty()
            {
                explicit_socket = Some(OsStr::from_bytes(val).to_os_string());
            }
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix(b"--socket=") {
            if !val.is_empty() {
                explicit_socket = Some(OsStr::from_bytes(val).to_os_string());
            }
            i += 1;
            continue;
        }
        if tok.starts_with(b"-") {
            return None;
        }
        subcommand = Some(tok);
        i += 1;
        break;
    }
    if subcommand != Some(b"tray") {
        return None;
    }

    while i < args.len() {
        let tok = args[i];
        if tok == b"--socket" {
            if let Some(&val) = args.get(i + 1)
                && !val.is_empty()
            {
                explicit_socket = Some(OsStr::from_bytes(val).to_os_string());
            }
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix(b"--socket=") {
            if !val.is_empty() {
                explicit_socket = Some(OsStr::from_bytes(val).to_os_string());
            }
            i += 1;
            continue;
        }
        if matches!(
            tok,
            b"--stop" | b"--status" | b"--json" | b"-h" | b"--help" | b"-V" | b"--version"
        ) {
            return None;
        }
        i += 1;
    }
    Some(explicit_socket)
}

pub(crate) fn proc_status_matches_live_uid(status_text: &str, expected_uid: u32) -> bool {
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

pub(crate) fn proc_entry_is_alive_for_uid(
    proc_root: &Path,
    pid: i32,
    uid: u32,
    self_pid: i32,
) -> bool {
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

pub(crate) fn proc_entry_is_tray_for_uid(
    proc_root: &Path,
    pid: i32,
    uid: u32,
    self_pid: i32,
) -> bool {
    proc_entry_is_alive_for_uid(proc_root, pid, uid, self_pid)
        && fs::read(proc_root.join(pid.to_string()).join("cmdline"))
            .is_ok_and(|cmdline| is_tray_cmdline(&cmdline))
}

pub(crate) fn scan_proc_for_tray_pids_at(proc_root: &Path, uid: u32, self_pid: i32) -> Vec<i32> {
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

/// Stable kernel process handle (`pidfd`) validated against `/proc/<pid>` after
/// opening so signaling cannot affect a recycled PID.
pub(crate) struct ValidatedProcHandle {
    pidfd: OwnedFd,
}

impl ValidatedProcHandle {
    pub(crate) fn open_validated_tray(pid: i32, uid: u32, self_pid: i32) -> Option<Self> {
        if pid <= 1 || pid == self_pid {
            return None;
        }
        let raw =
            unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0 as libc::c_uint) };
        if raw < 0 {
            return None;
        }
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) };
        if !proc_entry_is_tray_for_uid(Path::new("/proc"), pid, uid, self_pid) {
            return None;
        }
        let handle = Self { pidfd };
        if handle.has_exited() {
            return None;
        }
        Some(handle)
    }

    #[cfg(test)]
    pub(crate) fn open_for_test_pid(pid: i32) -> Option<Self> {
        let raw =
            unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0 as libc::c_uint) };
        if raw < 0 {
            return None;
        }
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) };
        Some(Self { pidfd })
    }

    /// Sends `sig` exclusively to the process bound to this `pidfd`.
    /// Returns `Ok(true)` if delivered, `Ok(false)` if the process already exited (`ESRCH`).
    pub(crate) fn send_signal(&self, sig: libc::c_int) -> io::Result<bool> {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_uint,
            )
        };
        if rc == 0 {
            Ok(true)
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                Ok(false)
            } else {
                Err(err)
            }
        }
    }

    /// `poll(pidfd, POLLIN, 0)` reports readable as soon as the process exits,
    /// including while it is an unreaped zombie, without PID reuse races.
    pub(crate) fn has_exited(&self) -> bool {
        let mut pfd = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
    }
}
