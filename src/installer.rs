use clap::CommandFactory;
use clap_complete::{
    generate,
    shells::{Bash, Fish, Zsh},
};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use crate::{Cli, ShellType};

const UNIT_TEXT: &str = include_str!("../systemd/agent-root-runner.service");

pub const UNIT_PATH: &str = "/etc/systemd/system/agent-root-runner.service";
pub const BIN_PATH: &str = "/usr/local/bin/agent-root-runner";
const BIN_TMP_PATH: &str = "/usr/local/bin/.agent-root-runner.new";
pub const AUTOSTART_PATH: &str = "/etc/xdg/autostart/agent-root-runner-tray.desktop";
pub const AUDIT_LOG_DIR: &str = "/var/log/agent-root-runner";
pub const BASH_COMPLETION_PATH: &str =
    "/usr/local/share/bash-completion/completions/agent-root-runner";
pub const ZSH_COMPLETION_PATH: &str = "/usr/local/share/zsh/site-functions/_agent-root-runner";
pub const FISH_COMPLETION_PATH: &str = "/etc/fish/completions/agent-root-runner.fish";
const LEGACY_BASH_COMPLETION_PATH: &str =
    "/usr/share/bash-completion/completions/agent-root-runner";
const LEGACY_ZSH_COMPLETION_PATH: &str = "/usr/share/zsh/site-functions/_agent-root-runner";
const LEGACY_FISH_COMPLETION_PATH: &str =
    "/usr/share/fish/vendor_completions.d/agent-root-runner.fish";

const COMPLETION_PATHS: [&str; 3] = [
    BASH_COMPLETION_PATH,
    ZSH_COMPLETION_PATH,
    FISH_COMPLETION_PATH,
];
const LEGACY_COMPLETION_PATHS: [&str; 3] = [
    LEGACY_BASH_COMPLETION_PATH,
    LEGACY_ZSH_COMPLETION_PATH,
    LEGACY_FISH_COMPLETION_PATH,
];

pub const AUTOSTART_DESKTOP: &str = r#"[Desktop Entry]
Type=Application
Name=Agent Root Runner Tray
Comment=System tray indicator for Agent Root Runner
Exec=/usr/local/bin/agent-root-runner tray
Icon=security-high
Terminal=false
Categories=Utility;
"#;

pub fn same_file_inode(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
        _ => false,
    }
}

pub fn is_same_regular_destination(source: &Path, dest: &Path) -> bool {
    fs::symlink_metadata(dest).is_ok_and(|m| m.file_type().is_file())
        && same_file_inode(source, dest)
}

/// Resolve an executable path that remains valid after atomic binary upgrades.
/// On Linux, `/proc/self/exe` acquires a `" (deleted)"` suffix once an in-place
/// upgrade renames a new binary over the running executable's path; strip that
/// suffix first, canonicalize to `fallback` when both resolve to the same
/// `(dev, ino)` (such as `/var/usrlocal/bin` vs `/usr/local/bin` on Ostree),
/// and fall back to `fallback` when the stripped path no longer exists on disk.
pub fn sanitize_exe_path(current: Option<&Path>, fallback: &Path) -> PathBuf {
    if let Some(path) = current {
        let bytes = path.as_os_str().as_bytes();
        let candidate = match bytes.strip_suffix(b" (deleted)") {
            Some(stripped) if !stripped.is_empty() => Path::new(OsStr::from_bytes(stripped)),
            _ => path,
        };
        if candidate.is_file() {
            if same_file_inode(candidate, fallback) {
                return fallback.to_path_buf();
            }
            return candidate.to_path_buf();
        }
    }
    fallback.to_path_buf()
}

pub fn resolve_executable_path() -> PathBuf {
    let current = std::env::current_exe().ok();
    sanitize_exe_path(current.as_deref(), Path::new(BIN_PATH))
}

fn remove_temp_entry(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_dir() {
            let _ = fs::remove_dir_all(path);
        } else {
            let _ = fs::remove_file(path);
        }
    }
}

fn install_binary_atomic(source: &Path, dest: &Path, tmp: &Path) -> Result<bool, String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if is_same_regular_destination(source, dest) {
        fs::set_permissions(dest, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        remove_temp_entry(tmp);
        return Ok(false);
    }

    remove_temp_entry(tmp);
    let mut src_file =
        fs::File::open(source).map_err(|e| format!("Could not read executable: {e}"))?;
    let mut tmp_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o755)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(tmp)
        .map_err(|e| format!("Could not stage executable at {}: {e}", tmp.display()))?;
    if let Err(e) = io::copy(&mut src_file, &mut tmp_file).and_then(|_| tmp_file.sync_all()) {
        drop(tmp_file);
        let _ = fs::remove_file(tmp);
        return Err(format!("Could not install executable: {e}"));
    }
    drop(tmp_file);
    if let Err(e) = fs::set_permissions(tmp, fs::Permissions::from_mode(0o755)) {
        let _ = fs::remove_file(tmp);
        return Err(e.to_string());
    }
    if let Err(e) = fs::rename(tmp, dest) {
        let _ = fs::remove_file(tmp);
        return Err(format!("Could not activate executable: {e}"));
    }
    Ok(true)
}

fn should_install_completions_at(
    explicit: bool,
    current_paths: &[&Path],
    legacy_paths: &[&Path],
) -> bool {
    explicit
        || current_paths
            .iter()
            .chain(legacy_paths.iter())
            .any(|p| fs::symlink_metadata(p).is_ok())
}

fn remove_legacy_completions_at(legacy_paths: &[&Path]) {
    for path in legacy_paths {
        match fs::remove_file(path) {
            Ok(()) => println!("Removed legacy shell completion: {}", path.display()),
            Err(e)
                if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::EROFS) => {
            }
            Err(e) => eprintln!(
                "Warning: could not remove legacy completion {}: {e}",
                path.display()
            ),
        }
    }
}

pub fn print_completions(shell: ShellType) {
    let mut cmd = Cli::command();
    let name = "agent-root-runner";
    match shell {
        ShellType::Bash => generate(Bash, &mut cmd, name, &mut io::stdout()),
        ShellType::Zsh => generate(Zsh, &mut cmd, name, &mut io::stdout()),
        ShellType::Fish => generate(Fish, &mut cmd, name, &mut io::stdout()),
    }
}

pub fn install_shell_completions() -> Result<(), String> {
    let name = "agent-root-runner";
    let targets = [
        (BASH_COMPLETION_PATH, {
            let mut buf = Vec::new();
            generate(Bash, &mut Cli::command(), name, &mut buf);
            buf
        }),
        (ZSH_COMPLETION_PATH, {
            let mut buf = Vec::new();
            generate(Zsh, &mut Cli::command(), name, &mut buf);
            buf
        }),
        (FISH_COMPLETION_PATH, {
            let mut buf = Vec::new();
            generate(Fish, &mut Cli::command(), name, &mut buf);
            buf
        }),
    ];

    for (path_str, content) in targets {
        let p = Path::new(path_str);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        write_secure(p, &content, 0o644)?;
        println!("Installed shell completion: {path_str}");
    }
    Ok(())
}

pub fn install(completions: bool) -> Result<i32, String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("install requires root. Run with sudo.".into());
    }
    let invoker = invoking_user_info();
    let tray_was_running = invoker
        .as_ref()
        .is_some_and(|u| crate::tray::has_running_tray_for_uid(u.uid));
    let preserved_tray_env = invoker
        .as_ref()
        .filter(|_| tray_was_running)
        .map(|u| crate::tray::capture_tray_env_for_uid(u.uid))
        .unwrap_or_default();

    let raw_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dest = Path::new(BIN_PATH);
    let resolved = sanitize_exe_path(Some(&raw_exe), dest);
    let proc_self_exe = Path::new("/proc/self/exe");
    let source: &Path =
        if raw_exe.as_os_str().as_bytes().ends_with(b" (deleted)") && proc_self_exe.exists() {
            proc_self_exe
        } else {
            &resolved
        };

    if install_binary_atomic(source, dest, Path::new(BIN_TMP_PATH))? {
        println!("Installed: {BIN_PATH}");
    } else {
        println!("Reinstalled in place: {BIN_PATH}");
    }

    let unit = Path::new(UNIT_PATH);
    if let Some(parent) = unit.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let group = admin_group();
    write_secure(
        unit,
        unit_with_admin_group(group.as_deref()).as_bytes(),
        0o644,
    )?;
    match group.as_deref() {
        Some(group) => {
            println!("Installed systemd unit: {UNIT_PATH} (socket admin group: {group})");
        }
        None => println!(
            "Installed systemd unit: {UNIT_PATH} (no admin group found; socket is root-only)"
        ),
    }

    let autostart = Path::new(AUTOSTART_PATH);
    if let Some(parent) = autostart.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    write_secure(autostart, AUTOSTART_DESKTOP.as_bytes(), 0o644)?;
    println!("Installed autostart desktop entry: {AUTOSTART_PATH}");

    if let Some(ref invoker) = invoker {
        let user_entry = invoker
            .home
            .join(".config/autostart/agent-root-runner-tray.desktop");
        if fs::symlink_metadata(&user_entry).is_ok_and(|m| m.file_type().is_file()) {
            refresh_user_autostart_entry(&user_entry, invoker.uid, invoker.gid)?;
            println!(
                "Refreshed shadowing per-user autostart entry: {}",
                user_entry.display()
            );
        }

        let user_bin = invoker.home.join(".local/bin/agent-root-runner");
        if fs::symlink_metadata(&user_bin).is_ok() {
            eprintln!(
                "Warning: {} exists and may shadow {BIN_PATH}; remove it so PATH consistently resolves {BIN_PATH}.",
                user_bin.display()
            );
        }
    }

    let current_comp: Vec<&Path> = COMPLETION_PATHS.iter().map(Path::new).collect();
    let legacy_comp: Vec<&Path> = LEGACY_COMPLETION_PATHS.iter().map(Path::new).collect();
    if should_install_completions_at(completions, &current_comp, &legacy_comp) {
        install_shell_completions()?;
    }
    remove_legacy_completions_at(&legacy_comp);

    let _ = fs::remove_dir_all("/etc/agent-root-runner");
    let _ = fs::remove_dir_all("/usr/local/lib/agent-root-runner");
    let _ = systemctl(&["daemon-reload"]);
    let _ = systemctl(&["reset-failed", "agent-root-runner.service"]);
    let _ = systemctl(&["enable", "agent-root-runner.service"]);
    if systemctl(&["restart", "agent-root-runner.service"]) != 0 {
        let _ = systemctl(&["status", "agent-root-runner.service", "--no-pager"]);
        return Err("failed to start agent-root-runner.service".into());
    }
    thread::sleep(Duration::from_millis(500));
    if systemctl(&["is-active", "--quiet", "agent-root-runner.service"]) != 0 {
        let _ = systemctl(&["status", "agent-root-runner.service", "--no-pager"]);
        return Err("agent-root-runner.service is not active after start".into());
    }
    println!("agent-root-runner.service is active.");

    if let Some(ref invoker) = invoker
        && (tray_was_running || crate::tray::has_running_tray_for_uid(invoker.uid))
    {
        crate::tray::restart_tray_for_uid(invoker.uid, &preserved_tray_env);
        println!("Restarted user system tray indicator.");
    }
    Ok(0)
}

pub fn uninstall(purge: bool) -> Result<i32, String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("uninstall requires root. Run with sudo.".into());
    }
    let _ = systemctl(&["stop", "agent-root-runner.service"]);
    let _ = systemctl(&["disable", "agent-root-runner.service"]);

    let invoker = invoking_user_info();
    if let Some(ref invoker) = invoker
        && crate::tray::stop_tray_for_uid(invoker.uid).unwrap_or(false)
    {
        println!("Stopped user system tray indicator.");
    }

    remove_temp_entry(Path::new(BIN_TMP_PATH));

    for path in [
        UNIT_PATH,
        BIN_PATH,
        AUTOSTART_PATH,
        BASH_COMPLETION_PATH,
        ZSH_COMPLETION_PATH,
        FISH_COMPLETION_PATH,
        LEGACY_BASH_COMPLETION_PATH,
        LEGACY_ZSH_COMPLETION_PATH,
        LEGACY_FISH_COMPLETION_PATH,
    ] {
        match fs::remove_file(path) {
            Ok(()) => println!("Removed: {path}"),
            Err(e)
                if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::EROFS) => {
            }
            Err(e) => eprintln!("Warning: could not remove {path}: {e}"),
        }
    }

    if let Some(ref invoker) = invoker {
        let user_entry = invoker
            .home
            .join(".config/autostart/agent-root-runner-tray.desktop");
        if fs::symlink_metadata(&user_entry).is_ok_and(|m| m.file_type().is_file())
            && fs::remove_file(&user_entry).is_ok()
        {
            println!("Removed: {}", user_entry.display());
        }
    }

    let _ = systemctl(&["daemon-reload"]);
    let _ = systemctl(&["reset-failed", "agent-root-runner.service"]);
    let _ = fs::remove_dir("/run/agent-root-runner");
    let _ = fs::remove_dir_all("/etc/agent-root-runner");
    let _ = fs::remove_dir_all("/usr/local/lib/agent-root-runner");

    if purge {
        let log_dir = Path::new(AUDIT_LOG_DIR);
        if log_dir.exists() {
            if let Err(e) = fs::remove_dir_all(log_dir) {
                eprintln!(
                    "Warning: could not purge audit logs at {}: {e}",
                    log_dir.display()
                );
            } else {
                println!("Purged audit logs under {}", log_dir.display());
            }
        }
    } else {
        println!("Note: audit logs under /var/log/agent-root-runner are preserved.");
    }
    Ok(0)
}

pub fn admin_group() -> Option<String> {
    ["wheel", "sudo", "adm"]
        .into_iter()
        .find(|name| group_exists(name))
        .map(str::to_string)
}

pub fn group_exists(name: &str) -> bool {
    match std::ffi::CString::new(name) {
        Ok(c) => unsafe { !libc::getgrnam(c.as_ptr()).is_null() },
        Err(_) => false,
    }
}

struct InvokingUser {
    uid: u32,
    gid: u32,
    home: PathBuf,
}

fn user_from_uid(uid: u32) -> Option<InvokingUser> {
    if uid == 0 {
        return None;
    }
    let passwd = unsafe { libc::getpwuid(uid) };
    if !passwd.is_null() && unsafe { !(*passwd).pw_dir.is_null() } {
        let home = unsafe { std::ffi::CStr::from_ptr((*passwd).pw_dir) };
        return Some(InvokingUser {
            uid,
            gid: unsafe { (*passwd).pw_gid },
            home: PathBuf::from(home.to_string_lossy().into_owned()),
        });
    }
    None
}

fn invoking_user_info() -> Option<InvokingUser> {
    if let Ok(user) = std::env::var("SUDO_USER")
        && user != "root"
        && let Ok(name) = std::ffi::CString::new(user)
    {
        let passwd = unsafe { libc::getpwnam(name.as_ptr()) };
        if !passwd.is_null() && unsafe { !(*passwd).pw_dir.is_null() } {
            let uid = unsafe { (*passwd).pw_uid };
            if uid != 0 {
                let home = unsafe { std::ffi::CStr::from_ptr((*passwd).pw_dir) };
                return Some(InvokingUser {
                    uid,
                    gid: unsafe { (*passwd).pw_gid },
                    home: PathBuf::from(home.to_string_lossy().into_owned()),
                });
            }
        }
    }
    if let Ok(sudo_uid) = std::env::var("SUDO_UID")
        && let Ok(uid) = sudo_uid.parse::<u32>()
        && let Some(info) = user_from_uid(uid)
    {
        return Some(info);
    }
    if let Ok(pk_uid) = std::env::var("PKEXEC_UID")
        && let Ok(uid) = pk_uid.parse::<u32>()
        && let Some(info) = user_from_uid(uid)
    {
        return Some(info);
    }
    None
}

fn render_user_autostart_entry(existing: Option<&str>) -> String {
    let was_hidden = existing.is_some_and(|txt| {
        txt.lines()
            .any(|line| line.trim().eq_ignore_ascii_case("Hidden=true"))
    });
    if was_hidden {
        format!("{AUTOSTART_DESKTOP}Hidden=true\n")
    } else {
        AUTOSTART_DESKTOP.to_string()
    }
}

fn refresh_user_autostart_entry(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    let existing = fs::read_to_string(path).ok();
    let content = render_user_autostart_entry(existing.as_deref());
    write_secure(path, content.as_bytes(), 0o644)?;
    if unsafe { libc::geteuid() } == 0
        && let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes())
    {
        let _ = unsafe { libc::chown(c_path.as_ptr(), uid, gid) };
    }
    Ok(())
}

pub fn unit_with_admin_group(group: Option<&str>) -> String {
    match group {
        Some(group) => UNIT_TEXT.replace("User=root\n", &format!("User=root\nGroup={group}\n")),
        None => UNIT_TEXT.to_string(),
    }
}

pub fn write_secure(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
    f.write_all(bytes).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}

pub(crate) fn systemctl_bin() -> &'static str {
    if Path::new("/usr/bin/systemctl").exists() {
        "/usr/bin/systemctl"
    } else {
        "/bin/systemctl"
    }
}

fn systemctl(args: &[&str]) -> i32 {
    let mut c = Command::new(systemctl_bin());
    c.args(args).env_remove("LD_PRELOAD");
    match c.status() {
        Ok(s) => s.code().unwrap_or(128),
        Err(e) => {
            eprintln!("Could not run systemctl: {e}");
            128
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn unit_render_uses_portable_admin_group_or_root_only() {
        let with = unit_with_admin_group(Some("sudo"));
        assert!(with.lines().any(|l| l == "Group=sudo"));
        assert!(!with.lines().any(|l| l.starts_with("Group=wheel")));

        let without = unit_with_admin_group(None);
        assert!(
            without.lines().all(|l| !l.starts_with("Group=")),
            "checked-in unit must not hardcode a distro-specific group"
        );
        assert!(without.contains("User=root"));

        match admin_group() {
            Some(group) => {
                assert!(["wheel", "sudo", "adm"].contains(&group.as_str()));
                assert!(group_exists(&group));
            }
            None => assert!(
                ["wheel", "sudo", "adm"].iter().all(|g| !group_exists(g)),
                "admin_group must not miss an existing admin group"
            ),
        }
    }

    #[test]
    fn autostart_entry_launches_the_absolute_binary_path_and_preserves_hidden_flag() {
        let exec = AUTOSTART_DESKTOP
            .lines()
            .find(|line| line.starts_with("Exec="))
            .expect("autostart entry must define Exec=");
        assert_eq!(exec, "Exec=/usr/local/bin/agent-root-runner tray");

        let enabled = render_user_autostart_entry(Some("[Desktop Entry]\nExec=old\n"));
        assert!(!enabled.contains("Hidden=true"));

        let disabled =
            render_user_autostart_entry(Some("[Desktop Entry]\nExec=old\nHidden=true\n"));
        assert!(disabled.contains("Exec=/usr/local/bin/agent-root-runner tray"));
        assert!(disabled.lines().any(|l| l == "Hidden=true"));
    }

    #[test]
    fn sanitize_exe_path_strips_deleted_suffix_and_canonicalizes_matching_inode() {
        let dir = std::env::temp_dir().join(format!(
            "arr-installer-exe-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let real_bin_dir = dir.join("var_usrlocal/bin");
        fs::create_dir_all(&real_bin_dir).unwrap();
        let usr_local_link = dir.join("usr_local");
        symlink(dir.join("var_usrlocal"), &usr_local_link).unwrap();

        let real_bin = real_bin_dir.join("agent-root-runner");
        let canonical_bin = usr_local_link.join("bin/agent-root-runner");
        fs::write(&real_bin, b"elf-v2").unwrap();

        // Deleted suffix on Ostree-resolved path resolves back to canonical BIN_PATH.
        let deleted_ostree = PathBuf::from(format!("{} (deleted)", real_bin.display()));
        assert_eq!(
            sanitize_exe_path(Some(&deleted_ostree), &canonical_bin),
            canonical_bin
        );

        // Distinct standalone binary with `(deleted)` suffix resolves to its own live path.
        let build_bin = dir.join("build-agent-root-runner");
        fs::write(&build_bin, b"elf-dev").unwrap();
        let deleted_build = PathBuf::from(format!("{} (deleted)", build_bin.display()));
        assert_eq!(
            sanitize_exe_path(Some(&deleted_build), &canonical_bin),
            build_bin
        );

        // Unlinked download binary with no remaining file falls back to canonical BIN_PATH.
        let missing_deleted = dir.join("removed-download (deleted)");
        assert_eq!(
            sanitize_exe_path(Some(&missing_deleted), &canonical_bin),
            canonical_bin
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_binary_atomic_detects_ostree_same_inode_and_replaces_leaf_symlink() {
        let dir = std::env::temp_dir().join(format!(
            "arr-installer-atomic-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let real_bin_dir = dir.join("var_usrlocal/bin");
        fs::create_dir_all(&real_bin_dir).unwrap();
        let usr_local_link = dir.join("usr_local");
        symlink(dir.join("var_usrlocal"), &usr_local_link).unwrap();

        let dest = usr_local_link.join("bin/agent-root-runner");
        let tmp = usr_local_link.join("bin/.agent-root-runner.new");
        let src_v1 = dir.join("agent-root-runner-v1");
        fs::write(&src_v1, b"binary-v1").unwrap();

        // Fresh install copies atomically and sets mode 0755.
        assert!(install_binary_atomic(&src_v1, &dest, &tmp).unwrap());
        assert_eq!(fs::read(&dest).unwrap(), b"binary-v1");
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!tmp.exists());

        // Running from Ostree target path (`/var_usrlocal/bin/agent-root-runner`) is detected
        // as an in-place reinstall via `(dev, ino)` and repairs permissions without clobbering.
        let ostree_source = real_bin_dir.join("agent-root-runner");
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&tmp, b"stale-temp").unwrap();
        assert!(!install_binary_atomic(&ostree_source, &dest, &tmp).unwrap());
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!tmp.exists());

        // If `dest` itself is a leaf symlink pointing at `src_v1`, atomic install replaces
        // the symlink with a standalone regular file instead of treating it as in-place.
        fs::remove_file(&dest).unwrap();
        symlink(&src_v1, &dest).unwrap();
        assert!(
            fs::symlink_metadata(&dest)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(install_binary_atomic(&src_v1, &dest, &tmp).unwrap());
        assert!(fs::symlink_metadata(&dest).unwrap().file_type().is_file());
        assert!(!same_file_inode(&src_v1, &dest));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn completion_refresh_detects_existing_or_legacy_files_and_cleans_legacy() {
        let dir = std::env::temp_dir().join(format!(
            "arr-installer-comp-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let cur_bash = dir.join("local-bash");
        let cur_zsh = dir.join("local-zsh");
        let leg_fish = dir.join("legacy-fish");
        let leg_missing = dir.join("legacy-missing");

        let cur = [cur_bash.as_path(), cur_zsh.as_path()];
        let leg = [leg_fish.as_path(), leg_missing.as_path()];

        assert!(!should_install_completions_at(false, &cur, &leg));
        assert!(should_install_completions_at(true, &cur, &leg));

        // Legacy completion alone triggers automatic completion refresh on upgrade.
        fs::write(&leg_fish, b"old-fish").unwrap();
        assert!(should_install_completions_at(false, &cur, &leg));

        remove_legacy_completions_at(&leg);
        assert!(!leg_fish.exists());
        assert!(!should_install_completions_at(false, &cur, &leg));

        // Current completion also triggers automatic completion refresh on reinstall.
        fs::write(&cur_bash, b"current-bash").unwrap();
        assert!(should_install_completions_at(false, &cur, &leg));

        let _ = fs::remove_dir_all(&dir);
    }
}
