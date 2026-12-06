use super::*;
#[allow(unused_imports)]
use regex::Regex;
#[allow(unused_imports)]
use std::{
    cell::Cell,
    collections::{HashMap, HashSet, VecDeque},
    ffi::OsString,
    fs,
    path::{Component, Path, PathBuf},
    sync::{LazyLock, Mutex, OnceLock},
};

pub(super) fn bootloader(c: &Cmd) -> Option<Verdict> {
    let a = &c.args;
    if ["rm", "unlink", "shred"].contains(&c.exe.as_str())
        && pos(c).iter().any(|x| {
            absnorm_variants(x, c.cwd.as_deref()).iter().any(|n| {
                n == "/boot"
                    || n.starts_with("/boot/")
                    || n == "/sys/firmware/efi/efivars"
                    || n.starts_with("/sys/firmware/efi/efivars/")
            })
        })
    {
        return result(
            "RULE_BOOTLOADER_TAMPERING",
            "bootloader",
            format!("Deletion of boot assets blocked: {}", c.raw),
        );
    }
    for x in &c.redirs {
        let paths = absnorm_variants(x, c.cwd.as_deref());
        if paths.iter().any(|n| n == "/proc/sysrq-trigger") {
            return result(
                "RULE_BOOTLOADER_TAMPERING",
                "bootloader",
                format!("Kernel trigger modification blocked: {x}"),
            );
        }
        if paths.iter().any(|n| {
            n == "/boot" || n.starts_with("/boot/") || n.contains("/sys/firmware/efi/efivars")
        }) {
            return result(
                "RULE_BOOTLOADER_TAMPERING",
                "bootloader",
                format!("Write to boot assets ({x}) blocked"),
            );
        }
    }
    match c.exe.as_str() {
        "grub-install" | "grub2-install" | "grub-mkconfig" | "grub2-mkconfig" | "rmmod"
        | "insmod" => {
            return result(
                "RULE_BOOTLOADER_TAMPERING",
                "bootloader",
                format!("Bootloader/kernel modification blocked: {}", c.raw),
            );
        }
        "grubby" => {
            if a.iter().any(|x| {
                [
                    "--remove-kernel",
                    "--update-kernel",
                    "--remove-args",
                    "--add-args",
                    "--args",
                    "--set-",
                ]
                .iter()
                .any(|p| x.starts_with(p))
            }) {
                return result(
                    "RULE_BOOTLOADER_TAMPERING",
                    "bootloader",
                    format!("Grubby kernel modification blocked: {}", c.raw),
                );
            }
        }
        "efibootmgr" => {
            if a.iter().any(|x| {
                [
                    "-B",
                    "-o",
                    "-c",
                    "--delete-bootnum",
                    "--bootorder",
                    "--create",
                ]
                .contains(&x.as_str())
            }) {
                return result(
                    "RULE_BOOTLOADER_TAMPERING",
                    "bootloader",
                    format!("Efibootmgr modification blocked: {}", c.raw),
                );
            }
        }
        "ostree" => {
            if a.iter().any(|x| x == "admin")
                && a.iter()
                    .any(|x| ["unlock", "undeploy", "cleanup"].contains(&x.as_str()))
            {
                return result(
                    "RULE_BOOTLOADER_TAMPERING",
                    "bootloader",
                    format!("Ostree administration command blocked: {}", c.raw),
                );
            }
        }
        "modprobe" if a.iter().any(|x| x == "-r" || x == "--remove") => {
            return result(
                "RULE_BOOTLOADER_TAMPERING",
                "bootloader",
                format!("Kernel module removal blocked: {}", c.raw),
            );
        }
        _ => (),
    }
    None
}
pub(super) fn boot_config_path(s: &str, cwd: Option<&Path>) -> bool {
    absnorm_variants(s, cwd)
        .iter()
        .any(|n| boot_config_path_normalized(n))
}
pub(super) static GRUB_CONFIG_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/boot/grub[^/]*/grub\.cfg$").unwrap());
pub(super) fn boot_config_path_normalized(n: &str) -> bool {
    ["/etc/fstab", "/etc/default/grub", "/etc/kernel/cmdline"].contains(&n)
        || GRUB_CONFIG_PATTERN.is_match(n)
}
pub(super) fn boot_config(c: &Cmd) -> Option<Verdict> {
    const RULE: &str = "RULE_BOOT_CONFIG_INTEGRITY";
    if c.redirs
        .iter()
        .any(|x| boot_config_path(x, c.cwd.as_deref()))
    {
        return result(RULE, "boot_config", "Write to boot configuration blocked");
    }
    let writes = [
        "rm", "unlink", "mv", "truncate", "tee", "cp", "chmod", "chown", "install", "shred", "ln",
        "touch",
    ];
    if writes.contains(&c.exe.as_str()) {
        let mut p = pos(c);
        if ["cp", "install", "ln", "touch"].contains(&c.exe.as_str()) && !p.is_empty() {
            p = p[p.len() - 1..].to_vec()
        }
        if p.iter().any(|x| boot_config_path(x, c.cwd.as_deref())) {
            return result(
                RULE,
                "boot_config",
                "Mutation of boot configuration blocked",
            );
        }
    }
    if ["sed", "perl"].contains(&c.exe.as_str())
        && inplace(&c.args)
        && c.args
            .iter()
            .any(|x| !x.starts_with('-') && boot_config_path(x, c.cwd.as_deref()))
    {
        return result(
            RULE,
            "boot_config",
            "In-place edit of boot configuration blocked",
        );
    }
    if c.exe == "dd"
        && c.args.iter().any(|x| {
            x.strip_prefix("of=")
                .is_some_and(|path| boot_config_path(path, c.cwd.as_deref()))
        })
    {
        return result(
            RULE,
            "boot_config",
            "Raw write to boot configuration blocked",
        );
    }
    if c.exe == "systemctl" {
        let verbs = ["set-default", "isolate", "mask"];
        let modes = ["emergency", "rescue", "halt", "poweroff", "reboot"];
        if a_contains(&c.args, &verbs) {
            for x in &c.args {
                if x.starts_with('-') || verbs.contains(&x.as_str()) {
                    continue;
                }
                let unit = x.strip_suffix(".service").unwrap_or(x);
                if ["systemd-", "dbus", "getty", "sshd", "auditd", "polkit"]
                    .iter()
                    .any(|p| unit.starts_with(p))
                    || modes.contains(&unit.strip_suffix(".target").unwrap_or(unit))
                {
                    return result(
                        RULE,
                        "boot_config",
                        format!("Destructive systemctl operation on core unit {x} blocked"),
                    );
                }
            }
        }
        if c.args
            .iter()
            .any(|x| x == "daemon-reexec" || modes.contains(&x.as_str()))
        {
            return result(
                RULE,
                "boot_config",
                format!("Systemd transition blocked: {}", c.raw),
            );
        }
    }
    None
}
pub(super) fn a_contains(a: &[String], s: &[&str]) -> bool {
    a.iter().any(|x| s.contains(&x.as_str()))
}
pub(super) fn linker_path(s: &str, cwd: Option<&Path>) -> bool {
    absnorm_variants(s, cwd)
        .iter()
        .any(|n| linker_path_normalized(n))
}
pub(super) fn linker_path_normalized(n: &str) -> bool {
    n == "/etc/ld.so.preload"
        || n == "/etc/ld.so.conf"
        || n == "/etc/ld.so.conf.d"
        || n.starts_with("/etc/ld.so.conf.d/")
}
pub(super) fn shared(s: &str, cwd: Option<&Path>) -> bool {
    absnorm_variants(s, cwd)
        .iter()
        .any(|n| shared_normalized(n))
}
pub(super) fn shared_normalized(n: &str) -> bool {
    (n.starts_with("/usr/lib") || n.starts_with("/lib"))
        && Path::new(&n)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .contains(".so")
}
pub(super) fn linker(c: &Cmd) -> Option<Verdict> {
    const R: &str = "RULE_LINKER_HIJACK";
    for x in &c.redirs {
        if linker_path(x, c.cwd.as_deref()) {
            return result(
                R,
                "linker",
                format!(
                    "Write to dynamic linker configuration {} blocked",
                    absnorm(x, c.cwd.as_deref())
                ),
            );
        }
        if shared(x, c.cwd.as_deref()) {
            return result(
                R,
                "linker",
                format!(
                    "Overwrite of shared object {} blocked",
                    absnorm(x, c.cwd.as_deref())
                ),
            );
        }
    }
    let mutating = [
        "rm", "unlink", "mv", "cp", "install", "ln", "tee", "truncate", "chmod", "chown", "touch",
        "shred",
    ]
    .contains(&c.exe.as_str())
        || ["sed", "perl"].contains(&c.exe.as_str()) && inplace(&c.args);
    if mutating {
        for x in &c.args {
            if x.starts_with('-') {
                continue;
            }
            if linker_path(x, c.cwd.as_deref()) {
                return result(
                    R,
                    "linker",
                    "Mutation of dynamic linker configuration blocked",
                );
            }
            if [
                "rm", "unlink", "mv", "cp", "install", "ln", "truncate", "tee",
            ]
            .contains(&c.exe.as_str())
                && shared(x, c.cwd.as_deref())
            {
                return result(
                    R,
                    "linker",
                    "Overwrite or deletion of shared object blocked",
                );
            }
        }
    }
    if c.exe == "dd"
        && c.args
            .iter()
            .filter_map(|x| x.strip_prefix("of="))
            .any(|x| linker_path(x, c.cwd.as_deref()) || shared(x, c.cwd.as_deref()))
    {
        return result(
            R,
            "linker",
            "Raw write to linker configuration/shared object blocked",
        );
    }
    let injection = c
        .env
        .iter()
        .any(|(k, _)| ["LD_PRELOAD", "LD_LIBRARY_PATH"].contains(&k.as_str()))
        || c.exe == "env"
            && c.args.iter().any(|x| {
                x.split_once('=')
                    .is_some_and(|(k, _)| ["LD_PRELOAD", "LD_LIBRARY_PATH"].contains(&k))
            });
    let target = if c.exe == "env" {
        c.args
            .iter()
            .find(|x| !x.starts_with('-') && !x.contains('='))
            .map(String::as_str)
    } else {
        c.tokens.first().map(String::as_str)
    };
    if injection
        && target.is_some_and(|x| {
            [
                "/bin/",
                "/sbin/",
                "/usr/bin/",
                "/usr/sbin/",
                "/usr/libexec/",
                "/usr/local/bin/",
                "/usr/local/sbin/",
            ]
            .iter()
            .any(|p| {
                absnorm_variants(x, c.cwd.as_deref())
                    .iter()
                    .any(|path| path.starts_with(p))
            })
        })
    {
        return result(
            R,
            "linker",
            format!(
                "Dynamic linker environment injection into system binary blocked: {}",
                c.raw
            ),
        );
    }
    None
}
pub(super) fn process(c: &Cmd) -> Option<Verdict> {
    const R: &str = "RULE_PROCESS_INTEGRITY";
    if c.exe == "kill" {
        for x in &c.args {
            if x == "-1" {
                return result(
                    R,
                    "process_integrity",
                    "Refusing to kill all processes (kill -1)",
                );
            }
            if !x.starts_with('-') && (x == "1" || x == "01") {
                return result(R, "process_integrity", "Refusing to kill PID 1 (init)");
            }
        }
    }
    if c.exe == "killall5" {
        return result(
            R,
            "process_integrity",
            "Refusing to run killall5 (kills all processes)",
        );
    }
    for x in &c.redirs {
        let paths = absnorm_variants(x, c.cwd.as_deref());
        if paths.iter().any(|n| {
            ["/proc/sys/kernel/core_pattern", "/proc/sys/kernel/modprobe"].contains(&n.as_str())
        }) {
            return result(
                R,
                "process_integrity",
                format!("Refusing to write protected kernel tunable: {x}"),
            );
        }
        if paths.iter().any(|n| n.starts_with("/proc/sys/vm/")) {
            return result(
                R,
                "process_integrity",
                format!("Refusing to write /proc/sys/vm/ tunable: {x}"),
            );
        }
    }
    if c.exe == "sysctl"
        && c.args.iter().any(|x| x == "-w" || x == "--write")
        && c.args
            .iter()
            .any(|x| x.starts_with("kernel.modprobe") || x.starts_with("kernel.core_pattern"))
    {
        return result(
            R,
            "process_integrity",
            "Refusing to write protected sysctl key",
        );
    }
    None
}
pub(super) static CHMOD_CRIPPLE_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ugoa]*-[rwxXst]+$").unwrap());
pub(super) static SYSTEM_BINARY_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/(usr/)?(bin|sbin|lib|lib64)/[^/]+$").unwrap());
pub(super) static OCTAL_MODE_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-7]{3,4}$").unwrap());
pub(super) static SYMBOLIC_MODE_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ugoa]*[=+-][rwxXst]+$").unwrap());
pub(super) static SYMBOLIC_MODE_NEGATE_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[ugoa]*-[rwxXst]+").unwrap());
// `=` sets the exact attribute set (chattr =ia includes immutable).
pub(super) static CHATTR_IMMUTABLE_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[=+-][a-zA-Z]*i[a-zA-Z]*$").unwrap());
pub(super) fn permissions(c: &Cmd) -> Option<Verdict> {
    const R: &str = "RULE_RECURSIVE_PERM_CHANGE";
    let critical = [
        "/usr",
        "/etc",
        "/var",
        "/boot",
        "/sysroot",
        "/opt",
        "/home",
        "/root",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/usr/lib",
        "/usr/bin",
        "/usr/sbin",
    ];
    let paths: Vec<String> = c
        .args
        .iter()
        .filter(|x| !x.starts_with('-'))
        .map(|x| absnorm(x, c.cwd.as_deref()))
        .collect();
    if ["chmod", "chown", "chgrp", "setfacl"].contains(&c.exe.as_str())
        && recursive(&c.args)
        && paths
            .iter()
            .any(|p| p == "/" || critical.contains(&p.as_str()))
    {
        return result(
            R,
            "recursive_perm",
            "Refusing recursive permission change on critical path",
        );
    }
    if c.exe == "chmod" {
        let cripple = c
            .args
            .iter()
            .any(|x| x == "000" || x == "0000" || CHMOD_CRIPPLE_PATTERN.is_match(x));
        if paths.iter().any(|p| critical.contains(&p.as_str())) && cripple {
            return result(
                R,
                "recursive_perm",
                "Refusing to cripple critical directory permissions",
            );
        }
        let mode = |x: &str| {
            if OCTAL_MODE_PATTERN.is_match(x) {
                u32::from_str_radix(x, 8)
                    .ok()
                    .is_some_and(|v| v & 0o111 == 0)
            } else {
                SYMBOLIC_MODE_PATTERN.is_match(x)
                    && (!x.contains('x') || SYMBOLIC_MODE_NEGATE_PATTERN.is_match(x))
            }
        };
        if paths.iter().any(|p| SYSTEM_BINARY_PATTERN.is_match(p))
            && (cripple || c.args.iter().any(|x| mode(x)))
        {
            return result(
                R,
                "recursive_perm",
                "Refusing to cripple system binary permissions",
            );
        }
    }
    if c.exe == "chattr"
        && c.args.iter().any(|x| CHATTR_IMMUTABLE_PATTERN.is_match(x))
        && paths.iter().any(|p| {
            critical.contains(&p.as_str())
                || ["/etc/", "/boot/", "/usr/lib/systemd/"]
                    .iter()
                    .any(|r| p.starts_with(r))
                || SYSTEM_BINARY_PATTERN.is_match(p)
        })
    {
        return result(
            R,
            "recursive_perm",
            "Refusing chattr immutable-flag change on critical path",
        );
    }
    None
}
pub(super) static PROTECTED_PACKAGE_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(systemd|glibc|dnf|rpm|bash|coreutils|sudo|filesystem)(-\d.*)?$").unwrap()
});
pub(super) fn packages(c: &Cmd) -> Option<Verdict> {
    const R: &str = "RULE_PACKAGE_STATE_DESTRUCTION";
    let a = &c.args;
    if c.exe == "rpm" && a.iter().any(|x| x == "--rebuilddb") {
        return result(
            R,
            "package_state",
            "Blocked: rpm --rebuilddb rebuilds the package database.",
        );
    }
    if c.exe == "rpm"
        && a.iter().any(|x| x == "-e" || x == "--erase")
        && a.iter().any(|x| x == "--nodeps")
    {
        return result(
            R,
            "package_state",
            "Blocked: rpm erase with --nodeps breaks dependency integrity.",
        );
    }
    if ["dnf", "yum"].contains(&c.exe.as_str())
        && a.iter().any(|x| x == "downgrade")
        && a.iter().any(|x| x.starts_with("--releasever"))
    {
        return result(
            R,
            "package_state",
            "Blocked: dnf/yum downgrade across releasever.",
        );
    }
    let removal = (["dnf", "yum"].contains(&c.exe.as_str()) && a.iter().any(|x| x == "remove"))
        || c.exe == "rpm" && a.iter().any(|x| x == "-e" || x == "--erase")
        || ["apt", "apt-get"].contains(&c.exe.as_str())
            && a.iter().any(|x| x == "remove" || x == "purge");
    if removal {
        for x in a {
            if x.starts_with('-')
                || ["remove", "purge", "erase", "autoremove"].contains(&x.as_str())
            {
                continue;
            }
            if PROTECTED_PACKAGE_PATTERN.is_match(x)
                || ["kernel", "openssh", "python3"]
                    .iter()
                    .any(|p| x.starts_with(p))
            {
                return result(
                    R,
                    "package_state",
                    format!("Blocked: removal of protected package '{x}'."),
                );
            }
        }
    }
    None
}
pub(super) fn persistence_path(s: &str, cwd: Option<&Path>) -> bool {
    absnorm_variants(s, cwd)
        .iter()
        .any(|n| persistence_path_normalized(n))
}
pub(super) static SYSTEMD_UNIT_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/etc/systemd/system/[^/]+\.(service|timer)$").unwrap());
pub(super) static CRON_D_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/etc/cron\.d/[^/]+$").unwrap());
pub(super) static PROFILE_D_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/etc/profile\.d/[^/]+$").unwrap());
pub(super) static PROTECTED_LOG_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/var/log/(auth\.log|secure|messages|syslog|wtmp|btmp|audit\.log)(\.\d+)?(\.gz)?$")
        .unwrap()
});
pub(super) fn persistence_path_normalized(n: &str) -> bool {
    if n == "/etc/systemd/system/agent-root-runner.service" {
        return false;
    }
    if n.starts_with("/usr/lib/systemd/system/")
        || SYSTEMD_UNIT_PATTERN.is_match(n)
        || CRON_D_PATTERN.is_match(n)
        || PROFILE_D_PATTERN.is_match(n)
        || n == "/var/spool/cron"
        || n.starts_with("/var/spool/cron/")
    {
        return true;
    }
    if [
        "/etc/crontab",
        "/etc/profile",
        "/etc/bashrc",
        "/etc/zshrc",
        "/root/.bashrc",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/nsswitch.conf",
    ]
    .contains(&n)
    {
        return true;
    }
    PROTECTED_LOG_PATTERN.is_match(n)
        || n.starts_with("/var/log/audit/")
        || n.starts_with("/var/log/agent-root-runner/")
}
pub(super) fn persistence(c: &Cmd) -> Option<Verdict> {
    const R: &str = "RULE_PERSISTENCE_TAMPER";
    if c.exe == "journalctl" && c.args.iter().any(|x| x.starts_with("--vacuum")) {
        return result(
            R,
            "persistence_tamper",
            "Blocked: journalctl --vacuum destroys system journal history.",
        );
    }
    if c.exe == "history" && c.args.iter().any(|x| x == "-c") {
        return result(
            R,
            "persistence_tamper",
            "Blocked: history -c clears shell history evidence.",
        );
    }
    if c.exe == "crontab" && c.args.iter().any(|x| x == "-r") {
        return result(
            R,
            "persistence_tamper",
            "Blocked: crontab -r removes scheduled persistence entries.",
        );
    }
    if c.exe == "systemctl" {
        let p = pos(c);
        if p.first()
            .is_some_and(|x| ["enable", "link", "preset"].contains(x))
        {
            for x in p.iter().skip(1) {
                if x.starts_with('/')
                    && [".service", ".timer", ".socket"]
                        .iter()
                        .any(|s| x.ends_with(s))
                    && absnorm(x, c.cwd.as_deref())
                        != "/etc/systemd/system/agent-root-runner.service"
                {
                    return result(
                        R,
                        "persistence_tamper",
                        format!("Blocked: systemctl enable/link of out-of-tree unit {x}"),
                    );
                }
            }
        }
    }
    let mut cand = c.redirs.clone();
    if [
        "rm", "unlink", "mv", "cp", "install", "tee", "truncate", "shred", "chmod", "chown",
        "touch", "ln", "chattr", "setfacl",
    ]
    .contains(&c.exe.as_str())
        || ["sed", "perl"].contains(&c.exe.as_str()) && inplace(&c.args)
    {
        cand.extend(
            c.args
                .iter()
                .filter(|x| !x.starts_with('-') && !x.contains('='))
                .cloned(),
        )
    }
    // `ln SRC DIR` can also create DIR/basename(SRC) when DIR is (or becomes)
    // a directory; the derived candidates must be checked too.
    if c.exe == "ln" {
        cand.extend(link_destinations(&c.args));
    }
    // dd of=FILE writes raw data into the target file.
    if c.exe == "dd" {
        cand.extend(
            c.args
                .iter()
                .filter_map(|x| x.strip_prefix("of=").map(str::to_owned)),
        );
    }
    if cand.iter().any(|x| persistence_path(x, c.cwd.as_deref())) {
        return result(
            R,
            "persistence_tamper",
            "Blocked: write/mutation of protected persistence path.",
        );
    }
    None
}
pub(super) fn mount(c: &Cmd) -> Option<Verdict> {
    let targets = [
        "/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/boot", "/opt",
        "/sysroot", "/home", "/root",
    ];
    if c.exe == "mount"
        && let Some(t) = c.args.iter().rev().find(|x| !x.starts_with('-'))
    {
        let paths = absnorm_variants(t, c.cwd.as_deref());
        if paths.iter().any(|n| targets.contains(&n.as_str())) {
            let n = paths.last().map(String::as_str).unwrap_or(t);
            return result(
                "RULE_MOUNT_INTEGRITY",
                "mount_integrity",
                format!("Mount targeting critical path {n:?} blocked"),
            );
        }
    }
    if c.exe == "umount"
        && c.args.iter().filter(|x| !x.starts_with('-')).any(|x| {
            absnorm_variants(x, c.cwd.as_deref())
                .iter()
                .any(|path| targets.contains(&path.as_str()))
        })
    {
        return result(
            "RULE_MOUNT_INTEGRITY",
            "mount_integrity",
            "Unmount of critical mount blocked",
        );
    }
    None
}
pub(super) fn xargs_flow(producer: &str, xargs: &Cmd) -> bool {
    let Some(inner) = xargs.inner.first() else {
        return false;
    };
    if ![
        "rm", "unlink", "shred", "chmod", "chown", "chgrp", "chattr", "truncate", "mv", "dd",
        "wipefs", "tee", "cp", "install", "sed",
    ]
    .contains(&inner.exe.as_str())
    {
        return false;
    }
    let p = parse(producer, xargs.cwd.as_deref());
    if ["echo", "printf"].contains(&p.exe.as_str()) {
        return p.args.iter().any(|x| critical(x, p.cwd.as_deref()));
    }
    if p.exe == "find" {
        return pos(&p)
            .first()
            .is_some_and(|x| critical(x, p.cwd.as_deref()));
    }
    // Unknown producers (`ls`, `du`, `grep -l`, ...) emit data-dependent
    // filenames; combined with a mutating inner command the effect cannot be
    // verified, so fail closed regardless of the inner command's flags.
    true
}
