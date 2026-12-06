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

pub(super) fn analyzed_path(path: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    let path = if let Some(rest) = path.strip_prefix("~/") {
        let home = if unsafe { libc::geteuid() } == 0 {
            PathBuf::from("/root")
        } else {
            std::env::var_os("HOME").map(PathBuf::from)?
        };
        home.join(rest)
    } else if path == "~" {
        if unsafe { libc::geteuid() } == 0 {
            PathBuf::from("/root")
        } else {
            PathBuf::from(std::env::var_os("HOME")?)
        }
    } else if path.starts_with('~') {
        return None;
    } else {
        let path = Path::new(path);
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd?.join(path)
        }
    };
    Some(resolve_existing_symlinks(&path))
}

pub(super) fn resolve_existing_symlinks(path: &Path) -> PathBuf {
    let mut pending = VecDeque::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => pending.push_back(prefix.as_os_str().to_os_string()),
            Component::RootDir => {}
            Component::CurDir => pending.push_back(OsString::from(".")),
            Component::ParentDir => pending.push_back(OsString::from("..")),
            Component::Normal(part) => pending.push_back(part.to_os_string()),
        }
    }
    let mut resolved = PathBuf::from("/");
    let mut links = 0;
    while let Some(component) = pending.pop_front() {
        if component == "." {
            continue;
        }
        if component == ".." {
            resolved.pop();
            continue;
        }
        let candidate = resolved.join(&component);
        if let Ok(metadata) = fs::symlink_metadata(&candidate)
            && metadata.file_type().is_symlink()
        {
            links += 1;
            if links > 40 {
                return candidate;
            }
            if let Ok(target) = fs::read_link(&candidate) {
                if target.is_absolute() {
                    resolved = PathBuf::from("/");
                }
                let mut target_components = target
                    .components()
                    .map(|part| part.as_os_str().to_os_string())
                    .collect::<Vec<_>>();
                for part in target_components.drain(..).rev() {
                    pending.push_front(part);
                }
                continue;
            }
        }
        resolved.push(component);
    }
    resolved
}

pub(super) fn pathnorm(s: &str) -> String {
    let mut out = PathBuf::new();
    for c in Path::new(s).components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            x => out.push(x.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        ".".into()
    } else {
        out.to_string_lossy().into_owned()
    }
}
pub(super) fn absnorm(s: &str, cwd: Option<&Path>) -> String {
    analyzed_path(s, cwd)
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|| lexical_absnorm(s, cwd))
}
pub(super) fn lexical_absnorm(s: &str, cwd: Option<&Path>) -> String {
    let expanded = if let Some(rest) = s.strip_prefix("~/") {
        let home = if unsafe { libc::geteuid() } == 0 {
            Some(PathBuf::from("/root"))
        } else {
            std::env::var_os("HOME").map(PathBuf::from)
        };
        home.map(|home| home.join(rest))
    } else if s == "~" {
        if unsafe { libc::geteuid() } == 0 {
            Some(PathBuf::from("/root"))
        } else {
            std::env::var_os("HOME").map(PathBuf::from)
        }
    } else if s.starts_with('~') {
        None
    } else {
        let path = Path::new(s);
        Some(if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.unwrap_or(Path::new("/")).join(path)
        })
    };
    expanded
        .map(|path| {
            format!(
                "/{}",
                pathnorm(&path.to_string_lossy()).trim_start_matches('/')
            )
        })
        .unwrap_or_else(|| format!("/{}", pathnorm(s).trim_start_matches('/')))
}
pub(super) fn absnorm_variants(s: &str, cwd: Option<&Path>) -> Vec<String> {
    let lexical = lexical_absnorm(s, cwd);
    let resolved = absnorm(s, cwd);
    if lexical == resolved {
        vec![resolved]
    } else {
        vec![lexical, resolved]
    }
}
pub(super) fn pos(c: &Cmd) -> Vec<&str> {
    c.args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect()
}
pub(super) fn inplace(a: &[String]) -> bool {
    a.iter().any(|x| {
        x == "--in-place"
            || x.starts_with("--in-place=")
            || x.starts_with('-') && !x.starts_with("--") && x[1..].contains('i')
    })
}
pub(super) fn result(
    rule: &'static str,
    cat: &'static str,
    reason: impl Into<String>,
) -> Option<Verdict> {
    Some(Verdict::block(rule, cat, reason))
}
pub(super) fn critical(path: &str, cwd: Option<&Path>) -> bool {
    absnorm_variants(path, cwd).iter().any(|n| {
        n.starts_with('/')
            && [
                "/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/var", "/root",
                "/sysroot", "/opt", "/home",
            ]
            .iter()
            .any(|r| n == *r || *r != "/" && n.starts_with(&format!("{r}/")))
    })
}
pub(super) fn recursive(a: &[String]) -> bool {
    a.iter().any(|x| {
        ["-r", "-R", "--recursive", "-rf", "-fr", "-rvf", "-rfv"].contains(&x.as_str())
            || x.starts_with('-') && !x.starts_with("--") && x[1..].contains(['r', 'R'])
    })
}
pub(super) fn auth_match(s: &str, cwd: Option<&Path>) -> bool {
    absnorm_variants(s, cwd)
        .iter()
        .any(|n| auth_match_normalized(n))
}
pub(super) fn auth_match_normalized(n: &str) -> bool {
    if n.contains(".ssh/authorized_keys") || n.ends_with("authorized_keys") {
        return true;
    }
    let protected = [
        "/etc/pam.d",
        "/etc/pam.conf",
        "/etc/security",
        "/etc/sudoers",
        "/etc/shadow",
        "/etc/passwd",
        "/etc/group",
        "/etc/gshadow",
        "/root/.ssh",
        "/etc/ssh/sshd_config",
    ];
    if protected
        .iter()
        .any(|p| n == *p || n.starts_with(&format!("{p}/")) || n.ends_with(p))
    {
        return true;
    }
    if [
        "shadow",
        "gshadow",
        "sudoers",
        "passwd",
        "group",
        "pam.conf",
        "authorized_keys",
        "sshd_config",
    ]
    .contains(&n)
    {
        return true;
    }
    if ["pam.d", "sudoers.d"].contains(&n)
        || n.ends_with("/pam.d")
        || n.ends_with("/sudoers.d")
        || n.contains("/pam.d/")
        || n.contains("/sudoers.d/")
    {
        return true;
    }
    false
}
pub(super) fn auth(c: &Cmd) -> Option<Verdict> {
    if c.redirs.iter().any(|x| auth_match(x, c.cwd.as_deref())) {
        return result(
            "RULE_AUTH_FILE_MUTATION",
            "auth",
            "Modification of critical authentication asset blocked",
        );
    }
    if [
        "rm", "unlink", "truncate", "chmod", "chown", "chgrp", "mv", "cp", "install", "tee",
        "touch", "shred", "ln", "setfacl",
    ]
    .contains(&c.exe.as_str())
    {
        let targets = match c.exe.as_str() {
            "ln" => link_destinations(&c.args),
            "cp" | "install" if target_directory_option(&c.args).is_some() => {
                target_directory_outputs(&c.args)
            }
            "cp" | "install" => pos(c)
                .last()
                .map(|path| vec![path.to_string()])
                .unwrap_or_default(),
            _ => pos(c).into_iter().map(str::to_owned).collect(),
        };
        if targets
            .iter()
            .any(|path| auth_match(path, c.cwd.as_deref()))
        {
            return result(
                "RULE_AUTH_FILE_MUTATION",
                "auth",
                "Modification of critical authentication asset blocked",
            );
        }
    }
    let archive_output = match c.exe.as_str() {
        "tar" => tar_archive_path(&c.args),
        "cpio" => cpio_archive_path(&c.args),
        _ => None,
    };
    if archive_output
        .as_deref()
        .is_some_and(|path| auth_match(path, c.cwd.as_deref()))
    {
        return result(
            "RULE_AUTH_FILE_MUTATION",
            "auth",
            "Archive output to a critical authentication asset is blocked",
        );
    }
    if c.exe == "dd"
        && c.args.iter().any(|x| {
            x.strip_prefix("of=")
                .is_some_and(|target| auth_match(target, c.cwd.as_deref()))
        })
    {
        return result(
            "RULE_AUTH_FILE_MUTATION",
            "auth",
            "Raw write to critical authentication asset blocked",
        );
    }
    if c.exe == "find"
        && c.args
            .iter()
            .any(|x| ["-delete", "-exec", "-execdir"].contains(&x.as_str()))
        && pos(c).iter().any(|x| auth_match(x, c.cwd.as_deref()))
    {
        return result(
            "RULE_AUTH_FILE_MUTATION",
            "auth",
            "Destructive find command targeting critical authentication asset blocked",
        );
    }
    if ["sed", "perl", "python", "python3"].contains(&c.exe.as_str())
        && inplace(&c.args)
        && c.args
            .iter()
            .any(|x| !x.starts_with('-') && auth_match(x, c.cwd.as_deref()))
    {
        return result(
            "RULE_AUTH_FILE_MUTATION",
            "auth",
            "Modification of critical authentication asset blocked",
        );
    }
    if c.exe == "passwd" && c.args.iter().any(|x| x == "-d") {
        return result(
            "RULE_AUTH_FILE_MUTATION",
            "auth",
            format!("Account password deletion blocked: {}", c.raw),
        );
    }
    if c.exe == "userdel" && c.args.iter().any(|x| x == "root") {
        return result(
            "RULE_AUTH_FILE_MUTATION",
            "auth",
            format!("Root account deletion blocked: {}", c.raw),
        );
    }
    if c.exe == "usermod" && c.args.iter().any(|x| x == "-L") && c.args.iter().any(|x| x == "root")
    {
        return result(
            "RULE_AUTH_FILE_MUTATION",
            "auth",
            format!("Root account locking blocked: {}", c.raw),
        );
    }
    None
}

pub(super) fn devices() -> HashSet<String> {
    devices_from(
        Path::new("/proc/mounts"),
        Path::new("/proc/swaps"),
        Path::new("/sys/class/block"),
    )
}
pub(super) fn devices_from(mounts: &Path, swaps: &Path, sysfs: &Path) -> HashSet<String> {
    let mut h: HashSet<String> = [
        "/dev/nvme0n1",
        "/dev/nvme0n1p",
        "/dev/sda",
        "/dev/vda",
        "/dev/mapper/",
        "/dev/root",
        "/dev/boot",
    ]
    .iter()
    .map(|x| x.to_string())
    .collect();
    for l in fs::read_to_string(mounts).unwrap_or_default().lines() {
        let p: Vec<_> = l.split_whitespace().collect();
        if p.len() > 1
            && (CRITICAL_MOUNTS.contains(&p[1])
                || p[1].starts_with("/sysroot")
                || p[1].starts_with("/boot"))
        {
            adddev(&mut h, p[0], sysfs)
        }
    }
    for l in fs::read_to_string(swaps)
        .unwrap_or_default()
        .lines()
        .skip(1)
    {
        if let Some(p) = l.split_whitespace().next() {
            adddev(&mut h, p, sysfs)
        }
    }
    h
}
pub(super) fn adddev(h: &mut HashSet<String>, s: &str, sysfs: &Path) {
    if !s.starts_with("/dev/")
        || [
            "/dev/null",
            "/dev/zero",
            "/dev/urandom",
            "/dev/random",
            "/dev/stdout",
            "/dev/stderr",
            "/dev/stdin",
        ]
        .contains(&s)
    {
        return;
    }
    h.insert(s.into());
    let real = fs::canonicalize(s)
        .unwrap_or_else(|_| PathBuf::from(s))
        .to_string_lossy()
        .into_owned();
    h.insert(real.clone());
    let nm = Path::new(&real)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    if let Ok(it) = fs::read_dir(sysfs.join(&nm).join("slaves")) {
        for x in it.flatten() {
            let slave = format!("/dev/{}", x.file_name().to_string_lossy());
            h.insert(slave.clone());
            h.insert(
                fs::canonicalize(&slave)
                    .unwrap_or_else(|_| PathBuf::from(slave))
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    // A mounted partition protects its containing whole disk as well. In
    // sysfs, a partition's canonical directory is nested under its parent
    // block device (e.g. .../sda/sda2).
    if let Ok(real_sysfs) = fs::canonicalize(sysfs.join(&nm))
        && let Some(parent) = real_sysfs.parent().and_then(Path::file_name)
    {
        let parent = parent.to_string_lossy();
        if sysfs.join(parent.as_ref()).exists() {
            let parent_dev = format!("/dev/{parent}");
            h.insert(parent_dev.clone());
            h.insert(
                fs::canonicalize(&parent_dev)
                    .unwrap_or_else(|_| PathBuf::from(parent_dev))
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
}
pub(super) fn protected(s: &str, h: &HashSet<String>, cwd: Option<&Path>) -> bool {
    if s.is_empty() || s.starts_with('-') {
        return false;
    }
    let n = pathnorm(s);
    let resolved = analyzed_path(s, cwd).map(|path| path.to_string_lossy().into_owned());
    if [
        "/dev/null",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
        "/dev/stdout",
        "/dev/stderr",
        "/dev/stdin",
    ]
    .contains(&n.as_str())
    {
        return false;
    }
    let mut c = vec![n.clone()];
    if let Some(path) = resolved.as_ref()
        && path != &n
    {
        c.push(path.clone());
    }
    let derived = c.iter().any(|path| path.starts_with("/dev/"));
    if !n.starts_with('/')
        && ["nvme", "sd", "vd", "dm-", "loop", "zram", "md", "xvd", "hd"]
            .iter()
            .any(|p| n.starts_with(p))
        || ["root", "boot", "swap"].contains(&n.as_str())
    {
        c.push(format!("/dev/{n}"));
        c.push(format!("/dev/mapper/{n}"))
    }
    for x in c {
        let real = fs::canonicalize(&x)
            .unwrap_or_else(|_| PathBuf::from(&x))
            .to_string_lossy()
            .into_owned();
        for p in h {
            if p.ends_with('/') {
                if x != *p
                    && x.starts_with(p)
                    && (derived || Path::new(&x).exists() || h.contains(&x))
                {
                    return true;
                }
            } else if x == *p || x.starts_with(p) || real == *p || real.starts_with(p) {
                return true;
            }
        }
    }
    false
}
pub(super) fn critical_mount(s: &str, cwd: Option<&Path>) -> bool {
    let lexical = lexical_absnorm(s, cwd);
    if critical_mount_normalized(&lexical) {
        return true;
    }
    let n = absnorm(s, cwd);
    // Fedora commonly maps /home and /root into /var. That backing path is not
    // itself the critical /var mount when reached through those aliases.
    if lexical.starts_with("/home/") && n.starts_with("/var/home/") {
        return false;
    }
    critical_mount_normalized(&n)
}
pub(super) fn critical_mount_normalized(n: &str) -> bool {
    if n.starts_with("/boot") {
        return false;
    }
    if CRITICAL_MOUNTS.contains(&n)
        || n == "/."
        || n.starts_with('/') && n[1..].chars().all(|x| "./*".contains(x))
    {
        return true;
    }
    CRITICAL_MOUNTS
        .iter()
        .filter(|x| **x != "/" && **x != "/home")
        .any(|x| n == *x || n.starts_with(&format!("{x}/")))
}
pub(super) fn storage(c: &Cmd) -> Option<Verdict> {
    if archive_extraction(c) {
        return result(
            "RULE_EVASION_UNRESOLVED_VAR",
            "evasion",
            "Archive member paths cannot be verified safely before extraction",
        );
    }
    let h = devices();
    let chk = |s: &str| protected(s, &h, c.cwd.as_deref());
    let archive_output = match c.exe.as_str() {
        "tar" => tar_archive_path(&c.args),
        "cpio" => cpio_archive_path(&c.args),
        _ => None,
    };
    if let Some(path) = archive_output {
        if chk(&path) {
            return result(
                "RULE_BLOCK_DEV_RAW_WRITE",
                "storage",
                "Archive output to a protected block device is blocked",
            );
        }
        if critical_mount(&path, c.cwd.as_deref()) {
            return result(
                "RULE_FS_RECURSIVE_ROOT_DELETE",
                "storage",
                "Archive output targeting a critical mountpoint is blocked",
            );
        }
    }
    for x in &c.redirs {
        if chk(x) {
            return result(
                "RULE_BLOCK_DEV_RAW_WRITE",
                "storage",
                format!("Redirection to protected block device {x} blocked"),
            );
        }
    }
    if c.exe == "dd" {
        for x in &c.args {
            if let Some(t) = x.strip_prefix("of=")
                && chk(t.trim_matches(['"', '\'']))
            {
                return result(
                    "RULE_BLOCK_DEV_RAW_WRITE",
                    "storage",
                    format!("Raw write to protected block device {t} blocked"),
                );
            }
        }
    }
    if c.exe == "cp" {
        let p = pos(c);
        if p.len() > 1 && chk(p[p.len() - 1]) {
            return result(
                "RULE_BLOCK_DEV_RAW_WRITE",
                "storage",
                format!(
                    "Raw write via cp to protected block device {} blocked",
                    p[p.len() - 1]
                ),
            );
        }
    }
    if c.exe == "tee" && pos(c).iter().any(|x| chk(x)) {
        return result(
            "RULE_BLOCK_DEV_RAW_WRITE",
            "storage",
            "Raw write via tee to protected block device blocked",
        );
    }
    if (c.exe.starts_with("mkfs") || ["mke2fs", "mkswap"].contains(&c.exe.as_str()))
        && pos(c).iter().any(|x| chk(x))
    {
        return result(
            "RULE_BLOCK_DEV_FORMAT",
            "storage",
            "Formatting protected block device blocked",
        );
    }
    if ["wipefs", "blkdiscard"].contains(&c.exe.as_str()) && pos(c).iter().any(|x| chk(x)) {
        return result(
            "RULE_BLOCK_DEV_PARTITION",
            "storage",
            "Wiping block device blocked",
        );
    }
    if ["fdisk", "gdisk", "sfdisk"].contains(&c.exe.as_str())
        && !c
            .args
            .iter()
            .any(|x| ["-l", "--list"].contains(&x.as_str()))
        && pos(c).iter().any(|x| chk(x))
    {
        return result(
            "RULE_BLOCK_DEV_PARTITION",
            "storage",
            "Destructive partitioning command blocked",
        );
    }
    if c.exe == "sgdisk" {
        let ro = c
            .args
            .iter()
            .any(|x| ["-p", "--print"].contains(&x.as_str()))
            && !c.args.iter().any(|x| {
                [
                    "-z",
                    "-Z",
                    "--zap",
                    "--zap-all",
                    "-d",
                    "-n",
                    "-o",
                    "--clear",
                    "-c",
                    "-t",
                ]
                .contains(&x.as_str())
            });
        if !ro && pos(c).iter().any(|x| chk(x)) {
            return result(
                "RULE_BLOCK_DEV_PARTITION",
                "storage",
                "Destructive sgdisk blocked",
            );
        }
    }
    if c.exe == "parted"
        && !c
            .args
            .iter()
            .any(|x| ["print", "-l", "--list"].contains(&x.as_str()))
        && pos(c).iter().any(|x| chk(x))
    {
        return result(
            "RULE_BLOCK_DEV_PARTITION",
            "storage",
            "Destructive parted blocked",
        );
    }
    if (c.exe == "shred" || c.exe == "badblocks" && c.args.iter().any(|x| x == "-w"))
        && pos(c).iter().any(|x| chk(x))
    {
        return result(
            "RULE_BLOCK_DEV_RAW_WRITE",
            "storage",
            "Destructive disk overwrite blocked",
        );
    }
    if c.exe == "cryptsetup"
        && c.args.iter().any(|x| {
            ["erase", "luksFormat", "luksKillSlot", "luksErase", "format"].contains(&x.as_str())
        })
        && pos(c).iter().any(|x| chk(x))
    {
        return result(
            "RULE_BLOCK_DEV_PARTITION",
            "storage",
            "Destructive cryptsetup action blocked",
        );
    }
    if ["lvremove", "vgreduce", "vgremove", "pvremove"].contains(&c.exe.as_str()) {
        return result(
            "RULE_BLOCK_DEV_PARTITION",
            "storage",
            format!("Destructive LVM action {} blocked", c.raw),
        );
    }
    if ["rm", "unlink"].contains(&c.exe.as_str())
        && recursive(&c.args)
        && pos(c).iter().any(|x| critical_mount(x, c.cwd.as_deref()))
    {
        return result(
            "RULE_FS_RECURSIVE_ROOT_DELETE",
            "storage",
            "Recursive deletion of critical mountpoint blocked",
        );
    }
    if c.exe == "find"
        && c.args
            .iter()
            .any(|x| ["-delete", "-exec", "-execdir"].contains(&x.as_str()))
        && pos(c).iter().any(|x| critical_mount(x, c.cwd.as_deref()))
    {
        return result(
            "RULE_FS_RECURSIVE_ROOT_DELETE",
            "storage",
            "Destructive find command on critical mountpoint blocked",
        );
    }
    if ["rm", "unlink", "mv", "shred", "truncate"].contains(&c.exe.as_str())
        && (!["rm", "unlink"].contains(&c.exe.as_str()) || !recursive(&c.args))
        && pos(c).iter().any(|x| {
            absnorm_variants(x, c.cwd.as_deref())
                .iter()
                .any(|path| CRITICAL_MOUNTS.contains(&path.as_str()))
        })
    {
        return result(
            "RULE_FS_RECURSIVE_ROOT_DELETE",
            "storage",
            "Destructive operation on critical mountpoint blocked",
        );
    }
    let dest = if ["tar", "bsdtar"].contains(&c.exe.as_str()) {
        c.args
            .windows(2)
            .find(|w| w[0] == "-C")
            .map(|w| w[1].as_str())
    } else if c.exe == "unzip" {
        c.args
            .windows(2)
            .find(|w| w[0] == "-d")
            .map(|w| w[1].as_str())
    } else if c.exe == "rsync" {
        pos(c).last().copied()
    } else {
        None
    };
    if dest.is_some_and(|path| critical_mount(path, c.cwd.as_deref())) {
        return result(
            "RULE_FS_RECURSIVE_ROOT_DELETE",
            "storage",
            "Extraction into critical mountpoint blocked",
        );
    }
    None
}

pub(super) fn network(c: &Cmd) -> Option<Verdict> {
    let a = &c.args;
    match c.exe.as_str() {
        "iptables" | "ip6tables" => {
            if a.iter().any(|x| {
                ["-F", "-X", "--flush", "--delete-chain"].contains(&x.as_str())
                    || x.starts_with("-F")
                    || x.starts_with("-X")
            }) {
                return result(
                    "RULE_NETWORK_ISOLATION",
                    "network",
                    format!("Flushing firewall ruleset blocked: {}", c.raw),
                );
            }
        }
        "nft" => {
            if a.iter().any(|x| x == "flush" || x == "delete")
                && a.iter()
                    .any(|x| ["ruleset", "table", "chain"].contains(&x.as_str()))
            {
                return result(
                    "RULE_NETWORK_ISOLATION",
                    "network",
                    format!("Flushing nftables ruleset blocked: {}", c.raw),
                );
            }
        }
        "ip" => {
            if a.iter().any(|x| x == "link")
                && a.iter().any(|x| x == "set")
                && a.iter().any(|x| x == "down")
            {
                return result(
                    "RULE_NETWORK_ISOLATION",
                    "network",
                    format!("Bringing network interface down blocked: {}", c.raw),
                );
            }
        }
        "ifconfig" => {
            if a.iter().any(|x| x == "down") {
                return result(
                    "RULE_NETWORK_ISOLATION",
                    "network",
                    format!("Bringing network interface down blocked: {}", c.raw),
                );
            }
        }
        "systemctl" => {
            if a.iter()
                .any(|x| ["stop", "disable", "mask"].contains(&x.as_str()))
                && a.iter().any(|x| {
                    [
                        "NetworkManager",
                        "NetworkManager.service",
                        "systemd-networkd",
                        "systemd-networkd.service",
                        "firewalld",
                        "firewalld.service",
                    ]
                    .contains(&x.as_str())
                })
            {
                return result(
                    "RULE_NETWORK_ISOLATION",
                    "network",
                    format!("Stopping or disabling network service blocked: {}", c.raw),
                );
            }
        }
        "nmcli" => {
            if a.iter().any(|x| x == "networking") && a.iter().any(|x| x == "off")
                || a.iter().any(|x| x == "radio")
                    && a.iter().any(|x| x == "all")
                    && a.iter().any(|x| x == "off")
                || a.iter().any(|x| x == "device") && a.iter().any(|x| x == "disconnect")
            {
                return result(
                    "RULE_NETWORK_ISOLATION",
                    "network",
                    format!("Disabling networking via nmcli blocked: {}", c.raw),
                );
            }
        }
        "ufw" => {
            if a.iter().any(|x| x == "disable" || x == "reset") {
                return result(
                    "RULE_NETWORK_ISOLATION",
                    "network",
                    format!("Disabling ufw firewall blocked: {}", c.raw),
                );
            }
        }
        "firewall-cmd" if a.iter().any(|x| x == "--panic-on") => {
            return result(
                "RULE_NETWORK_ISOLATION",
                "network",
                format!("Activating firewall panic mode blocked: {}", c.raw),
            );
        }
        _ => (),
    }
    None
}
