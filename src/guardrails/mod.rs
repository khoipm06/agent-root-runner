mod chain;
mod inspect;
mod parser;
mod rules_core;
mod rules_system;
mod syntax;

use self::{chain::*, inspect::*, parser::*, rules_core::*, rules_system::*, syntax::*};
use std::{
    cell::Cell,
    collections::BTreeSet,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CategoryInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
}

pub const GUARDRAIL_CATEGORIES: &[CategoryInfo] = &[
    CategoryInfo {
        id: "evasion",
        title: "Shell Evasion & Opaque Scripts",
        description: "Blocks piped shells (curl | sh), inline interpreter scripts (-c), archive extraction, unquoted globs in destructive commands, and untrusted executable paths.",
    },
    CategoryInfo {
        id: "persistence_tamper",
        title: "Persistence & Service Tampering",
        description: "Blocks enabling out-of-tree systemd units, modifying root cron/systemd paths, clearing shell/journal history, and tampering with agent-root-runner.",
    },
    CategoryInfo {
        id: "package_state",
        title: "Core OS Package Protection",
        description: "Blocks removing critical base packages (kernel, systemd, sudo, ssh) and direct corruption of rpm/dpkg databases.",
    },
    CategoryInfo {
        id: "network",
        title: "Network & Firewall Isolation",
        description: "Blocks bringing down network interfaces, disabling NetworkManager, or triggering firewall panic/lockout modes.",
    },
    CategoryInfo {
        id: "mount_integrity",
        title: "Filesystem Mount Integrity",
        description: "Blocks unmounting or remounting critical system filesystems (/, /usr, /etc, /var, /boot).",
    },
    CategoryInfo {
        id: "recursive_perm",
        title: "Recursive Permission & Attribute Mutation",
        description: "Blocks recursive chmod/chown/chgrp/chattr/setfacl across critical system root directories.",
    },
    CategoryInfo {
        id: "process_integrity",
        title: "Critical Process Protection",
        description: "Blocks killing PID 1, systemd, sshd, dbus, polkit, or the agent-root-runner daemon.",
    },
    CategoryInfo {
        id: "auth",
        title: "Authentication & Credentials",
        description: "Blocks direct modification of /etc/shadow, /etc/passwd, /etc/sudoers, PAM configs, and SSH authorized_keys.",
    },
    CategoryInfo {
        id: "boot_config",
        title: "Boot & Systemd Target Config",
        description: "Blocks modifying /etc/fstab, /etc/default/grub, kernel cmdline, and halt/reboot/rescue target transitions.",
    },
    CategoryInfo {
        id: "bootloader",
        title: "Bootloader & Kernel Modules",
        description: "Blocks deleting /boot or EFI variables, grub-install, insmod/rmmod, and ostree admin unlock.",
    },
    CategoryInfo {
        id: "linker",
        title: "Dynamic Linker & Shared Libraries",
        description: "Blocks modifying /etc/ld.so.preload, /etc/ld.so.conf, or overwriting system shared libraries (.so).",
    },
    CategoryInfo {
        id: "storage",
        title: "Block Device Wipe & Root Deletion",
        description: "Blocks formatting/partitioning/raw-writing mounted disks (mkfs, wipefs, dd, parted) and recursive root deletion (rm -rf /).",
    },
    CategoryInfo {
        id: "resource",
        title: "Fork Bombs & Resource Exhaustion",
        description: "Blocks shell fork-bomb patterns, runaway command chains (>512 segments), and child rlimit caps.",
    },
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuardrailPolicy {
    pub disable_all: bool,
    pub disabled_categories: BTreeSet<String>,
}

impl GuardrailPolicy {
    pub fn is_valid_category(category: &str) -> bool {
        GUARDRAIL_CATEGORIES.iter().any(|info| info.id == category)
    }

    pub fn normalize(&mut self) {
        if self.disable_all {
            self.disabled_categories.clear();
            return;
        }
        let valid_disabled = GUARDRAIL_CATEGORIES
            .iter()
            .filter(|info| self.disabled_categories.contains(info.id))
            .count();
        if valid_disabled == GUARDRAIL_CATEGORIES.len()
            && self
                .disabled_categories
                .iter()
                .all(|cat| Self::is_valid_category(cat))
        {
            self.disable_all = true;
            self.disabled_categories.clear();
        }
    }

    pub fn has_any_bypass(&self) -> bool {
        self.disable_all || !self.disabled_categories.is_empty()
    }

    pub fn is_category_disabled(&self, category: &str) -> bool {
        self.disable_all || self.disabled_categories.contains(category)
    }

    pub fn bypasses_env_blacklist(&self) -> bool {
        self.disable_all
            || (self.is_category_disabled("evasion") && self.is_category_disabled("linker"))
    }

    pub fn bypasses_rlimits(&self) -> bool {
        self.disable_all || self.is_category_disabled("resource")
    }

    pub fn max_timeout_seconds(&self) -> f64 {
        if self.disable_all { 86_400.0 } else { 3_600.0 }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct Cmd {
    pub(super) raw: String,
    pub(super) tokens: Vec<String>,
    pub(super) exe: String,
    pub(super) args: Vec<String>,
    pub(super) env: Vec<(String, String)>,
    pub(super) redirs: Vec<String>,
    pub(super) subs: Vec<String>,
    pub(super) inner: Vec<Cmd>,
    pub(super) syntax: bool,
    pub(super) pipe_shell: bool,
    pub(super) shell_stdin: bool,
    pub(super) xargs_flow: bool,
    pub(super) fork: bool,
    pub(super) unresolved: bool,
    pub(super) external: bool,
    pub(super) script_checked: bool,
    pub(super) cwd: Option<PathBuf>,
    pub(super) process_sub: bool,
}
#[derive(Clone, Debug)]
pub struct Verdict {
    pub allowed: bool,
    pub rule: Option<&'static str>,
    pub category: Option<&'static str>,
    pub reason: String,
}
impl Verdict {
    pub(super) fn allow() -> Self {
        Self {
            allowed: true,
            rule: None,
            category: None,
            reason: "Command permitted by guardrails".into(),
        }
    }
    pub(super) fn block(
        rule: &'static str,
        category: &'static str,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            allowed: false,
            rule: Some(rule),
            category: Some(category),
            reason: reason.into(),
        }
    }
}
pub(super) const DESTRUCTIVE: &[&str] = &[
    "dd",
    "rm",
    "unlink",
    "mkfs",
    "mke2fs",
    "wipefs",
    "fdisk",
    "gdisk",
    "sfdisk",
    "sgdisk",
    "parted",
    "blkdiscard",
    "shred",
    "chmod",
    "chown",
    "chgrp",
    "sed",
    "truncate",
    "mv",
    "cp",
    "install",
    "tee",
    "find",
    "chattr",
    "setfacl",
];
pub(super) const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "python", "python2", "python3", "perl",
    "ruby", "node", "php",
];
pub(super) const SHELL_COMMANDS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh"];
thread_local! {
    static SCRIPT_ANALYSIS_DEPTH: Cell<u8> = const { Cell::new(0) };
    static EXECUTION_UID_OVERRIDE: Cell<Option<u32>> = const { Cell::new(None) };
}
pub(super) fn effective_execution_uid() -> u32 {
    EXECUTION_UID_OVERRIDE.with(|override_uid| {
        override_uid
            .get()
            .unwrap_or_else(|| unsafe { libc::geteuid() })
    })
}
struct ExecutionUidGuard {
    previous: Option<u32>,
}
impl ExecutionUidGuard {
    fn enter(uid: u32) -> Self {
        let previous = EXECUTION_UID_OVERRIDE.with(|cell| {
            let prev = cell.get();
            cell.set(Some(uid));
            prev
        });
        Self { previous }
    }
}
impl Drop for ExecutionUidGuard {
    fn drop(&mut self) {
        EXECUTION_UID_OVERRIDE.with(|cell| cell.set(self.previous));
    }
}
// Bounds native recursion through parse_chain_at -> parse -> unwrap ->
// parse_chain_at (e.g. `eval eval eval ...`). Without it, deeply nested
// wrappers overflow the stack during analysis. Fail closed: once the
// budget is exhausted, return an unresolved command so the caller blocks.
pub(super) const MAX_PARSE_DEPTH: u32 = 24;
thread_local! {
    static PARSE_DEPTH: Cell<u32> = const { Cell::new(0) };
}
pub(super) struct ParseDepthGuard;
impl ParseDepthGuard {
    pub(super) fn enter() -> Option<Self> {
        PARSE_DEPTH.with(|depth| {
            let current = depth.get();
            if current >= MAX_PARSE_DEPTH {
                return None;
            }
            depth.set(current + 1);
            Some(Self)
        })
    }
}
impl Drop for ParseDepthGuard {
    fn drop(&mut self) {
        PARSE_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}
pub(super) const CRITICAL_MOUNTS: &[&str] = &[
    "/",
    "/sysroot",
    "/boot",
    "/boot/efi",
    "/etc",
    "/var",
    "/usr",
    "/home",
    "/root",
    "/opt",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
];

#[cfg(test)]
pub(super) fn evaluate(input: &str) -> Verdict {
    evaluate_at(input, Path::new("/"))
}

#[cfg(test)]
pub fn evaluate_at(input: &str, cwd: &Path) -> Verdict {
    evaluate_at_with_policy(input, cwd, &GuardrailPolicy::default())
}

pub fn evaluate_at_with_policy_as_uid(
    input: &str,
    cwd: &Path,
    policy: &GuardrailPolicy,
    uid: u32,
) -> Verdict {
    let _guard = ExecutionUidGuard::enter(uid);
    evaluate_at_with_policy(input, cwd, policy)
}

pub fn evaluate_at_with_policy(input: &str, cwd: &Path, policy: &GuardrailPolicy) -> Verdict {
    let s = input.trim();
    if s.is_empty() {
        return Verdict {
            allowed: true,
            rule: None,
            category: None,
            reason: "Empty command string".into(),
        };
    }
    if policy.disable_all {
        return Verdict {
            allowed: true,
            rule: None,
            category: None,
            reason: "Command permitted (Dangerous Mode: all guardrails skipped)".into(),
        };
    }
    let enforce = |verdict: Verdict| -> Option<Verdict> {
        if let Some(category) = verdict.category
            && policy.is_category_disabled(category)
        {
            return None;
        }
        Some(verdict)
    };
    let enforce_opt = |opt: Option<Verdict>| -> Option<Verdict> { opt.and_then(&enforce) };

    if fork_bomb(s)
        && let Some(v) = enforce(Verdict::block(
            "RULE_RESOURCE_FORK_BOMB",
            "resource",
            "Fork bomb pattern detected",
        ))
    {
        return v;
    }
    let mut q = parse_chain_at(s, Some(cwd));
    let mut count = 0;
    while !q.is_empty() {
        if count >= 512 {
            if let Some(v) = enforce(Verdict::block(
                "RULE_RESOURCE_FORK_BOMB",
                "resource",
                "Command segment limit exceeded during analysis; execution prohibited",
            )) {
                return v;
            }
            // Under a partial policy with other categories still active,
            // leaving remaining queued commands unanalyzed must fail closed.
            return Verdict::block(
                "RULE_ANALYSIS_LIMIT_EXCEEDED",
                "analysis",
                "Command segment limit exceeded; remaining commands cannot be safely analyzed under active guardrail categories",
            );
        }
        count += 1;
        let c = q.remove(0);
        if c.syntax
            && let Some(v) = enforce(Verdict::block(
                "RULE_EVASION_SYNTAX_ERROR",
                "evasion",
                "Command contains syntax error or unbalanced quotes/parentheses",
            ))
        {
            return v;
        }
        if c.pipe_shell
            && let Some(v) = enforce(Verdict::block(
                "RULE_EVASION_PIPE_SHELL",
                "evasion",
                "Piping arbitrary stream into shell interpreter is prohibited",
            ))
        {
            return v;
        }
        if c.shell_stdin
            && let Some(v) = enforce(Verdict::block(
                "RULE_EVASION_PIPE_SHELL",
                "evasion",
                "Shell or interpreter fed from redirected stdin is prohibited",
            ))
        {
            return v;
        }
        if c.process_sub
            && let Some(v) = enforce(Verdict::block(
                "RULE_EVASION_PROCESS_SUBSTITUTION",
                "evasion",
                "Process substitution containing a command list cannot be analyzed safely",
            ))
        {
            return v;
        }
        if sed_script_unsafe(&c)
            && let Some(v) = enforce(Verdict::block(
                "RULE_EVASION_SED_SCRIPT",
                "evasion",
                "sed script command can execute or write arbitrary files",
            ))
        {
            return v;
        }
        if untrusted_executable_for_root(&c)
            && let Some(v) = enforce(Verdict::block(
                "RULE_EVASION_INTERPRETER_CODE",
                "evasion",
                "Root execution from an untrusted or mutable executable path is prohibited",
            ))
        {
            return v;
        }
        if (opaque_interpreter_execution(&c)
            || opaque_env_split(&c)
            || opaque_shell_script(&c)
            || opaque_shell_startup_environment(&c))
            && let Some(v) = enforce(Verdict::block(
                "RULE_EVASION_INTERPRETER_CODE",
                "evasion",
                "Opaque interpreter, shell-script, or env split-string execution cannot be analyzed safely",
            ))
        {
            return v;
        }
        if (c.fork || fork_bomb(&c.raw))
            && let Some(v) = enforce(Verdict::block(
                "RULE_RESOURCE_FORK_BOMB",
                "resource",
                "Fork bomb pattern detected",
            ))
        {
            return v;
        }
        if c.unresolved
            && let Some(v) = enforce(Verdict::block(
                "RULE_EVASION_UNRESOLVED_VAR",
                "evasion",
                "Unresolvable variable expansion in destructive command",
            ))
        {
            return v;
        }
        if !root_mutation_paths_safe(&c)
            && let Some(v) = enforce(Verdict::block(
                "RULE_EVASION_UNRESOLVED_VAR",
                "evasion",
                "Root mutations through paths writable by untrusted users are prohibited",
            ))
        {
            return v;
        }
        if c.cwd.is_none()
            && has_relative_mutation(&c)
            && let Some(v) = enforce(Verdict::block(
                "RULE_EVASION_UNRESOLVED_VAR",
                "evasion",
                "Cannot safely analyze relative filesystem paths after an unresolved directory change",
            ))
        {
            return v;
        }
        let result = enforce_opt(auth(&c))
            .or_else(|| {
                if c.xargs_flow {
                    enforce(Verdict::block(
                        "RULE_PIPELINE_XARGS_DATAFLOW",
                        "storage",
                        "Critical system paths piped into xargs mutating command",
                    ))
                } else {
                    None
                }
            })
            .or_else(|| enforce_opt(storage(&c)))
            .or_else(|| enforce_opt(network(&c)))
            .or_else(|| enforce_opt(bootloader(&c)))
            .or_else(|| enforce_opt(boot_config(&c)))
            .or_else(|| enforce_opt(linker(&c)))
            .or_else(|| enforce_opt(process(&c)))
            .or_else(|| enforce_opt(permissions(&c)))
            .or_else(|| enforce_opt(packages(&c)))
            .or_else(|| enforce_opt(persistence(&c)))
            .or_else(|| enforce_opt(mount(&c)))
            .or_else(|| {
                if (DESTRUCTIVE.contains(&c.exe.as_str())
                    || ["mount", "umount"].contains(&c.exe.as_str()))
                    && has_unquoted_glob(&c.raw)
                {
                    enforce(Verdict::block(
                        "RULE_EVASION_UNRESOLVED_VAR",
                        "evasion",
                        "Glob expansion in destructive command cannot be resolved safely",
                    ))
                } else {
                    None
                }
            });
        if let Some(v) = result {
            return v;
        }
        q.extend(c.inner);
        for sub in c.subs {
            q.extend(parse_chain_at(&sub, c.cwd.as_deref()));
        }
    }
    Verdict::allow()
}
pub(super) fn split(s: &str) -> (Vec<(String, String)>, bool) {
    let cs: Vec<char> = s.chars().collect();
    let (mut out, mut cur) = (Vec::new(), String::new());
    let (mut quote, mut escape, mut depth) = (None, false, 0i32);
    // ANSI-C ($'...') quoting: unlike plain single quotes it processes
    // backslash escapes, so \' must not close the string.
    let mut ansi_c = false;
    let mut op = ";".to_string();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if escape {
            cur.push(c);
            escape = false;
            i += 1;
            continue;
        }
        if quote.is_some() {
            cur.push(c);
            if c == '\\' && (quote == Some('"') || quote == Some('`') || ansi_c) {
                escape = true
            } else if Some(c) == quote {
                quote = None;
                ansi_c = false;
            }
            i += 1;
            continue;
        }
        if c == '\\' {
            cur.push(c);
            escape = true;
            i += 1;
            continue;
        }
        // Backquotes hold a full command list: keep the group inside one
        // segment so its content can be extracted and analyzed as a chain.
        if c == '\'' || c == '"' || c == '`' {
            quote = Some(c);
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '$' {
            if cs.get(i + 1) == Some(&'(') {
                depth += 1;
                cur.push_str("$(");
                i += 2;
                continue;
            }
            if cs.get(i + 1) == Some(&'\'') {
                ansi_c = true;
            }
            cur.push(c);
            i += 1;
            continue;
        }
        // Process substitution <(...) / >(...) runs a subshell command list;
        // it must not be split on separators like $() is not.
        if (c == '<' || c == '>') && cs.get(i + 1) == Some(&'(') {
            depth += 1;
            cur.push(c);
            cur.push('(');
            i += 2;
            continue;
        }
        if depth > 0 && c == '(' {
            depth += 1;
            cur.push(c);
            i += 1;
            continue;
        }
        if depth > 0 && c == ')' {
            depth -= 1;
            cur.push(c);
            i += 1;
            continue;
        }
        if depth == 0 && c == '#' && (i == 0 || cs[i - 1].is_whitespace()) {
            while i < cs.len() && cs[i] != '\n' {
                i += 1
            }
            if i < cs.len() {
                emit(&mut out, &mut cur, &op);
                op = "\n".into();
                i += 1
            }
            continue;
        }
        if depth == 0 {
            if i + 1 < cs.len()
                && ((c == '&' && cs[i + 1] == '&')
                    || (c == '|' && (cs[i + 1] == '|' || cs[i + 1] == '&')))
            {
                let n = cs[i + 1];
                emit(&mut out, &mut cur, &op);
                op = format!("{c}{n}");
                i += 2;
                continue;
            }
            if matches!(c, ';' | '\n' | '|' | '&') {
                emit(&mut out, &mut cur, &op);
                op = c.to_string();
                i += 1;
                continue;
            }
        }
        cur.push(c);
        i += 1
    }
    let error = quote.is_some() || depth != 0;
    if !cur.trim().is_empty() {
        out.push((op, cur.trim().into()))
    }
    (out, error)
}
pub(super) fn emit(out: &mut Vec<(String, String)>, cur: &mut String, op: &str) {
    if !cur.trim().is_empty() {
        out.push((op.into(), cur.trim().into()))
    }
    cur.clear()
}

#[cfg(test)]
mod tests_evasion;
#[cfg(test)]
mod tests_rules;
