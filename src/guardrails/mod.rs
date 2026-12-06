mod chain;
mod inspect;
mod parser;
mod rules_core;
mod rules_system;
mod syntax;

use self::{chain::*, inspect::*, parser::*, rules_core::*, rules_system::*, syntax::*};
use std::{
    cell::Cell,
    path::{Path, PathBuf},
};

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

pub fn evaluate_at(input: &str, cwd: &Path) -> Verdict {
    let s = input.trim();
    if s.is_empty() {
        return Verdict {
            allowed: true,
            rule: None,
            category: None,
            reason: "Empty command string".into(),
        };
    }
    if fork_bomb(s) {
        return Verdict::block(
            "RULE_RESOURCE_FORK_BOMB",
            "resource",
            "Fork bomb pattern detected",
        );
    }
    let mut q = parse_chain_at(s, Some(cwd));
    let mut count = 0;
    while !q.is_empty() {
        if count >= 512 {
            return Verdict::block(
                "RULE_RESOURCE_FORK_BOMB",
                "resource",
                "Command segment limit exceeded during analysis; execution prohibited",
            );
        }
        count += 1;
        let c = q.remove(0);
        if c.syntax {
            return Verdict::block(
                "RULE_EVASION_SYNTAX_ERROR",
                "evasion",
                "Command contains syntax error or unbalanced quotes/parentheses",
            );
        };
        if c.pipe_shell {
            return Verdict::block(
                "RULE_EVASION_PIPE_SHELL",
                "evasion",
                "Piping arbitrary stream into shell interpreter is prohibited",
            );
        };
        if c.shell_stdin {
            return Verdict::block(
                "RULE_EVASION_PIPE_SHELL",
                "evasion",
                "Shell or interpreter fed from redirected stdin is prohibited",
            );
        }
        if c.process_sub {
            return Verdict::block(
                "RULE_EVASION_PROCESS_SUBSTITUTION",
                "evasion",
                "Process substitution containing a command list cannot be analyzed safely",
            );
        }
        if sed_script_unsafe(&c) {
            return Verdict::block(
                "RULE_EVASION_SED_SCRIPT",
                "evasion",
                "sed script command can execute or write arbitrary files",
            );
        }
        if untrusted_executable_for_root(&c) {
            return Verdict::block(
                "RULE_EVASION_INTERPRETER_CODE",
                "evasion",
                "Root execution from an untrusted or mutable executable path is prohibited",
            );
        }
        if opaque_interpreter_execution(&c)
            || opaque_env_split(&c)
            || opaque_shell_script(&c)
            || opaque_shell_startup_environment(&c)
        {
            return Verdict::block(
                "RULE_EVASION_INTERPRETER_CODE",
                "evasion",
                "Opaque interpreter, shell-script, or env split-string execution cannot be analyzed safely",
            );
        }
        if c.fork || fork_bomb(&c.raw) {
            return Verdict::block(
                "RULE_RESOURCE_FORK_BOMB",
                "resource",
                "Fork bomb pattern detected",
            );
        };
        if c.unresolved {
            return Verdict::block(
                "RULE_EVASION_UNRESOLVED_VAR",
                "evasion",
                "Unresolvable variable expansion in destructive command",
            );
        };
        if !root_mutation_paths_safe(&c) {
            return Verdict::block(
                "RULE_EVASION_UNRESOLVED_VAR",
                "evasion",
                "Root mutations through paths writable by untrusted users are prohibited",
            );
        }
        if c.cwd.is_none() && has_relative_mutation(&c) {
            return Verdict::block(
                "RULE_EVASION_UNRESOLVED_VAR",
                "evasion",
                "Cannot safely analyze relative filesystem paths after an unresolved directory change",
            );
        }
        let result = auth(&c)
            .or_else(|| {
                if c.xargs_flow {
                    Some(Verdict::block(
                        "RULE_PIPELINE_XARGS_DATAFLOW",
                        "storage",
                        "Critical system paths piped into xargs mutating command",
                    ))
                } else {
                    None
                }
            })
            .or_else(|| storage(&c))
            .or_else(|| network(&c))
            .or_else(|| bootloader(&c))
            .or_else(|| boot_config(&c))
            .or_else(|| linker(&c))
            .or_else(|| process(&c))
            .or_else(|| permissions(&c))
            .or_else(|| packages(&c))
            .or_else(|| persistence(&c))
            .or_else(|| mount(&c))
            .or_else(|| {
                // Globs expand at execution time to a set of paths this
                // analysis cannot enumerate; fail closed for system-mutating
                // commands and for mount/umount when no concrete rule
                // already matched the glob operand.
                if (DESTRUCTIVE.contains(&c.exe.as_str())
                    || ["mount", "umount"].contains(&c.exe.as_str()))
                    && has_unquoted_glob(&c.raw)
                {
                    Some(Verdict::block(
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
