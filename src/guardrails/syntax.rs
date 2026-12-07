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

/// True when the input contains an unquoted, unescaped glob character
/// (`*`, `?`, `[`) that bash would expand against the filesystem.
pub(super) fn has_unquoted_glob(s: &str) -> bool {
    let cs: Vec<char> = s.chars().collect();
    let (mut quote, mut escape) = (None, false);
    let mut comment = false;
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if comment {
            if c == '\n' {
                comment = false;
            }
            i += 1;
            continue;
        }
        if escape {
            escape = false;
            i += 1;
            continue;
        }
        if quote.is_some() {
            if c == '\\' && quote == Some('"') {
                escape = true
            } else if Some(c) == quote {
                quote = None
            }
            i += 1;
            continue;
        }
        match c {
            '#' if i == 0 || matches!(cs[i - 1], ' ' | '\t' | '\n' | ';' | '|' | '&' | '(') => {
                comment = true
            }
            '\\' => escape = true,
            '\'' | '"' => quote = Some(c),
            '*' | '?' | '[' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}
/// Process substitution `<(...)` / `>(...)` runs a full command list in a
/// subshell. Groups that contain command separators cannot be modeled by the
/// per-segment analyzer, so they fail closed. Balanced, separator-free groups
/// are still handled through `extract_subs` (their payload is analyzed as its
/// own chain). Unbalanced groups are unanalyzable as well.
pub(super) fn has_unsafe_process_substitution(s: &str) -> bool {
    let cs: Vec<char> = s.chars().collect();
    let (mut quote, mut escape) = (None, false);
    let mut ansi_c = false;
    let mut comment = false;
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if comment {
            if c == '\n' {
                comment = false;
            }
            i += 1;
            continue;
        }
        if escape {
            escape = false;
            i += 1;
            continue;
        }
        if quote.is_some() {
            if c == '\\' && (quote == Some('"') || quote == Some('`') || ansi_c) {
                escape = true
            } else if Some(c) == quote {
                quote = None;
                ansi_c = false;
            }
            i += 1;
            continue;
        }
        match c {
            '#' if i == 0 || matches!(cs[i - 1], ' ' | '\t' | '\n' | ';' | '|' | '&' | '(') => {
                comment = true
            }
            '\\' => escape = true,
            '\'' | '"' | '`' => quote = Some(c),
            '$' if cs.get(i + 1) == Some(&'\'') => {
                ansi_c = true;
                quote = Some('\'');
                i += 2;
                continue;
            }
            '<' | '>' if cs.get(i + 1) == Some(&'(') => {
                let mut depth = 1i32;
                let mut j = i + 2;
                let (mut q, mut esc) = (None, false);
                let mut group_ansi = false;
                let mut prev = c;
                while j < cs.len() {
                    let d = cs[j];
                    if esc {
                        esc = false;
                        prev = d;
                        j += 1;
                        continue;
                    }
                    if q.is_some() {
                        if d == '\\' && (q == Some('"') || group_ansi || q == Some('`')) {
                            esc = true
                        } else if Some(d) == q {
                            q = None;
                            group_ansi = false;
                        }
                        prev = d;
                        j += 1;
                        continue;
                    }
                    match d {
                        '\'' | '"' | '`' => q = Some(d),
                        '$' if cs.get(j + 1) == Some(&'\'') => {
                            group_ansi = true;
                            q = Some('\'');
                            j += 2;
                            continue;
                        }
                        '\\' => esc = true,
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        ';' | '|' | '\n' => return true,
                        '&' => {
                            // `2>&1`-style fd redirects and `&>file` are not
                            // separators; everything else (`&`, `&&`) is.
                            if prev != '<' && prev != '>' && cs.get(j + 1) != Some(&'>') {
                                return true;
                            }
                        }
                        _ => {}
                    }
                    prev = d;
                    j += 1;
                }
                if depth != 0 {
                    // Unterminated group: cannot be analyzed safely.
                    return true;
                }
                i = j + 1;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    false
}
/// sed scripts can execute shell commands (`e`, `s///e`) or read/write
/// arbitrary files (`w`, `W`, `r`, `R`, `s///w FILE`); `-f`/`--file` loads an
/// uninspectable script file. Fail closed on any of those.
pub(super) fn sed_script_unsafe(command: &Cmd) -> bool {
    if command.exe != "sed" {
        return false;
    }
    match sed_scripts(&command.args) {
        None => true,
        Some(scripts) => scripts
            .iter()
            .any(|script| sed_script_has_unsafe_command(script)),
    }
}
/// Collects sed script texts from the argument list. Returns None when a
/// script comes from `-f`/`--file` (content cannot be inspected).
pub(super) fn sed_scripts(args: &[String]) -> Option<Vec<String>> {
    let mut scripts = Vec::new();
    let mut positional: Vec<&str> = Vec::new();
    let mut options_end = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if !options_end && arg == "--" {
            options_end = true;
            i += 1;
            continue;
        }
        if !options_end && ["-e", "--expression"].contains(&arg.as_str()) {
            scripts.push(args.get(i + 1)?.clone());
            i += 2;
            continue;
        }
        if let Some(expr) = arg.strip_prefix("--expression=") {
            scripts.push(expr.to_string());
            i += 1;
            continue;
        }
        if !options_end && ["-f", "--file"].contains(&arg.as_str()) || arg.starts_with("--file=") {
            return None;
        }
        if !options_end && arg.starts_with('-') && arg.len() > 1 {
            let mut chars = arg[1..].chars();
            let mut consumed_next = false;
            while let Some(opt) = chars.next() {
                match opt {
                    'e' => {
                        let rest: String = chars.collect();
                        if rest.is_empty() {
                            scripts.push(args.get(i + 1)?.clone());
                            consumed_next = true;
                        } else {
                            scripts.push(rest);
                        }
                        break;
                    }
                    'f' => return None,
                    'i' | 'l' => {
                        // Optional attached suffix / line length; GNU sed
                        // also accepts the value as the next argument when it
                        // is purely numeric.
                        let rest: String = chars.collect();
                        if rest.is_empty()
                            && let Some(next) = args.get(i + 1)
                            && !next.is_empty()
                            && next.chars().all(|c| c.is_ascii_digit())
                        {
                            consumed_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += 1 + usize::from(consumed_next);
            continue;
        }
        positional.push(arg);
        i += 1;
    }
    if scripts.is_empty() && !positional.is_empty() {
        scripts.push(positional[0].to_string());
    }
    Some(scripts)
}
/// Scans a sed script for commands that execute or write files.
pub(super) fn sed_script_has_unsafe_command(script: &str) -> bool {
    let cs: Vec<char> = script.chars().collect();
    let (mut i, mut start) = (0, 0);
    while i < cs.len() {
        let c = cs[i];
        if i == start && c == '#' {
            while i < cs.len() && cs[i] != '\n' {
                i += 1;
            }
            if i < cs.len() {
                i += 1;
            }
            start = i;
            continue;
        }
        if c == ';' || c == '\n' {
            if sed_command_is_unsafe(&cs[start..i]) {
                return true;
            }
            i += 1;
            start = i;
            continue;
        }
        // Consume `s`/`y` bodies as units so delimiters like `;` inside them
        // do not look like command separators.
        if (c == 's' || c == 'y')
            && cs[start..i].iter().all(|ch| ch.is_whitespace())
            && let Some(&delim) = cs.get(i + 1)
            && !delim.is_alphanumeric()
            && !delim.is_whitespace()
            && !matches!(delim, '\\' | ';' | '{' | '}')
        {
            let mut j = i + 2;
            let mut remaining = 2;
            while j < cs.len() && remaining > 0 {
                if cs[j] == '\\' && j + 1 < cs.len() {
                    j += 2;
                    continue;
                }
                if cs[j] == delim {
                    remaining -= 1;
                }
                j += 1;
            }
            if remaining > 0 {
                // Unterminated s/y body: runs to the end of the script.
                return sed_command_is_unsafe(&cs[start..]);
            }
            while j < cs.len() && cs[j] != ';' && cs[j] != '\n' {
                j += 1;
            }
            if sed_command_is_unsafe(&cs[start..j]) {
                return true;
            }
            i = j;
            start = j;
            continue;
        }
        i += 1;
    }
    start < cs.len() && sed_command_is_unsafe(&cs[start..])
}
pub(super) fn sed_command_is_unsafe(command: &[char]) -> bool {
    let text: String = command.iter().collect();
    let mut rest = sed_strip_address(text.trim_start());
    while let Some('{') = rest.chars().next() {
        rest = sed_strip_address(rest[1..].trim_start());
    }
    let Some(op) = rest.chars().next() else {
        return false;
    };
    if matches!(op, 'e' | 'w' | 'W' | 'r' | 'R') {
        return true;
    }
    if op == 's' {
        return sed_substitution_flags_unsafe(rest);
    }
    false
}
/// Checks the flags of an `s` command for `e` (execute) / `w`/`W` (write file).
pub(super) fn sed_substitution_flags_unsafe(command: &str) -> bool {
    let cs: Vec<char> = command.chars().collect();
    let Some(&delim) = cs.get(1) else {
        return false;
    };
    if delim.is_alphanumeric() || delim.is_whitespace() || matches!(delim, '\\' | ';' | '{' | '}') {
        return false;
    }
    let (mut j, mut remaining) = (2usize, 2i32);
    while j < cs.len() && remaining > 0 {
        if cs[j] == '\\' && j + 1 < cs.len() {
            j += 2;
            continue;
        }
        if cs[j] == delim {
            remaining -= 1;
        }
        j += 1;
    }
    if remaining > 0 {
        return false;
    }
    while j < cs.len() {
        let flag = cs[j];
        if matches!(flag, 'e' | 'w' | 'W') {
            return true;
        }
        if flag.is_ascii_digit() || "gpiImM".contains(flag) {
            j += 1;
            continue;
        }
        break;
    }
    false
}
/// Strips a leading sed address (`N`, `$`, `/re/`, `\cREc`, ranges with `,`
/// or `~`, and `!` negation) so the command letter is exposed.
pub(super) fn sed_strip_address(command: &str) -> &str {
    let mut rest = command.trim_start();
    'outer: loop {
        let Some(first) = rest.chars().next() else {
            return rest;
        };
        if first.is_ascii_digit() {
            rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        } else if first == '$' {
            rest = &rest[1..];
        } else if first == '/' {
            let Some(after) = skip_unescaped_delimited(&rest[1..], '/') else {
                return rest;
            };
            rest = after;
        } else if first == '\\' {
            let mut chars = rest[1..].chars();
            let Some(delim) = chars.next() else {
                return rest;
            };
            let Some(after) = skip_unescaped_delimited(chars.as_str(), delim) else {
                return rest;
            };
            rest = after;
        } else if first == '!' {
            rest = rest[1..].trim_start();
            continue 'outer;
        } else {
            return rest;
        }
        rest = rest.trim_start();
        match rest.chars().next() {
            Some(',') | Some('~') => {
                rest = rest[1..].trim_start();
                continue 'outer;
            }
            Some('!') => {
                rest = rest[1..].trim_start();
                continue 'outer;
            }
            _ => return rest,
        }
    }
}
pub(super) fn skip_unescaped_delimited(after_open: &str, delim: char) -> Option<&str> {
    let mut chars = after_open.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let _ = chars.next();
            continue;
        }
        if ch == delim {
            return Some(chars.as_str());
        }
    }
    None
}
