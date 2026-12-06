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

pub(super) fn lex(s: &str) -> (Vec<String>, bool) {
    let cs: Vec<char> = s.chars().collect();
    let (mut out, mut word) = (Vec::new(), String::new());
    let (mut q, mut esc) = (None, false);
    let mut i = 0;
    while i < cs.len() {
        let ch = cs[i];
        if esc {
            word.push(ch);
            esc = false;
            i += 1;
            continue;
        }
        if q.is_some() {
            if ch == '\\' && q == Some('"') {
                esc = true
            } else if Some(ch) == q {
                q = None
            } else {
                word.push(ch)
            }
            i += 1;
            continue;
        }
        match ch {
            '\\' => esc = true,
            '\'' | '"' => q = Some(ch),
            '$' if cs.get(i + 1) == Some(&'\'') => {
                // ANSI-C quoting: decode escape sequences ($'\x2f' etc.) into
                // the token so path/argument matchers see the real value.
                let (decoded, consumed, closed) = decode_ansi_c(&cs[i + 2..]);
                word.push_str(&decoded);
                if !closed {
                    return (out, true);
                }
                // Skip $, the opening quote, the body, and the closing quote.
                i += 2 + consumed + 1;
                continue;
            }
            '$' if cs.get(i + 1) == Some(&'"') => {
                // Locale quoting behaves like double quotes; the $ is dropped.
                q = Some('"');
                i += 2;
                continue;
            }
            ch if ch.is_whitespace() => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word))
                }
            }
            _ => word.push(ch),
        }
        i += 1;
    }
    let err = q.is_some() || esc;
    if !word.is_empty() {
        out.push(word)
    }
    (out, err)
}

/// Decodes the body of a `$'...'` ANSI-C quoted string starting just after the
/// opening quote. Returns the decoded value, the number of chars consumed, and
/// whether a closing quote was found.
pub(super) fn decode_ansi_c(cs: &[char]) -> (String, usize, bool) {
    fn hex_value(c: char) -> Option<u32> {
        c.to_digit(16)
    }
    let mut out = String::new();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if c == '\'' {
            return (out, i, true);
        }
        if c != '\\' {
            out.push(c);
            i += 1;
            continue;
        }
        let Some(&e) = cs.get(i + 1) else {
            out.push('\\');
            i += 1;
            continue;
        };
        i += 2;
        match e {
            'a' => out.push('\u{07}'),
            'b' => out.push('\u{08}'),
            'e' | 'E' => out.push('\u{1b}'),
            'f' => out.push('\u{0c}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\u{0b}'),
            '\\' => out.push('\\'),
            '\'' => out.push('\''),
            '"' => out.push('"'),
            '?' => out.push('?'),
            'c' => {
                // \cX control character; \c followed by newline ends the word.
                match cs.get(i) {
                    Some(&'\n') => return (out, i + 1, true),
                    Some(&x) => {
                        i += 1;
                        let code = (x as u32) & 0x1f;
                        out.push(char::from_u32(code).unwrap_or(x));
                    }
                    None => {
                        out.push('\\');
                        out.push('c');
                    }
                }
            }
            'x' => {
                let mut digits = 0;
                let mut value = 0u32;
                while digits < 2
                    && let Some(d) = cs.get(i + digits).and_then(|c| hex_value(*c))
                {
                    value = value * 16 + d;
                    digits += 1;
                }
                if digits == 0 {
                    out.push('\\');
                    out.push('x');
                } else {
                    i += digits;
                    out.push(char::from_u32(value).unwrap_or('\u{fffd}'));
                }
            }
            'u' | 'U' => {
                let limit = if e == 'u' { 4 } else { 8 };
                let mut digits = 0;
                let mut value = 0u32;
                while digits < limit
                    && let Some(d) = cs.get(i + digits).and_then(|c| hex_value(*c))
                {
                    value = value * 16 + d;
                    digits += 1;
                }
                if digits == 0 {
                    out.push('\\');
                    out.push(e);
                } else {
                    i += digits;
                    out.push(char::from_u32(value).unwrap_or('\u{fffd}'));
                }
            }
            '0'..='7' => {
                let mut digits = 1;
                let mut value = e.to_digit(8).unwrap();
                while digits < 3
                    && let Some(&d) = cs.get(i + digits).filter(|&&c| ('0'..='7').contains(&c))
                {
                    value = value * 8 + d.to_digit(8).unwrap();
                    digits += 1;
                }
                i += digits - 1;
                out.push(char::from_u32(value).unwrap_or('\u{fffd}'));
            }
            // Backslash-newline inside $'...' is not a line continuation in
            // bash: both characters stay in the value.
            '\n' => {
                out.push('\\');
                out.push('\n');
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    (out, i, false)
}
pub(super) fn parse(raw: &str, cwd: Option<&Path>) -> Cmd {
    // Idempotent re-normalization for direct callers (segments arriving here
    // from parse_chain_at are already normalized).
    let raw = &strip_line_continuations(raw);
    let (tokens, syntax) = lex(raw);
    let mut vals = Vec::new();
    let mut redirs = Vec::new();
    let mut stdin_redirect = false;
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        if t == "<" || t == "<<" || t == "<<-" || t == "<<<" {
            stdin_redirect = true;
            i += 1;
            if i < tokens.len() {
                i += 1;
            }
            continue;
        }
        if t.starts_with("<(") {
            // For a shell/interpreter this process-substitution FD can be used
            // as a script operand; its payload is checked separately below.
            stdin_redirect = true;
        } else if t.starts_with('<') && !t.starts_with("<<") {
            stdin_redirect = true;
            i += 1;
            continue;
        }
        let mut found = None;
        for op in [">>", ">|", "1>>", "2>>", "&>", ">&", ">", "1>", "2>"] {
            if t == op {
                found = Some(tokens.get(i + 1).cloned());
                if found.as_ref().unwrap().is_some() {
                    i += 1
                }
                break;
            } else if t.starts_with(op) && t.len() > op.len() {
                found = Some(Some(t[op.len()..].into()));
                break;
            }
        }
        if let Some(Some(target)) = found {
            redirs.push(target)
        } else {
            vals.push(t.clone())
        }
        i += 1
    }
    let (mut env, mut cts): (Vec<(String, String)>, Vec<String>) = (Vec::new(), Vec::new());
    for t in vals {
        if cts.is_empty() && t.contains('=') {
            let (k, v) = t.split_once('=').unwrap();
            env.push((k.into(), v.into()))
        } else {
            cts.push(t)
        }
    }
    for t in &mut cts {
        *t = substitute_vars(t, &env);
    }
    for target in &mut redirs {
        *target = substitute_vars(target, &env);
    }
    while cts.first().is_some_and(|x| x == "!") {
        cts.remove(0);
    }
    let exe = cts
        .first()
        .map(|x| {
            Path::new(x)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        })
        .unwrap_or_default();
    let args = cts.get(1..).unwrap_or(&[]).to_vec();
    let subs = extract_subs(raw);
    let shell_stdin = SHELLS.contains(&exe.as_str())
        && stdin_redirect
        && !args.iter().any(|arg| {
            arg == "-c"
                || arg == "-e"
                || arg.starts_with('-')
                    && !arg.starts_with("--")
                    && (arg[1..].contains('c')
                        || ["perl", "ruby", "node"].contains(&exe.as_str())
                            && arg[1..].contains('e'))
        });
    let unresolved = cts.first().is_some_and(|x| has_dynamic_expansion(x))
        || (DESTRUCTIVE.contains(&exe.as_str()) || exe.starts_with("mkfs"))
            && cts.iter().any(|x| has_dynamic_expansion(x))
        || redirs.iter().any(|x| has_dynamic_expansion(x));
    let mut c = Cmd {
        raw: raw.into(),
        tokens: cts,
        exe,
        args,
        env,
        redirs,
        subs,
        inner: Vec::new(),
        syntax,
        pipe_shell: false,
        shell_stdin,
        xargs_flow: false,
        fork: fork_bomb(raw),
        unresolved,
        external: false,
        script_checked: false,
        cwd: cwd.map(Path::to_path_buf),
        process_sub: has_unsafe_process_substitution(raw),
    };
    unwrap(&mut c, 0);
    c
}
pub(super) static VAR_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$(?:\{([A-Za-z0-9_]+)\}|([A-Za-z0-9_]+))").unwrap());
pub(super) fn substitute_vars(input: &str, env: &[(String, String)]) -> String {
    VAR_PATTERN
        .replace_all(input, |captures: &regex::Captures<'_>| {
            let key = captures
                .get(1)
                .or_else(|| captures.get(2))
                .map(|m| m.as_str())
                .unwrap_or_default();
            env.iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.as_str())
                .unwrap_or_else(|| captures.get(0).unwrap().as_str())
                .to_string()
        })
        .into_owned()
}
pub(super) fn has_var(s: &str) -> bool {
    VAR_PATTERN.is_match(s)
}
pub(super) fn has_dynamic_expansion(s: &str) -> bool {
    has_var(s) || s.contains("$(") || s.contains('`')
}
pub(super) fn extract_subs(s: &str) -> Vec<String> {
    let cs: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    // Parenthesized groups $(...) <(...) >(...): scan quote-aware so that a
    // paren inside a quoted string cannot truncate the extracted command.
    for needle in ["$(", "<(", ">("] {
        let needle_len = needle.chars().count();
        let mut at = 0;
        while let Some(rel) = find_unquoted(&cs, needle, at) {
            let i = rel + needle_len - 1; // index of '('
            let mut d = 1i32;
            let mut j = i + 1;
            let (mut q, mut esc, mut ansi_c) = (None, false, false);
            while j < cs.len() && d > 0 {
                let c = cs[j];
                if esc {
                    esc = false;
                    j += 1;
                    continue;
                }
                if q.is_some() {
                    if c == '\\' && (q == Some('"') || q == Some('`') || ansi_c) {
                        esc = true
                    } else if Some(c) == q {
                        q = None;
                        ansi_c = false;
                    }
                    j += 1;
                    continue;
                }
                match c {
                    '\'' | '"' | '`' => q = Some(c),
                    '$' if cs.get(j + 1) == Some(&'\'') => {
                        ansi_c = true;
                        q = Some('\'');
                        j += 2;
                        continue;
                    }
                    '\\' => esc = true,
                    '(' => d += 1,
                    ')' => d -= 1,
                    _ => {}
                }
                j += 1;
            }
            if d == 0 {
                out.push(cs[i + 1..j - 1].iter().collect());
                at = j;
            } else {
                at = i + 1;
            }
            if at >= cs.len() {
                break;
            }
        }
    }
    // Backquotes: the content is a command list. Quoted backticks are literal.
    let mut at = 0;
    while let Some(rel) = find_unquoted(&cs, "`", at) {
        let mut j = rel + 1;
        let (mut q, mut esc, mut ansi_c) = (None, false, false);
        let mut closed = false;
        while j < cs.len() {
            let c = cs[j];
            if esc {
                esc = false;
                j += 1;
                continue;
            }
            if q.is_some() {
                if c == '\\' && (q == Some('"') || q == Some('`') || ansi_c) {
                    esc = true
                } else if Some(c) == q {
                    q = None;
                    ansi_c = false;
                }
                j += 1;
                continue;
            }
            match c {
                '\'' | '"' => q = Some(c),
                '$' if cs.get(j + 1) == Some(&'\'') => {
                    ansi_c = true;
                    q = Some('\'');
                    j += 2;
                    continue;
                }
                '\\' => esc = true,
                '`' => {
                    closed = true;
                    break;
                }
                _ => {}
            }
            j += 1;
        }
        if closed {
            if j > rel + 1 {
                out.push(cs[rel + 1..j].iter().collect());
            }
            at = j + 1;
        } else {
            break;
        }
        if at >= cs.len() {
            break;
        }
    }
    out
}

/// Finds `needle` in `cs` starting at `from`, ignoring occurrences inside
/// quotes, comments, or after a backslash escape. `needle` is one or two
/// chars; returns the index of its first char.
pub(super) fn find_unquoted(cs: &[char], needle: &str, from: usize) -> Option<usize> {
    let needle: Vec<char> = needle.chars().collect();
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
        if c == '\\' {
            escape = true;
            i += 1;
            continue;
        }
        if i >= from && cs[i..].starts_with(&needle[..]) {
            return Some(i);
        }
        match c {
            '#' if i == 0 || matches!(cs[i - 1], ' ' | '\t' | '\n' | ';' | '|' | '&' | '(') => {
                comment = true
            }
            '\'' | '"' | '`' => quote = Some(c),
            '$' if cs.get(i + 1) == Some(&'\'') => {
                ansi_c = true;
                quote = Some('\'');
                i += 2;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}
pub(super) fn unwrap(c: &mut Cmd, depth: u8) {
    if depth > 10 {
        return;
    }
    let e = c.exe.as_str();
    let a = c.args.clone();
    if let Some(script) = inspect_shebang_script(c) {
        c.script_checked = true;
        match script {
            Ok(commands) => c.inner.extend(commands),
            Err(()) => c.unresolved = true,
        }
        return;
    }
    if is_dynamic_loader(e) {
        let mut index = 0;
        while index < a.len() {
            let option = &a[index];
            if option == "--" {
                index += 1;
                break;
            }
            if [
                "--argv0",
                "--library-path",
                "--inhibit-rpath",
                "--preload",
                "--audit",
            ]
            .contains(&option.as_str())
            {
                index += 2;
                continue;
            }
            if [
                "--argv0=",
                "--library-path=",
                "--inhibit-rpath=",
                "--preload=",
                "--audit=",
            ]
            .iter()
            .any(|prefix| option.starts_with(prefix))
                || option.starts_with('-')
            {
                index += 1;
                continue;
            }
            break;
        }
        if index < a.len() {
            let mut inner = parse_chain_at(&join_quoted(&a[index..]), c.cwd.as_deref());
            mark_external(&mut inner);
            c.inner.extend(inner);
        }
        return;
    }
    if SHELLS.contains(&e)
        && let Some(i) = a.iter().position(|x| {
            x == "-c"
                || x == "-e"
                || x.starts_with('-')
                    && !x.starts_with("--")
                    && (x[1..].contains('c')
                        || ["perl", "ruby", "node"].contains(&e) && x[1..].contains('e'))
        })
    {
        let mut j = i + 1;
        if a.get(j).is_some_and(|x| x == "--") {
            j += 1
        }
        if let Some(inner) = a.get(j) {
            c.inner.extend(parse_chain_at(inner, c.cwd.as_deref()));
            return;
        }
    }
    if e == "eval" {
        if !a.is_empty() {
            c.inner
                .extend(parse_chain_at(&a.join(" "), c.cwd.as_deref()))
        }
        return;
    }
    if e == "find" {
        let mut i = 0;
        let mut action_sources = Vec::new();
        let mut placeholder_seen = false;
        while i < a.len() {
            let action_option = a[i].as_str();
            if !["-exec", "-execdir", "-ok", "-okdir"].contains(&action_option) {
                i += 1;
                continue;
            }
            if ["-execdir", "-okdir"].contains(&action_option) {
                // These actions run from a match-dependent directory, so
                // relative operands cannot be resolved against find's cwd.
                c.unresolved = true;
            }
            let start = i + 1;
            let terminator = a[start..]
                .iter()
                .position(|arg| arg == ";" || arg == "+")
                .map(|offset| start + offset);
            let Some(end) = terminator else {
                break;
            };
            if start >= end {
                c.unresolved = true;
                i = end + 1;
                continue;
            }
            let action = &a[start..end];
            placeholder_seen |= action.iter().any(|arg| arg.contains("{}"));
            action_sources.push(join_quoted(action));
            i = end + 1;
        }
        if !action_sources.is_empty() {
            let source = action_sources.join("; ");
            let mut commands = parse_chain_at(&source, c.cwd.as_deref());
            if placeholder_seen && !commands.iter().all(find_placeholder_action_is_read_only) {
                c.unresolved = true;
            }
            mark_external(&mut commands);
            c.inner.append(&mut commands);
        }
        return;
    }
    if e == "su" {
        let mut inner = None;
        for (i, arg) in a.iter().enumerate() {
            if arg == "-c" || arg == "--command" {
                inner = a.get(i + 1).cloned();
                break;
            }
            if let Some(command) = arg.strip_prefix("--command=") {
                inner = Some(command.to_string());
                break;
            }
            if arg.starts_with('-')
                && !arg.starts_with("--")
                && arg[1..].contains('c')
                && a.get(i + 1).is_some()
            {
                inner = a.get(i + 1).cloned();
                break;
            }
        }
        let mut inner = parse_chain_at(inner.as_deref().unwrap_or("/bin/sh"), c.cwd.as_deref());
        mark_external(&mut inner);
        c.inner.extend(inner);
        return;
    }
    if e == "chroot" {
        let mut j = 0;
        while j < a.len() {
            if ["-u", "-g", "-G", "--userspec", "--groups"].contains(&a[j].as_str()) {
                j += 2;
                continue;
            }
            if a[j] == "--" {
                j += 1;
                // GNU chroot accepts options, then `--`, then ROOT and
                // COMMAND. Skip the root operand after the separator too.
                if j < a.len() {
                    j += 1;
                }
                break;
            }
            if !a[j].starts_with('-') {
                j += 1;
                break;
            }
            j += 1
        }
        let inner = if j < a.len() {
            join_quoted(&a[j..])
        } else {
            "/bin/sh".into()
        };
        let mut inner = parse_chain_at(&inner, c.cwd.as_deref());
        mark_external(&mut inner);
        c.inner.extend(inner);
        return;
    }
    if e == "busybox" {
        let mut inner = parse_chain_at(&join_quoted(&a), c.cwd.as_deref());
        mark_external(&mut inner);
        c.inner.extend(inner);
        return;
    }
    if e == "timeout" {
        let mut j = 0;
        while j < a.len() {
            let option = &a[j];
            if option == "--" {
                j += 1;
                break;
            }
            if ["-k", "--kill-after", "-s", "--signal"].contains(&option.as_str()) {
                j += 2;
                continue;
            }
            if option.starts_with("--kill-after=")
                || option.starts_with("--signal=")
                || option == "--foreground"
                || option == "--preserve-status"
                || option == "--verbose"
            {
                j += 1;
                continue;
            }
            if option.starts_with('-') {
                j += 1;
                continue;
            }
            // timeout's first positional operand is DURATION, not COMMAND.
            j += 1;
            break;
        }
        if j < a.len() {
            let mut inner = parse_chain_at(&join_quoted(&a[j..]), c.cwd.as_deref());
            mark_external(&mut inner);
            c.inner.extend(inner);
        }
        return;
    }
    if [
        "sudo",
        "doas",
        "env",
        "nohup",
        "nice",
        "ionice",
        "time",
        "timeout",
        "exec",
        "stdbuf",
        "xargs",
        "pkexec",
        "setsid",
        "command",
        "builtin",
        "nocorrect",
    ]
    .contains(&e)
    {
        let mut j = 0;
        while j < a.len() {
            let x = &a[j];
            if e == "env" {
                if [
                    "-u",
                    "--unset",
                    "-C",
                    "--chdir",
                    "-S",
                    "--split-string",
                    "--argv0",
                ]
                .contains(&x.as_str())
                {
                    j += 2;
                    continue;
                }
                if ["-i", "--ignore-environment"].contains(&x.as_str())
                    || ["--unset=", "--chdir=", "--split-string=", "--argv0="]
                        .iter()
                        .any(|prefix| x.starts_with(prefix))
                {
                    j += 1;
                    continue;
                }
            }
            if wrapper_option_takes_value(e, x) {
                j += 2;
                continue;
            }
            if wrapper_option_attached(e, x) {
                j += 1;
                continue;
            }
            if ["-u", "-g", "-n", "-C", "-D", "-p", "--user", "--group"].contains(&x.as_str())
                || e == "ionice" && x == "-c"
            {
                j += 2;
                continue;
            }
            if x == "--" {
                j += 1;
                break;
            }
            if x.starts_with('-') {
                j += 1;
                continue;
            }
            if e == "env" && x.contains('=') {
                j += 1;
                continue;
            }
            break;
        }
        if j < a.len() {
            let cwd = if e == "env" {
                env_workdir(&a, c.cwd.as_deref())
            } else {
                c.cwd.clone()
            };
            let mut inner = parse_chain_at(&join_quoted(&a[j..]), cwd.as_deref());
            if e != "builtin" {
                mark_external(&mut inner);
            }
            if e == "env" {
                let inherited = a[..j]
                    .iter()
                    .filter_map(|arg| arg.split_once('='))
                    .filter(|(name, _)| valid_env_name(name))
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect::<Vec<_>>();
                for command in &mut inner {
                    propagate_env(command, &inherited);
                }
            }
            c.inner.extend(inner);
        }
    }
}

pub(super) fn valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

pub(super) fn mark_external(commands: &mut [Cmd]) {
    for command in commands {
        command.external = true;
    }
}

pub(super) fn find_placeholder_action_is_read_only(command: &Cmd) -> bool {
    [
        "basename",
        "cat",
        "dirname",
        "echo",
        "file",
        "grep",
        "head",
        "ls",
        "md5sum",
        "printf",
        "readlink",
        "realpath",
        "sha256sum",
        "stat",
        "tail",
        "test",
        "wc",
        "[",
    ]
    .contains(&command.exe.as_str())
        && command.redirs.is_empty()
        && command.subs.is_empty()
        && command.inner.is_empty()
}
