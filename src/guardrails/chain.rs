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

#[cfg(test)]
pub(super) fn parse_chain(s: &str) -> Vec<Cmd> {
    parse_chain_at(s, Some(Path::new("/")))
}
pub(super) fn parse_chain_at(s: &str, cwd: Option<&Path>) -> Vec<Cmd> {
    let Some(_guard) = ParseDepthGuard::enter() else {
        // Recursion budget exhausted (e.g. `eval eval eval ...`): fail closed.
        return vec![Cmd {
            raw: s.to_string(),
            unresolved: true,
            ..Cmd::default()
        }];
    };
    // Bash deletes backslash-newline (line continuation) everywhere except
    // inside single quotes and $'...'; normalize before splitting so tokens
    // are analyzed the way bash will actually see them.
    let s = strip_line_continuations(s);
    let (segments, syntax) = split(&s);
    let syntax = syntax || contains_unsupported_compound_syntax(&s);
    let mut current = cwd.map(Path::to_path_buf);
    let mut shell_env: Vec<(String, String)> = Vec::new();
    let mut mutated_paths = HashSet::new();
    let mut commands = Vec::with_capacity(segments.len());
    for (i, (op, raw)) in segments.iter().enumerate() {
        let mut command = parse(raw, current.as_deref());
        propagate_env(&mut command, &shell_env);
        let scoped_env = command.env.clone();
        for inner in &mut command.inner {
            propagate_env(inner, &scoped_env);
        }
        command.syntax |= syntax;
        if command.exe.is_empty() && !command.env.is_empty() {
            let assignments = command.env.clone();
            for (name, value) in assignments {
                if has_dynamic_expansion(&value)
                    && (name == "PATH" || is_shell_startup_environment(&name))
                {
                    command.unresolved = true;
                }
                if let Some((_, current_value)) = shell_env
                    .iter_mut()
                    .find(|(current_name, _)| current_name == &name)
                {
                    *current_value = value;
                } else {
                    shell_env.push((name, value));
                }
            }
        }
        if executes_mutated_path(&command, &mutated_paths) {
            command.unresolved = true;
        }
        if [
            "alias",
            "declare",
            "enable",
            "export",
            "getopts",
            "hash",
            "local",
            "read",
            "readarray",
            "set",
            "shift",
            "trap",
            "typeset",
            "unalias",
            "unset",
        ]
        .contains(&command.exe.as_str())
        {
            command.unresolved = true;
        }
        if shell_control_flow(&command) {
            command.cwd = None;
            current = None;
        }
        if i > 0 && matches!(op.as_str(), "|" | "|&") {
            if shell(&command) {
                command.pipe_shell = true;
            }
            if command.exe == "xargs" && xargs_flow(&segments[i - 1].1, &command) {
                command.xargs_flow = true;
            }
        }
        let next_op = segments.get(i + 1).map(|(next, _)| next.as_str());
        current = next_workdir(&command, current, op, next_op);
        for target in command_mutation_paths(&command) {
            if let Some(path) = analyzed_path(&target, command.cwd.as_deref()) {
                mutated_paths.insert(path);
            }
        }
        commands.push(command);
    }
    let mut path_alias_changed = false;
    for command in &mut commands {
        let mutates = has_filesystem_mutation(command);
        if path_alias_changed && mutates || !command.subs.is_empty() && mutates {
            command.unresolved = true;
        }
        path_alias_changed |= may_change_path_aliases(command) || !command.subs.is_empty();
    }
    commands
}

pub(super) fn command_executable_path(command: &Cmd) -> Option<PathBuf> {
    let token = command.tokens.first()?;
    if token.contains('/') || token.starts_with('~') {
        analyzed_path(token, command.cwd.as_deref())
    } else {
        executable_path(command)
    }
}

pub(super) fn executes_mutated_path(command: &Cmd, mutated: &HashSet<PathBuf>) -> bool {
    command_executable_path(command).is_some_and(|path| {
        mutated
            .iter()
            .any(|target| path == *target || path.starts_with(target))
    }) || command
        .inner
        .iter()
        .any(|inner| executes_mutated_path(inner, mutated))
}

pub(super) fn command_mutation_paths(command: &Cmd) -> Vec<String> {
    let mut paths = command.redirs.clone();
    let args = &command.args;
    match command.exe.as_str() {
        "cp" | "mv" | "install" => {
            if let Some(directory) = target_directory_option(args) {
                paths.push(directory);
            }
            paths.extend(pos(command).into_iter().map(str::to_owned));
        }
        "dd" => paths.extend(
            args.iter()
                .filter_map(|arg| arg.strip_prefix("of=").map(str::to_owned)),
        ),
        "sed" | "perl" if inplace(args) => {
            paths.extend(args.iter().filter(|arg| !arg.starts_with('-')).cloned());
        }
        "tee" => paths.extend(pos(command).into_iter().map(str::to_owned)),
        "rm" | "unlink" | "truncate" | "shred" | "chmod" | "chown" | "chgrp" | "touch" | "ln"
        | "find" | "mkdir" | "rmdir" | "mkfifo" | "chattr" | "setfacl" => {
            paths.extend(pos(command).into_iter().map(str::to_owned))
        }
        "tar" | "bsdtar" => paths.extend(tar_archive_path(args)),
        "cpio" => paths.extend(cpio_archive_path(args)),
        _ => {}
    }
    for inner in &command.inner {
        paths.extend(command_mutation_paths(inner));
    }
    paths
}

pub(super) fn target_directory_option(args: &[String]) -> Option<String> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if ["-t", "--target-directory"].contains(&arg.as_str()) {
            return args.get(index + 1).cloned();
        }
        if let Some(path) = arg.strip_prefix("--target-directory=") {
            return Some(path.to_string());
        }
        index += 1;
    }
    None
}

pub(super) fn tar_archive_path(args: &[String]) -> Option<String> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--file" || arg == "-f" {
            return args.get(index + 1).cloned();
        }
        if let Some(path) = arg.strip_prefix("--file=") {
            return Some(path.to_string());
        }
        let operation = if let Some(stripped) = arg.strip_prefix('-') {
            stripped
        } else if arg.contains('c') || arg.contains('r') || arg.contains('u') {
            arg.as_str()
        } else {
            ""
        };
        if let Some(position) = operation.find('f') {
            let attached = &operation[position + 1..];
            return if attached.is_empty() {
                args.get(index + 1).cloned()
            } else {
                Some(attached.to_string())
            };
        }
        index += 1;
    }
    None
}

pub(super) fn cpio_archive_path(args: &[String]) -> Option<String> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "-F" || arg == "--file" {
            return args.get(index + 1).cloned();
        }
        if let Some(path) = arg.strip_prefix("--file=") {
            return Some(path.to_string());
        }
        if let Some(path) = arg.strip_prefix("-F")
            && !path.is_empty()
        {
            return Some(path.to_string());
        }
        index += 1;
    }
    None
}

pub(super) fn target_directory_outputs(args: &[String]) -> Vec<String> {
    let Some(directory) = target_directory_option(args) else {
        return Vec::new();
    };
    let mut positional = args
        .iter()
        .filter(|arg| !arg.starts_with('-'))
        .map(String::as_str)
        .collect::<Vec<_>>();
    if let Some(index) = positional
        .iter()
        .position(|value| *value == directory.as_str())
    {
        positional.remove(index);
    }
    let mut outputs = vec![directory.clone()];
    outputs.extend(positional.into_iter().filter_map(|source| {
        Path::new(source).file_name().map(|name| {
            Path::new(&directory)
                .join(name)
                .to_string_lossy()
                .into_owned()
        })
    }));
    outputs
}

pub(super) fn link_destinations(args: &[String]) -> Vec<String> {
    if target_directory_option(args).is_some() {
        return target_directory_outputs(args);
    }
    let operands: Vec<&String> = args.iter().filter(|arg| !arg.starts_with('-')).collect();
    let Some(last) = operands.last() else {
        return Vec::new();
    };
    // With several operands, or whenever the final operand could be a
    // directory at execution time, `ln SRC DIR` also creates DIR/basename(SRC).
    // The directory check cannot rely on filesystem state (TOCTOU), so derive
    // both interpretations unconditionally.
    let mut destinations = vec![(*last).clone()];
    if operands.len() >= 2 {
        for source in &operands[..operands.len() - 1] {
            if let Some(name) = Path::new(source.as_str()).file_name() {
                destinations.push(
                    Path::new(last.as_str())
                        .join(name)
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    destinations
}

pub(super) fn root_mutation_paths_safe(command: &Cmd) -> bool {
    root_mutation_paths_safe_for_uid(command, unsafe { libc::geteuid() })
}

pub(super) fn root_mutation_paths_safe_for_uid(command: &Cmd, uid: u32) -> bool {
    if uid != 0 {
        return true;
    }
    command_mutation_paths(command).iter().all(|target| {
        ["&1", "&2"].contains(&target.as_str())
            || root_path_location_trusted(target, command.cwd.as_deref())
    })
}

pub(super) fn root_path_location_trusted(path: &str, cwd: Option<&Path>) -> bool {
    if has_dynamic_expansion(path)
        || path.starts_with('~') && path != "~" && !path.starts_with("~/")
        || path.chars().any(|ch| ['*', '?', '[', ']'].contains(&ch))
    {
        return false;
    }
    let raw_path = if let Some(rest) = path.strip_prefix("~/") {
        PathBuf::from("/root").join(rest)
    } else if path == "~" {
        PathBuf::from("/root")
    } else {
        let path = Path::new(path);
        if path.is_absolute() {
            path.to_path_buf()
        } else if let Some(cwd) = cwd {
            cwd.join(path)
        } else {
            return false;
        }
    };
    if !root_input_directory_chain_trusted(&raw_path) {
        return false;
    }
    let resolved = resolve_existing_symlinks(&raw_path);
    let resolved_directory = fs::metadata(&raw_path)
        .ok()
        .filter(|metadata| metadata.is_dir())
        .map(|_| resolved.as_path())
        .or_else(|| resolved.parent());
    resolved_directory.is_some_and(root_canonical_directory_chain_trusted)
}

pub(super) fn root_input_directory_chain_trusted(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Some(parent) = path.parent() else {
        return false;
    };
    let mut current = PathBuf::from("/");
    for component in parent.components() {
        match component {
            Component::RootDir => continue,
            Component::CurDir => continue,
            Component::ParentDir => {
                current.pop();
            }
            Component::Normal(name) => current.push(name),
            Component::Prefix(_) => return false,
        }
        let Ok(metadata) = fs::symlink_metadata(&current) else {
            return false;
        };
        if metadata.file_type().is_symlink() {
            if metadata.uid() != 0 {
                return false;
            }
            let Ok(target) = fs::canonicalize(&current) else {
                return false;
            };
            if !root_canonical_directory_chain_trusted(&target) {
                return false;
            }
            current = target;
        } else if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return false;
        }
    }
    if let Ok(metadata) = fs::symlink_metadata(path)
        && metadata.file_type().is_symlink()
        && metadata.uid() != 0
    {
        return false;
    }
    true
}

pub(super) fn root_canonical_directory_chain_trusted(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(path) = fs::canonicalize(path) else {
        return false;
    };
    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => current.push(name),
            Component::CurDir => continue,
            Component::ParentDir | Component::Prefix(_) => return false,
        }
        let Ok(metadata) = fs::metadata(&current) else {
            return false;
        };
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return false;
        }
    }
    true
}

pub(super) fn contains_unsupported_compound_syntax(input: &str) -> bool {
    let chars: Vec<char> = input.chars().collect();
    let (mut quote, mut escaped) = (None, false);
    let mut substitution_depth = 0usize;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if let Some(delimiter) = quote {
            if ch == '\\' && delimiter == '"' {
                escaped = true;
            } else if ch == delimiter {
                quote = None;
            }
            i += 1;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '\'' | '"' => quote = Some(ch),
            '$' | '<' | '>' if chars.get(i + 1) == Some(&'(') => {
                substitution_depth += 1;
                i += 2;
                continue;
            }
            ')' if substitution_depth > 0 => {
                substitution_depth -= 1;
                i += 1;
                continue;
            }
            '$' if chars.get(i + 1) == Some(&'{') => {
                // Parameter expansion uses braces but is not a compound group.
                i += 2;
                let mut depth = 1usize;
                while i < chars.len() && depth > 0 {
                    match chars[i] {
                        '{' => depth += 1,
                        '}' => depth -= 1,
                        _ => (),
                    }
                    i += 1;
                }
                if depth > 0 {
                    return true;
                }
                continue;
            }
            '{' if chars.get(i + 1) == Some(&'}') => {
                // `find -exec ... {} ;` uses an ordinary literal placeholder.
                i += 2;
                continue;
            }
            '(' | ')' | '{' | '}' => return true,
            _ => (),
        }
        i += 1;
    }
    false
}

pub(super) fn may_change_path_aliases(command: &Cmd) -> bool {
    let has_short_option = |args: &[String], option: char| {
        args.iter()
            .any(|arg| arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains(option))
    };
    let ordinary_link_command = |exe: &str, args: &[String]| {
        if args
            .iter()
            .any(|arg| ["--help", "--version"].contains(&arg.as_str()))
        {
            return false;
        }
        exe == "ln" || exe == "mv" && mv_may_change_aliases(args, command.cwd.as_deref())
    };
    ordinary_link_command(&command.exe, &command.args)
        || command.exe == "cp"
            && (has_short_option(&command.args, 's')
                || has_short_option(&command.args, 'l')
                || has_short_option(&command.args, 'a')
                || has_short_option(&command.args, 'P')
                || has_short_option(&command.args, 'd')
                || command.args.iter().any(|arg| {
                    ["--symbolic-link", "--link", "--archive", "--no-dereference"]
                        .contains(&arg.as_str())
                }))
        || command.exe == "install"
            && (has_short_option(&command.args, 'l')
                || command.args.iter().any(|arg| arg == "--link"))
        || archive_extraction(command)
        || !command.subs.is_empty()
        || command.inner.iter().any(may_change_path_aliases)
}

pub(super) fn archive_extraction(command: &Cmd) -> bool {
    match command.exe.as_str() {
        "tar" | "bsdtar" => {
            command.args.first().is_some_and(|arg| {
                !arg.starts_with('-') && (arg.starts_with('x') || arg == "extract")
            }) || command.args.iter().any(|arg| {
                arg == "--extract"
                    || arg == "--get"
                    || arg.starts_with('-') && arg[1..].contains('x')
            }) || command.exe == "bsdtar"
                && command
                    .args
                    .iter()
                    .any(|arg| arg == "--to-command" || arg.starts_with("--to-command="))
        }
        "unzip" => !command
            .args
            .iter()
            .any(|arg| ["-l", "--list", "-h", "--help", "--version"].contains(&arg.as_str())),
        "7z" | "7za" | "7zz" => {
            !command
                .args
                .first()
                .is_some_and(|arg| ["l", "list"].contains(&arg.as_str()))
                && !command.args.iter().any(|arg| {
                    ["-l", "--list", "-h", "--help", "--version"].contains(&arg.as_str())
                })
        }
        "cpio" => command.args.iter().any(|arg| {
            arg == "--extract"
                || arg == "--pass-through"
                || arg.starts_with('-')
                    && !arg.starts_with("--")
                    && (arg[1..].contains('i') || arg[1..].contains('p'))
        }),
        _ => false,
    }
}

pub(super) fn mv_may_change_aliases(args: &[String], cwd: Option<&Path>) -> bool {
    use std::os::unix::fs::MetadataExt;

    if args
        .iter()
        .any(|arg| arg == "--exchange" || arg.starts_with("--exchange="))
    {
        return true;
    }

    let mut operands = Vec::new();
    let mut target_directory = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            operands.extend(args[i + 1..].iter().map(String::as_str));
            break;
        }
        if ["-t", "--target-directory"].contains(&arg.as_str()) {
            target_directory = true;
            i += 2;
            continue;
        }
        if arg.starts_with("--target-directory=") {
            target_directory = true;
            i += 1;
            continue;
        }
        if ["-S", "--suffix", "--context"].contains(&arg.as_str()) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        operands.push(arg.as_str());
        i += 1;
    }
    if !target_directory {
        if operands.len() < 2 {
            return true;
        }
        operands.pop();
    }
    if operands.is_empty() {
        return true;
    }
    operands.into_iter().any(|source| {
        if source.contains(['$', '*', '`']) {
            return true;
        }
        let source = Path::new(source);
        let Some(path) = (if source.is_absolute() {
            Some(source.to_path_buf())
        } else {
            cwd.map(|directory| directory.join(source))
        }) else {
            return true;
        };
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return true;
        };
        metadata.file_type().is_symlink() || metadata.is_dir() || metadata.nlink() > 1
    })
}

pub(super) fn has_filesystem_mutation(command: &Cmd) -> bool {
    let mutating = [
        "rm", "unlink", "mv", "cp", "install", "tee", "truncate", "shred", "chmod", "chown",
        "chgrp", "touch", "ln", "find", "mount", "umount", "mkdir", "rmdir", "mkfifo",
    ];
    !command.redirs.is_empty()
        || mutating.contains(&command.exe.as_str())
        || ["tar", "bsdtar", "unzip", "7z", "7za", "7zz", "cpio"].contains(&command.exe.as_str())
        || command.exe == "dd" && command.args.iter().any(|arg| arg.starts_with("of="))
        || ["sed", "perl"].contains(&command.exe.as_str()) && inplace(&command.args)
        || command.inner.iter().any(has_filesystem_mutation)
}

pub(super) fn next_workdir(
    command: &Cmd,
    current: Option<PathBuf>,
    segment_op: &str,
    next_op: Option<&str>,
) -> Option<PathBuf> {
    if matches!(next_op, Some("|" | "|&" | "&")) {
        return current;
    }
    // Wrappers run their payload in the current shell (builtin/command) or
    // at least cannot be distinguished from doing so without executing them
    // (exec/nohup/env): unwrap a single wrapped cd before cwd tracking.
    if ["builtin", "command", "exec", "nohup", "env"].contains(&command.exe.as_str())
        && command.inner.len() == 1
    {
        let inner = &command.inner[0];
        if ["cd", "pushd", "popd"].contains(&inner.exe.as_str()) {
            return next_workdir(inner, current, segment_op, next_op);
        }
        return current;
    }
    if !["cd", "pushd", "popd"].contains(&command.exe.as_str()) {
        return current;
    }
    if matches!(segment_op, "&&" | "||") {
        return None;
    }
    if command.exe == "cd" && next_op == Some("||") {
        // Whether the OR branch executes depends on `cd`; after its compound
        // list the shell may be in either the old or new directory.
        return None;
    }
    if command.exe != "cd" {
        return None;
    }
    let args = command
        .args
        .iter()
        .filter(|arg| !["-L", "-P"].contains(&arg.as_str()))
        .collect::<Vec<_>>();
    if args.len() > 1 {
        return None;
    }
    let target = if let Some(arg) = args.first() {
        arg.as_str().to_string()
    } else {
        std::env::var("HOME").unwrap_or_else(|_| {
            if unsafe { libc::geteuid() } == 0 {
                "/root".into()
            } else {
                "/".into()
            }
        })
    };
    if target == "-" || target.contains('$') || target.contains('*') || target.contains('`') {
        return None;
    }
    let path = analyzed_path(&target, current.as_deref())?;
    if can_change_to(&path) {
        Some(path)
    } else {
        current
    }
}

pub(super) fn shell_control_flow(command: &Cmd) -> bool {
    [
        "if", "then", "else", "elif", "fi", "case", "esac", "while", "until", "for", "select",
        "do", "done", "function",
    ]
    .contains(&command.exe.as_str())
}

pub(super) fn can_change_to(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    (unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 })
        && fs::metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

pub(super) fn has_relative_mutation(command: &Cmd) -> bool {
    let relative =
        |path: &str| !path.is_empty() && !path.starts_with('/') && !["&1", "&2"].contains(&path);
    if command.redirs.iter().any(|path| relative(path)) {
        return true;
    }
    if command.exe == "dd"
        && command
            .args
            .iter()
            .filter_map(|arg| arg.strip_prefix("of="))
            .any(relative)
    {
        return true;
    }
    let mutating = [
        "rm", "unlink", "mv", "cp", "install", "tee", "truncate", "shred", "chmod", "chown",
        "chgrp", "touch", "ln", "find", "mount", "umount", "mkdir", "rmdir", "mkfifo", "chattr",
        "setfacl",
    ];
    if mutating.contains(&command.exe.as_str()) {
        let mut operands = false;
        for arg in &command.args {
            if arg == "--" {
                operands = true;
                continue;
            }
            if !operands && arg.starts_with('-') && !arg.contains('/') {
                continue;
            }
            if relative(arg) {
                return true;
            }
        }
    }
    ["sed", "perl"].contains(&command.exe.as_str())
        && inplace(&command.args)
        && command.args.iter().any(|arg| relative(arg))
}
pub(super) fn quote_arg(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./:@%+=,-".contains(c))
    {
        s.into()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}
pub(super) fn join_quoted(args: &[String]) -> String {
    args.iter()
        .map(|s| quote_arg(s))
        .collect::<Vec<_>>()
        .join(" ")
}
/// Removes backslash-newline pairs the way bash does during tokenization:
/// everywhere except inside single quotes (literal) and inside `$'...'`
/// (where the pair stays literal too). Comments are skipped so that a
/// backslash-newline inside one cannot hide a command on the next line.
pub(super) fn strip_line_continuations(s: &str) -> String {
    let cs: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    #[derive(PartialEq)]
    enum State {
        Plain,
        Single,
        AnsiC,
        Double,
        Comment,
    }
    let mut state = State::Plain;
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        match state {
            State::Comment => {
                out.push(c);
                if c == '\n' {
                    state = State::Plain;
                }
                i += 1;
            }
            State::Single => {
                out.push(c);
                if c == '\'' {
                    state = State::Plain;
                }
                i += 1;
            }
            State::AnsiC => {
                if c == '\\' && i + 1 < cs.len() {
                    out.push(c);
                    out.push(cs[i + 1]);
                    i += 2;
                    continue;
                }
                out.push(c);
                if c == '\'' {
                    state = State::Plain;
                }
                i += 1;
            }
            State::Double => {
                if c == '\\'
                    && let Some(&n) = cs.get(i + 1)
                {
                    if n == '\n' {
                        i += 2; // line continuation: drop both chars
                        continue;
                    }
                    out.push(c);
                    out.push(n);
                    i += 2;
                    continue;
                }
                out.push(c);
                if c == '"' {
                    state = State::Plain;
                }
                i += 1;
            }
            State::Plain => match c {
                '#' if i == 0 || matches!(cs[i - 1], ' ' | '\t' | '\n' | ';' | '|' | '&' | '(') => {
                    state = State::Comment;
                    out.push(c);
                    i += 1;
                }
                '\'' => {
                    state = State::Single;
                    out.push(c);
                    i += 1;
                }
                '"' => {
                    state = State::Double;
                    out.push(c);
                    i += 1;
                }
                '$' if cs.get(i + 1) == Some(&'\'') => {
                    state = State::AnsiC;
                    out.push(c);
                    out.push('\'');
                    i += 2;
                }
                '\\' => {
                    match cs.get(i + 1) {
                        Some('\n') => i += 2, // line continuation: drop both
                        Some(&n) => {
                            out.push(c);
                            out.push(n);
                            i += 2;
                        }
                        None => {
                            out.push(c);
                            i += 1;
                        }
                    }
                }
                _ => {
                    out.push(c);
                    i += 1;
                }
            },
        }
    }
    out
}
