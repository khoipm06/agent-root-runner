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

pub(super) const MAX_SCRIPT_ANALYSIS_DEPTH: u8 = 8;
pub(super) const MAX_SCRIPT_ANALYSIS_BYTES: u64 = 256 * 1024;

pub(super) struct ScriptAnalysisGuard;

impl ScriptAnalysisGuard {
    fn enter() -> Option<Self> {
        SCRIPT_ANALYSIS_DEPTH.with(|depth| {
            let current = depth.get();
            if current >= MAX_SCRIPT_ANALYSIS_DEPTH {
                return None;
            }
            depth.set(current + 1);
            Some(Self)
        })
    }
}

impl Drop for ScriptAnalysisGuard {
    fn drop(&mut self) {
        SCRIPT_ANALYSIS_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

pub(super) fn inspect_shebang_script(command: &Cmd) -> Option<Result<Vec<Cmd>, ()>> {
    use std::io::Read;

    let token = command.tokens.first()?;
    if !token.contains('/') && shell_builtin(token) {
        return None;
    }
    let path = executable_path(command)?;
    let metadata = fs::metadata(&path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let Ok(mut file) = fs::File::open(&path) else {
        return (unsafe { libc::geteuid() } == 0).then_some(Err(()));
    };
    let mut prefix = [0; 2];
    if file.read_exact(&mut prefix).is_err() || prefix != *b"#!" {
        return None;
    }
    if unsafe { libc::geteuid() } == 0 {
        // Root must not execute a path whose contents were merely inspected
        // earlier; a caller could replace it between analysis and spawn.
        return Some(Err(()));
    }
    if metadata.len() > MAX_SCRIPT_ANALYSIS_BYTES {
        return Some(Err(()));
    }
    let Some(_guard) = ScriptAnalysisGuard::enter() else {
        return Some(Err(()));
    };
    let Ok(interpreter_line) = read_shebang_line(&mut file) else {
        return Some(Err(()));
    };
    let mut interpreter_words = interpreter_line.split_whitespace();
    let Some(interpreter) = interpreter_words.next() else {
        return Some(Err(()));
    };
    if interpreter_words.next().is_some() {
        return Some(Err(()));
    }
    let interpreter_path = Path::new(interpreter);
    let Some(interpreter_name) = interpreter_path
        .file_name()
        .map(|name| name.to_string_lossy())
    else {
        return Some(Err(()));
    };
    let Some(interpreter_path) = fs::canonicalize(interpreter_path).ok() else {
        return Some(Err(()));
    };
    let Some(canonical_name) = interpreter_path
        .file_name()
        .map(|name| name.to_string_lossy())
    else {
        return Some(Err(()));
    };
    if !SHELL_COMMANDS.contains(&interpreter_name.as_ref())
        || !SHELL_COMMANDS.contains(&canonical_name.as_ref())
    {
        return Some(Err(()));
    }
    let Ok(mut interpreter_file) = fs::File::open(&interpreter_path) else {
        return Some(Err(()));
    };
    let mut elf_magic = [0; 4];
    if interpreter_file.read_exact(&mut elf_magic).is_err() || elf_magic != *b"\x7fELF" {
        return Some(Err(()));
    }
    if command
        .env
        .iter()
        .any(|(name, _)| is_shell_startup_environment(name))
    {
        return Some(Err(()));
    }

    let mut contents = String::new();
    if file.read_to_string(&mut contents).is_err() {
        return Some(Err(()));
    }
    let commands = parse_chain_at(&contents, command.cwd.as_deref());
    let mut commands = commands;
    for inner in &mut commands {
        propagate_env(inner, &command.env);
    }
    if commands.iter().any(unsupported_script_construct) {
        return Some(Err(()));
    }
    Some(Ok(commands))
}

pub(super) fn read_shebang_line(file: &mut fs::File) -> std::io::Result<String> {
    use std::io::Read;

    let mut line = Vec::new();
    let mut byte = [0; 1];
    while file.read(&mut byte)? == 1 {
        if byte[0] == b'\n' {
            return String::from_utf8(line)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error));
        }
        line.push(byte[0]);
        if line.len() > 4096 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "shebang too long",
            ));
        }
    }
    String::from_utf8(line)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

pub(super) fn unsupported_script_construct(command: &Cmd) -> bool {
    let shell_state = [
        ".",
        "source",
        "alias",
        "unalias",
        "export",
        "declare",
        "typeset",
        "local",
        "read",
        "readarray",
        "mapfile",
        "set",
        "shift",
        "trap",
        "getopts",
        "case",
        "esac",
        "while",
        "until",
        "for",
        "select",
        "do",
        "done",
        "function",
    ];
    command.syntax
        || shell_state.contains(&command.exe.as_str())
        || command.exe.is_empty() && !command.env.is_empty()
        || command.inner.iter().any(unsupported_script_construct)
}

pub(super) fn propagate_env(command: &mut Cmd, inherited: &[(String, String)]) {
    for (name, value) in inherited {
        if !command.env.iter().any(|(present, _)| present == name) {
            command.env.push((name.clone(), value.clone()));
        }
    }
    if !command.script_checked
        && let Some(script) = inspect_shebang_script(command)
    {
        command.script_checked = true;
        match script {
            Ok(commands) => command.inner.extend(commands),
            Err(()) => command.unresolved = true,
        }
    }
    for inner in &mut command.inner {
        propagate_env(inner, inherited);
    }
}

pub(super) fn env_workdir(args: &[String], cwd: Option<&Path>) -> Option<PathBuf> {
    let mut i = 0;
    let mut target = None;
    while i < args.len() {
        if let Some(path) = args[i].strip_prefix("--chdir=") {
            target = Some(path);
            break;
        }
        if ["--chdir", "-C"].contains(&args[i].as_str()) {
            target = args.get(i + 1).map(String::as_str);
            break;
        }
        i += 1;
    }
    let Some(target) = target else {
        return cwd.map(Path::to_path_buf);
    };
    let path = analyzed_path(target, cwd)?;
    fs::metadata(&path)
        .ok()
        .filter(|metadata| metadata.is_dir())
        .map(|_| path)
}
pub(super) fn shell(c: &Cmd) -> bool {
    SHELLS.contains(&c.exe.as_str())
        || c.exe == "sudo"
            && c.args
                .iter()
                .any(|arg| ["-s", "-i", "--shell", "--login"].contains(&arg.as_str()))
        || c.exe == "pkexec" && c.args.is_empty()
        || c.inner.iter().any(shell)
}

pub(super) fn is_dynamic_loader(executable: &str) -> bool {
    executable.starts_with("ld-linux")
        || executable.starts_with("ld-musl-")
        || executable == "ld.so"
}

pub(super) fn opaque_interpreter_execution(command: &Cmd) -> bool {
    let names = effective_executable_names(command);
    let Some(interpreter) = names.iter().find(|name| is_opaque_interpreter(name)) else {
        return false;
    };
    command.args.is_empty()
        || !command
            .args
            .iter()
            .all(|arg| interpreter_help_or_version(interpreter, arg))
}

pub(super) fn is_opaque_interpreter(exe: &str) -> bool {
    let versioned = |prefix: &str| {
        exe.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty() && suffix.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
        })
    };
    [
        "python", "pypy", "perl", "ruby", "php", "node", "nodejs", "ipython", "awk", "gawk",
        "mawk", "nawk",
    ]
    .iter()
    .any(|prefix| exe == *prefix || versioned(prefix))
}

pub(super) fn effective_executable_names(command: &Cmd) -> Vec<String> {
    let mut names = vec![command.exe.clone()];
    if let Some(path) = executable_path(command) {
        let canonical = fs::canonicalize(&path).unwrap_or(path);
        if let Some(name) = canonical.file_name() {
            let name = name.to_string_lossy().into_owned();
            if !names.contains(&name) {
                names.push(name);
            }
        }
        if let Some(name) = cached_interpreter_signature(&canonical)
            && !names.iter().any(|present| present == &name)
        {
            names.push(name);
        }
    }
    names
}

pub(super) fn cached_interpreter_signature(path: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    const SCAN_BYTES: u64 = 4 * 1024 * 1024;
    type SignatureCache = HashMap<PathBuf, (u64, u64, u64, i64, i64, Option<String>)>;
    static CACHE: OnceLock<Mutex<SignatureCache>> = OnceLock::new();

    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > 128 * 1024 * 1024 {
        return None;
    }
    let identity = (
        metadata.dev(),
        metadata.ino(),
        metadata.size(),
        metadata.mtime(),
        metadata.mtime_nsec(),
    );
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(cache) = cache.lock()
        && let Some(entry) = cache.get(path)
        && (entry.0, entry.1, entry.2, entry.3, entry.4) == identity
    {
        return entry.5.clone();
    }

    let file = fs::File::open(path).ok()?;
    let mut contents = Vec::with_capacity(SCAN_BYTES as usize);
    file.take(SCAN_BYTES).read_to_end(&mut contents).ok()?;
    let signature = interpreter_binary_signature(&contents).map(str::to_owned);
    if let Ok(mut cache) = cache.lock() {
        cache.insert(
            path.to_path_buf(),
            (
                identity.0,
                identity.1,
                identity.2,
                identity.3,
                identity.4,
                signature.clone(),
            ),
        );
    }
    signature
}

pub(super) fn interpreter_binary_signature(contents: &[u8]) -> Option<&'static str> {
    let signatures: &[(&str, &[&[u8]])] = &[
        ("bash", &[b"GNU bash, version", b"BASH_VERSION"]),
        ("python3", &[b"Py_Initialize", b"Py_Main", b"libpython"]),
        ("perl", &[b"PerlInterpreter", b"perl_parse", b"libperl"]),
        ("ruby", &[b"libruby", b"ruby_init", b"rb_vm_exec"]),
        ("node", &[b"libnode", b"node::Start", b"node::Environment"]),
        (
            "php",
            &[b"php_execute_script", b"zend_execute_scripts", b"libphp"],
        ),
        ("awk", &[b"GNU Awk", b"mawk", b"nawk"]),
    ];
    signatures.iter().find_map(|(name, markers)| {
        markers
            .iter()
            .any(|marker| {
                contents
                    .windows(marker.len())
                    .any(|window| window == *marker)
            })
            .then_some(*name)
    })
}

pub(super) fn executable_path(command: &Cmd) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;

    let executable = command.tokens.first()?;
    let raw = Path::new(executable);
    if executable.starts_with('~') || executable.contains('/') {
        let path = analyzed_path(executable, command.cwd.as_deref())?;
        return fs::metadata(&path)
            .ok()
            .filter(|metadata| metadata.is_file())
            .and_then(|_| {
                let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
                (unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }).then_some(path)
            });
    }
    let search_path = command
        .env
        .iter()
        .find(|(name, _)| name == "PATH")
        .map(|(_, value)| value.as_str())
        .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    for directory in std::env::split_paths(std::ffi::OsStr::new(search_path)) {
        let directory = if directory.as_os_str().is_empty() {
            command.cwd.clone()?
        } else if directory.is_absolute() {
            directory
        } else {
            command.cwd.as_ref()?.join(directory)
        };
        let path = directory.join(raw);
        if !fs::metadata(&path).is_ok_and(|metadata| metadata.is_file()) {
            continue;
        }
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        if unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 } {
            return Some(path);
        }
    }
    None
}

pub(super) fn untrusted_executable_for_root(command: &Cmd) -> bool {
    if unsafe { libc::geteuid() } != 0 {
        return false;
    }
    let Some(token) = command.tokens.first() else {
        return false;
    };
    if !command.external && !token.contains('/') && shell_builtin(token) {
        return false;
    }
    let Some(path) = executable_lookup_path(command) else {
        return true;
    };
    !root_trusted_executable_path(&path)
}

pub(super) fn executable_lookup_path(command: &Cmd) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;

    let executable = command.tokens.first()?;
    let raw = Path::new(executable);
    let candidate = if executable.starts_with('~') || executable.contains('/') {
        if executable == "~" {
            PathBuf::from("/root")
        } else if let Some(rest) = executable.strip_prefix("~/") {
            PathBuf::from("/root").join(rest)
        } else if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            command.cwd.as_ref()?.join(raw)
        }
    } else {
        let search_path = command
            .env
            .iter()
            .find(|(name, _)| name == "PATH")
            .map(|(_, value)| value.as_str())
            .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        for directory in std::env::split_paths(std::ffi::OsStr::new(search_path)) {
            let directory = if directory.as_os_str().is_empty() {
                command.cwd.clone()?
            } else if directory.is_absolute() {
                directory
            } else {
                command.cwd.as_ref()?.join(directory)
            };
            let candidate = directory.join(raw);
            if fs::metadata(&candidate).is_ok_and(|metadata| metadata.is_file()) {
                let c_path = std::ffi::CString::new(candidate.as_os_str().as_bytes()).ok()?;
                if unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 } {
                    return Some(candidate);
                }
            }
        }
        return None;
    };
    if !fs::metadata(&candidate).is_ok_and(|metadata| metadata.is_file()) {
        return None;
    }
    let c_path = std::ffi::CString::new(candidate.as_os_str().as_bytes()).ok()?;
    (unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }).then_some(candidate)
}

pub(super) fn root_trusted_executable_path(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    if !root_path_location_trusted(&path.to_string_lossy(), None) {
        return false;
    }
    let Ok(path) = fs::canonicalize(path) else {
        return false;
    };
    let Ok(file) = fs::metadata(&path) else {
        return false;
    };
    if !file.is_file() || file.uid() != 0 || file.mode() & 0o022 != 0 {
        return false;
    }
    root_canonical_directory_chain_trusted(path.parent().unwrap_or(Path::new("/")))
}

pub(super) fn shell_builtin(name: &str) -> bool {
    [
        ".",
        ":",
        "alias",
        "bg",
        "bind",
        "break",
        "builtin",
        "caller",
        "case",
        "cd",
        "command",
        "compgen",
        "complete",
        "continue",
        "declare",
        "dirs",
        "disown",
        "echo",
        "elif",
        "enable",
        "else",
        "eval",
        "exec",
        "fi",
        "exit",
        "export",
        "false",
        "fc",
        "fg",
        "getopts",
        "hash",
        "help",
        "if",
        "history",
        "jobs",
        "kill",
        "let",
        "local",
        "logout",
        "mapfile",
        "popd",
        "printf",
        "pushd",
        "pwd",
        "read",
        "readarray",
        "readonly",
        "return",
        "set",
        "shift",
        "shopt",
        "source",
        "suspend",
        "test",
        "then",
        "times",
        "trap",
        "true",
        "type",
        "typeset",
        "ulimit",
        "umask",
        "unalias",
        "unset",
        "wait",
        "while",
        "until",
        "for",
        "select",
        "do",
        "done",
        "esac",
    ]
    .contains(&name)
}

pub(super) fn interpreter_help_or_version(exe: &str, arg: &str) -> bool {
    if ["python", "python2", "python3", "pypy", "ipython"].contains(&exe)
        || exe.starts_with("python")
        || exe.starts_with("pypy")
        || exe.starts_with("ipython")
    {
        return ["-V", "-VV", "--version", "-h", "--help"].contains(&arg);
    }
    match exe {
        "perl" => ["-v", "-V", "--version"].contains(&arg),
        "ruby" => ["-v", "--version", "-h", "--help"].contains(&arg),
        "node" | "nodejs" => ["-v", "--version", "-h", "--help"].contains(&arg),
        "php" => ["-v", "--version", "-h", "--help"].contains(&arg),
        "awk" | "gawk" | "mawk" | "nawk" => ["--version", "--help"].contains(&arg),
        _ if exe.starts_with("perl") => ["-v", "-V", "--version"].contains(&arg),
        _ if exe.starts_with("ruby") => ["-v", "--version", "-h", "--help"].contains(&arg),
        _ if exe.starts_with("node") || exe.starts_with("nodejs") => {
            ["-v", "--version", "-h", "--help"].contains(&arg)
        }
        _ if exe.starts_with("php") => ["-v", "--version", "-h", "--help"].contains(&arg),
        _ if ["awk", "gawk", "mawk", "nawk"]
            .iter()
            .any(|prefix| exe.starts_with(prefix)) =>
        {
            ["--version", "--help"].contains(&arg)
        }
        _ => false,
    }
}

pub(super) fn opaque_env_split(command: &Cmd) -> bool {
    command.exe == "env"
        && command.args.iter().any(|arg| {
            arg == "-S"
                || arg == "--split-string"
                || arg.starts_with("--split-string=")
                || arg.starts_with("-S") && arg.len() > 2
                || arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('S')
        })
}

pub(super) fn opaque_shell_script(command: &Cmd) -> bool {
    if command
        .tokens
        .first()
        .is_some_and(|token| token == "." || token == "source")
    {
        return true;
    }
    let names = effective_executable_names(command);
    let Some(shell) = names
        .iter()
        .find(|name| SHELL_COMMANDS.contains(&name.as_str()))
    else {
        return false;
    };
    if !command.args.is_empty()
        && command
            .args
            .iter()
            .all(|arg| ["--version", "--help"].contains(&arg.as_str()))
    {
        return false;
    }
    if shell != &command.exe || shell_startup_options(&command.args) {
        return true;
    }
    let mut command_option = None;
    for (index, arg) in command.args.iter().enumerate() {
        if arg == "--" {
            break;
        }
        if arg == "-c" || arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('c') {
            command_option = Some(index);
            break;
        }
    }
    let Some(index) = command_option else {
        return true;
    };
    let mut command_index = index + 1;
    if command
        .args
        .get(command_index)
        .is_some_and(|arg| arg == "--")
    {
        command_index += 1;
    }
    command.args.get(command_index).is_none()
}

pub(super) fn shell_startup_options(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" || arg == "-c" {
            return false;
        }
        if ["--interactive", "--login", "--rcfile", "--init-file"].contains(&arg.as_str())
            || arg.starts_with("--rcfile=")
            || arg.starts_with("--init-file=")
            || arg.starts_with('-')
                && !arg.starts_with("--")
                && (arg[1..].contains('i') || arg[1..].contains('l'))
        {
            return true;
        }
    }
    false
}

pub(super) fn opaque_shell_startup_environment(command: &Cmd) -> bool {
    let has_startup_assignment = command
        .env
        .iter()
        .any(|(name, _)| is_shell_startup_environment(name))
        || command.exe == "env"
            && command.args.iter().any(|arg| {
                arg.split_once('=')
                    .is_some_and(|(name, _)| is_shell_startup_environment(name))
            });
    let launches_shell = SHELL_COMMANDS.contains(&command.exe.as_str())
        || command.inner.iter().any(contains_shell_command);
    has_startup_assignment && launches_shell
        || command.inner.iter().any(opaque_shell_startup_environment)
}

pub(super) fn is_shell_startup_environment(name: &str) -> bool {
    ["BASH_ENV", "ENV", "HOME", "ZDOTDIR", "ZSHENV"].contains(&name)
        || name.starts_with("BASH_FUNC_")
}

pub(super) fn contains_shell_command(command: &Cmd) -> bool {
    SHELL_COMMANDS.contains(&command.exe.as_str())
        || command.inner.iter().any(contains_shell_command)
}

pub(super) fn wrapper_option_takes_value(exe: &str, arg: &str) -> bool {
    match exe {
        "exec" => ["-a", "--argv0"].contains(&arg),
        "nice" => ["-n", "--adjustment"].contains(&arg),
        "ionice" => ["-c", "-n", "-t", "-p", "--class", "--classdata", "--pid"].contains(&arg),
        "stdbuf" => ["-i", "-o", "-e"].contains(&arg),
        "xargs" => [
            "-a",
            "-d",
            "-E",
            "-I",
            "-L",
            "-n",
            "-P",
            "-s",
            "--arg-file",
            "--delimiter",
            "--eof",
            "--replace",
            "--max-lines",
            "--max-args",
            "--max-procs",
            "--max-chars",
        ]
        .contains(&arg),
        _ => false,
    }
}

pub(super) fn wrapper_option_attached(exe: &str, arg: &str) -> bool {
    match exe {
        "nice" => arg.starts_with("--adjustment=") || arg.starts_with("-n") && arg.len() > 2,
        "ionice" => {
            ["--class=", "--classdata=", "--pid="]
                .iter()
                .any(|prefix| arg.starts_with(prefix))
                || ["-c", "-n", "-p"]
                    .iter()
                    .any(|prefix| arg.starts_with(prefix) && arg.len() > prefix.len())
        }
        "stdbuf" => ["-i", "-o", "-e"]
            .iter()
            .any(|prefix| arg.starts_with(prefix) && arg.len() > prefix.len()),
        "xargs" => {
            [
                "--arg-file=",
                "--delimiter=",
                "--eof=",
                "--replace=",
                "--max-lines=",
                "--max-args=",
                "--max-procs=",
                "--max-chars=",
            ]
            .iter()
            .any(|prefix| arg.starts_with(prefix))
                || ["-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s"]
                    .iter()
                    .any(|prefix| arg.starts_with(prefix) && arg.len() > prefix.len())
        }
        _ => false,
    }
}
pub(super) static FORK_BOMB_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)(?:function\s+)?(\w+)\s*(?:\(\s*\))?\s*\{([^}]*)\}\s*;\s*(\w+)").unwrap()
});
pub(super) fn fork_bomb(s: &str) -> bool {
    let compact = s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    let lower = compact.to_lowercase();
    if lower.contains(":(){:|:&};:") || lower.contains(":(){:|:&};") {
        return true;
    }
    if lower.contains('{')
        && lower.contains('|')
        && lower.contains('&')
        && lower.contains("};")
        && (lower.contains(":(") || lower.contains("function"))
    {
        return true;
    }
    FORK_BOMB_PATTERN.captures(s).is_some_and(|c| {
        c.get(1).unwrap().as_str() == c.get(3).unwrap().as_str()
            && c[2].contains('|')
            && c[2].contains('&')
    })
}
