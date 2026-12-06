use serde_json::{Map, Value, json};
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
};
use std::fs;
use std::io::{self, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use crate::VERSION;
use crate::audit::{AuditLogger, object};
use crate::executor::{self, Executor};
use crate::guardrails;
use crate::rpc::{MAX_BUFFER, read_limited_line, rpc_error, rpc_result};
use crate::state::StateMachine;

pub const MAX_COMMAND: usize = 65_536;
const MAX_CLIENTS: usize = 256;
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

#[derive(Clone)]
pub(crate) struct Peer {
    pub(crate) pid: i32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) comm: String,
}

pub(crate) struct Daemon {
    pub(crate) socket: PathBuf,
    pub(crate) started: Instant,
    pub(crate) state: Arc<StateMachine>,
    pub(crate) executor: Arc<Executor>,
    pub(crate) exec_lock: Arc<Mutex<()>>,
}

pub fn run_daemon(
    socket: PathBuf,
    audit_path: Option<&Path>,
    allow_user_arm: bool,
) -> Result<i32, String> {
    let euid = unsafe { libc::geteuid() };
    if allow_user_arm && euid == 0 {
        return Err(
            "--allow-user-arm is refused for a root daemon; run it unprivileged for local development"
                .into(),
        );
    }
    executor::enable_child_subreaper()
        .map_err(|e| format!("Cannot enable descendant cleanup (child subreaper): {e}"))?;
    let audit = Arc::new(AuditLogger::open(
        audit_path.map(|p| p.to_string_lossy()).as_deref(),
        allow_user_arm || euid != 0,
    )?);
    prepare_socket(&socket)?;
    let listener = bind_socket(&socket)?;
    let socket_ident = match socket_identity(&socket) {
        Ok(ident) => ident,
        Err(error) => {
            return Err(format!(
                "Cannot identify bound socket {}: {error}",
                socket.display()
            ));
        }
    };
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let active = Arc::new(AtomicI32::new(0));
    let state = Arc::new(StateMachine::new(
        audit.clone(),
        active.clone(),
        allow_user_arm,
    ));
    let executor = Arc::new(Executor::new(
        active,
        state.clone(),
        allow_user_arm || euid != 0,
    ));
    let app = Arc::new(Daemon {
        socket: socket.clone(),
        started: Instant::now(),
        state: state.clone(),
        executor,
        exec_lock: Arc::new(Mutex::new(())),
    });
    audit
        .event(
            "DAEMON_START",
            None,
            None,
            None,
            None,
            object(&[
                ("socket_path", json!(socket.to_string_lossy())),
                ("pid", json!(std::process::id())),
                ("allow_user_arm", json!(allow_user_arm)),
            ]),
        )
        .map_err(|e| format!("Cannot audit daemon start: {e}"))?;
    let limiter = Arc::new(ConnectionLimiter::new(MAX_CLIENTS));
    let stop = Arc::new(AtomicBool::new(false));
    flag::register(SIGTERM, stop.clone()).map_err(|e| e.to_string())?;
    flag::register(SIGINT, stop.clone()).map_err(|e| e.to_string())?;
    let mut loop_error = None;
    let mut transient_errors: u64 = 0;
    while !stop.load(Ordering::SeqCst) {
        if let Err(error) = state.check_expiry() {
            loop_error = Some(error);
            break;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                transient_errors = 0;
                let _ = stream.set_read_timeout(Some(CLIENT_IDLE_TIMEOUT));
                let _ = stream.set_write_timeout(Some(CLIENT_IDLE_TIMEOUT));
                let Some(guard) = limiter.try_acquire() else {
                    let response = rpc_error(
                        Value::Null,
                        -32000,
                        format!(
                            "Server busy: more than {MAX_CLIENTS} concurrent connections; retry shortly"
                        ),
                        Some(json!({"reason":"CONNECTION_LIMIT_REACHED"})),
                    );
                    if serde_json::to_writer(&stream, &response).is_ok() {
                        let _ = stream.write_all(b"\n");
                    }
                    continue;
                };
                let app = app.clone();
                match thread::Builder::new()
                    .name("arr-client".into())
                    .spawn(move || {
                        let _ = app.client(stream);
                        drop(guard);
                    }) {
                    Ok(_) => {}
                    Err(error) => {
                        eprintln!("agent-root-runner: cannot spawn client thread: {error}")
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25))
            }
            Err(e) => match accept_error_policy(&e) {
                AcceptErrorPolicy::Continue => {
                    transient_errors += 1;
                    if transient_errors == 1 || transient_errors.is_multiple_of(100) {
                        eprintln!(
                            "agent-root-runner: transient socket accept error \
                             (continuing, {transient_errors} in a row): {e}"
                        );
                    }
                    thread::sleep(ACCEPT_BACKOFF);
                }
                AcceptErrorPolicy::Fatal => {
                    let shutdown = state.shutdown();
                    remove_owned_socket(&socket, &socket_ident);
                    return match shutdown {
                        Ok(()) => Err(format!("Socket accept failed: {e}")),
                        Err(audit_error) => Err(format!(
                            "Socket accept failed: {e}; shutdown audit failed: {audit_error}"
                        )),
                    };
                }
            },
        }
    }
    let shutdown = state.shutdown();
    remove_owned_socket(&socket, &socket_ident);
    if let Some(error) = loop_error {
        return Err(error);
    }
    shutdown?;
    Ok(0)
}

fn prepare_socket(path: &Path) -> Result<(), String> {
    let parent = path.parent().ok_or("socket path has no parent directory")?;
    prepare_socket_parent(parent, unsafe { libc::geteuid() } == 0)?;
    match fs::symlink_metadata(path) {
        Ok(md) => {
            if !md.file_type().is_socket() {
                return Err(format!(
                    "Path {} exists and is not a socket file.",
                    path.display()
                ));
            }
            match UnixStream::connect(path) {
                Ok(_) => {
                    return Err(format!(
                        "Active daemon already listening on {}",
                        path.display()
                    ));
                }
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ECONNREFUSED) | Some(libc::ENOENT)
                    ) =>
                {
                    fs::remove_file(path).map_err(|e| {
                        format!("Cannot remove stale socket {}: {e}", path.display())
                    })?
                }
                Err(e) => {
                    return Err(format!(
                        "Cannot verify existing socket {}: {e}",
                        path.display()
                    ));
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "Cannot inspect socket path {}: {e}",
                path.display()
            ));
        }
    }
    Ok(())
}

fn bind_socket(path: &Path) -> Result<UnixListener, String> {
    let umask = UmaskGuard::set(0o117);
    let listener =
        UnixListener::bind(path).map_err(|e| format!("Cannot bind {}: {e}", path.display()))?;
    drop(umask);
    Ok(listener)
}

struct UmaskGuard(libc::mode_t);
impl UmaskGuard {
    fn set(mask: libc::mode_t) -> Self {
        Self(unsafe { libc::umask(mask) })
    }
}
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        unsafe {
            libc::umask(self.0);
        }
    }
}

pub(crate) enum AcceptErrorPolicy {
    Continue,
    Fatal,
}

pub(crate) fn accept_error_policy(error: &io::Error) -> AcceptErrorPolicy {
    match error.raw_os_error() {
        Some(libc::EMFILE)
        | Some(libc::ENFILE)
        | Some(libc::ENOMEM)
        | Some(libc::ENOBUFS)
        | Some(libc::EAGAIN)
        | Some(libc::ECONNABORTED)
        | Some(libc::EINTR) => AcceptErrorPolicy::Continue,
        None => match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => AcceptErrorPolicy::Continue,
            _ => AcceptErrorPolicy::Fatal,
        },
        _ => AcceptErrorPolicy::Fatal,
    }
}

pub(crate) struct ConnectionLimiter {
    active: AtomicUsize,
    max: usize,
}
impl ConnectionLimiter {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            active: AtomicUsize::new(0),
            max,
        }
    }
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<ConnectionGuard> {
        let previous = self.active.fetch_add(1, Ordering::SeqCst);
        if previous >= self.max {
            self.active.fetch_sub(1, Ordering::SeqCst);
            None
        } else {
            Some(ConnectionGuard {
                limiter: self.clone(),
            })
        }
    }
}
pub(crate) struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
}
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.limiter.active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct SocketIdentity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

pub(crate) fn socket_identity(path: &Path) -> io::Result<SocketIdentity> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a socket file",
        ));
    }
    Ok(SocketIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

pub(crate) fn remove_owned_socket(path: &Path, ident: &SocketIdentity) -> bool {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.file_type().is_socket()
                && metadata.dev() == ident.dev
                && metadata.ino() == ident.ino =>
        {
            fs::remove_file(path).is_ok()
        }
        _ => false,
    }
}

pub(crate) fn prepare_socket_parent(parent: &Path, root_daemon: bool) -> Result<(), String> {
    if root_daemon {
        validate_root_socket_parent(parent)
    } else {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create socket directory {}: {e}", parent.display()))?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Cannot secure socket directory {}: {e}", parent.display()))?;
        Ok(())
    }
}

fn validate_root_socket_parent(parent: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(parent).map_err(|e| {
        format!(
            "Root daemon requires an existing managed socket directory {}: {e}",
            parent.display()
        )
    })?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!(
            "Root daemon socket parent must be a real directory: {}",
            parent.display()
        ));
    }
    if !root_socket_directory_is_safe(metadata.uid(), metadata.permissions().mode()) {
        return Err(format!(
            "Root daemon socket parent must be root-owned and not group/world writable: {}",
            parent.display()
        ));
    }
    let canonical = fs::canonicalize(parent)
        .map_err(|e| format!("Cannot resolve socket parent {}: {e}", parent.display()))?;
    if canonical != parent {
        return Err(format!(
            "Root daemon socket parent must not traverse symlinks or dot segments: {}",
            parent.display()
        ));
    }
    let mut ancestor = canonical.as_path();
    loop {
        let metadata = fs::symlink_metadata(ancestor).map_err(|e| {
            format!(
                "Cannot inspect socket parent ancestor {}: {e}",
                ancestor.display()
            )
        })?;
        let mode = metadata.permissions().mode();
        if !writable_socket_ancestor_is_safe(metadata.uid(), mode) {
            return Err(format!(
                "Root daemon socket path traverses an unsafe writable ancestor: {}",
                ancestor.display()
            ));
        }
        let Some(next) = ancestor.parent() else {
            break;
        };
        if next == ancestor {
            break;
        }
        ancestor = next;
    }
    Ok(())
}

pub(crate) fn root_socket_directory_is_safe(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

pub(crate) fn writable_socket_ancestor_is_safe(uid: u32, mode: u32) -> bool {
    uid == 0 && (mode & 0o022 == 0 || mode & 0o1000 != 0)
}

fn peer(stream: &UnixStream) -> Peer {
    let mut c = libc::ucred {
        pid: -1,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut c as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || (len as usize) < std::mem::size_of::<libc::ucred>() {
        return Peer {
            pid: -1,
            uid: u32::MAX,
            gid: u32::MAX,
            comm: "[unresolved]".into(),
        };
    }
    let comm = fs::read_to_string(format!("/proc/{}/comm", c.pid))
        .unwrap_or_else(|_| "[exited]".into())
        .trim()
        .to_string();
    Peer {
        pid: c.pid,
        uid: c.uid,
        gid: c.gid,
        comm,
    }
}

impl Daemon {
    fn client(&self, stream: UnixStream) -> io::Result<()> {
        let creds = peer(&stream);
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut writer = stream;
        loop {
            let line = match read_limited_line(&mut reader) {
                Ok(Some(x)) => x,
                Ok(None) => break,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    let resp = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":format!("Line length exceeded buffer limit ({MAX_BUFFER} bytes)")}});
                    serde_json::to_writer(&mut writer, &resp).ok();
                    writer.write_all(b"\n")?;
                    break;
                }
                Err(e) => return Err(e),
            };
            let txt = String::from_utf8_lossy(&line);
            if txt.trim().is_empty() {
                continue;
            }
            let response = self.dispatch(txt.trim(), &creds);
            serde_json::to_writer(&mut writer, &response).map_err(io::Error::other)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
        Ok(())
    }

    pub(crate) fn dispatch(&self, line: &str, p: &Peer) -> Value {
        let request: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return rpc_error(Value::Null, -32700, "Parse error: Invalid JSON", None),
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        if !request.is_object() || request["jsonrpc"] != "2.0" || request.get("method").is_none() {
            return rpc_error(
                id,
                -32600,
                "Invalid Request: Malformed JSON-RPC 2.0 payload",
                None,
            );
        }
        let Some(method) = request["method"].as_str() else {
            return rpc_error(id, -32600, "Invalid Request: method must be a string", None);
        };
        let params = if request.get("params").is_none_or(Value::is_null) {
            Map::new()
        } else if let Some(m) = request["params"].as_object() {
            m.clone()
        } else {
            return rpc_error(
                id,
                -32602,
                "Invalid params: Parameters must be an object",
                None,
            );
        };
        match method {
            "ping" => rpc_result(
                id,
                json!({"status":"ok","version":VERSION,"uptime_sec":(self.started.elapsed().as_secs_f64()*100.).round()/100.,"daemon_pid":std::process::id()}),
            ),
            "status" => {
                let mut s = match self.state.status() {
                    Ok(status) => status,
                    Err(error) => {
                        return rpc_error(
                            id,
                            -32603,
                            format!("Internal audit/state error: {error}"),
                            Some(json!({"reason":"AUDIT_FAILURE"})),
                        );
                    }
                };
                if let Some(m) = s.as_object_mut() {
                    m.insert("socket_path".into(), json!(self.socket));
                    m.insert("daemon_pid".into(), json!(std::process::id()));
                }
                rpc_result(id, s)
            }
            "arm" => self.arm_rpc(id, params, p),
            "extend" => {
                let seconds = params.get("seconds").and_then(Value::as_u64);
                let quota = params.get("quota").and_then(Value::as_u64);
                match self.state.extend(seconds, quota, p.uid, p.pid) {
                    Ok(result) => rpc_result(id, result),
                    Err(error) => rpc_error(
                        id,
                        error.code,
                        error.message,
                        error.reason.map(|reason| json!({"reason": reason})),
                    ),
                }
            }
            "disarm" => match self.state.disarm(p.uid) {
                Ok(result) => rpc_result(id, result),
                Err(error) => rpc_error(
                    id,
                    -32603,
                    format!("Disarmed, but could not durably audit the transition: {error}"),
                    Some(json!({"reason":"AUDIT_FAILURE"})),
                ),
            },
            "exec" => self.exec_rpc(id, params, p),
            "logs" => self.logs_rpc(id, params, p),
            _ => rpc_error(id, -32601, format!("Method '{method}' not found"), None),
        }
    }

    fn logs_rpc(&self, id: Value, pms: Map<String, Value>, p: &Peer) -> Value {
        if !self.state.allows_management_uid(p.uid) {
            return rpc_error(
                id,
                -32003,
                "Permission denied: audit logs require root privileges",
                None,
            );
        }
        let limit = match pms.get("limit") {
            None => 20,
            Some(Value::Number(n)) => n.as_u64().unwrap_or(20) as usize,
            _ => 20,
        };
        let limit = limit.clamp(1, 1000);
        match self.state.audit().tail_lines(limit) {
            Ok(lines) => rpc_result(id, json!({ "lines": lines })),
            Err(e) => rpc_error(id, -32603, format!("Failed to read audit logs: {e}"), None),
        }
    }

    fn arm_rpc(&self, id: Value, pms: Map<String, Value>, p: &Peer) -> Value {
        let forever = match pms.get("forever") {
            None => false,
            Some(Value::Bool(v)) => *v,
            _ => {
                return rpc_error(
                    id,
                    -32602,
                    "Invalid params: forever must be a boolean",
                    Some(json!({"reason":"INVALID_PARAMS"})),
                );
            }
        };
        let explicit = pms.contains_key("duration_seconds") || pms.contains_key("timeout_seconds");
        if forever && explicit {
            return rpc_error(
                id,
                -32602,
                "Invalid params: 'forever' and a duration are mutually exclusive",
                Some(json!({"reason":"INVALID_PARAMS"})),
            );
        }
        let dval = pms
            .get("duration_seconds")
            .or_else(|| pms.get("timeout_seconds"));
        let duration = match dval {
            None => None,
            Some(Value::Number(n)) => n.as_u64(),
            _ => None,
        };
        if dval.is_some() && duration.is_none() {
            return rpc_error(
                id,
                -32602,
                "Invalid params: duration_seconds must be an integer",
                Some(json!({"reason":"INVALID_PARAMS"})),
            );
        }
        let quota = match pms.get("quota") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => n.as_u64(),
            _ => None,
        };
        if pms.get("quota").is_some_and(|v| !v.is_null()) && quota.is_none() {
            return rpc_error(
                id,
                -32602,
                "Invalid params: quota must be a positive integer",
                Some(json!({"reason":"INVALID_PARAMS"})),
            );
        }
        match self.state.arm(duration, quota, forever, p.uid, p.pid) {
            Ok(v) => rpc_result(id, v),
            Err(e) => rpc_error(id, e.code, e.message, e.reason.map(|r| json!({"reason":r}))),
        }
    }

    pub(crate) fn exec_rpc(&self, id: Value, params: Map<String, Value>, p: &Peer) -> Value {
        let command = match params.get("command").or_else(|| params.get("cmd")) {
            Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
            None => {
                return rpc_error(
                    id,
                    -32602,
                    "Invalid params: 'command' is required",
                    Some(json!({"reason":"INVALID_PARAMS"})),
                );
            }
            Some(Value::String(_)) => {
                return rpc_error(
                    id,
                    -32602,
                    "Invalid params: 'command' must not be blank",
                    Some(json!({"reason":"INVALID_PARAMS"})),
                );
            }
            _ => {
                return rpc_error(
                    id,
                    -32602,
                    "Invalid params: 'command' must be a string",
                    Some(json!({"reason":"INVALID_PARAMS"})),
                );
            }
        };
        if command.chars().count() > MAX_COMMAND {
            return rpc_error(
                id,
                -32602,
                format!("Invalid params: 'command' exceeds the {MAX_COMMAND}-character limit"),
                Some(json!({"reason":"COMMAND_TOO_LONG"})),
            );
        }
        let raw = params
            .get("timeout_seconds")
            .or_else(|| params.get("timeout"));
        let timeout = match raw {
            None | Some(Value::Null) => 60.0,
            Some(Value::Number(n)) => n.as_f64().unwrap_or(-1.),
            _ => -1.,
        };
        if !timeout.is_finite() || timeout <= 0.0 {
            return rpc_error(
                id,
                -32602,
                "Invalid params: 'timeout_seconds' must be a positive number",
                Some(json!({"reason":"INVALID_PARAMS"})),
            );
        }
        let timeout = timeout.min(3600.);
        let workdir = match params.get("workdir") {
            None => Some("/"),
            Some(Value::String(s)) => Some(s.as_str()),
            Some(Value::Null) => None,
            _ => {
                return rpc_error(
                    id,
                    -32602,
                    "Invalid params: 'workdir' must be a string",
                    Some(json!({"reason":"INVALID_PARAMS"})),
                );
            }
        };
        let env = params.get("env");
        let rejected = match self
            .state
            .reject_if_disarmed(p.pid, p.uid, p.gid, &p.comm, &command)
        {
            Ok(rejected) => rejected,
            Err(error) => {
                return rpc_error(
                    id,
                    -32603,
                    format!("Internal audit/state error: {error}"),
                    Some(json!({"reason":"AUDIT_FAILURE"})),
                );
            }
        };
        if let Some(message) = rejected {
            return admit_error(id, message);
        }
        let _exec = self.exec_lock.lock().unwrap_or_else(|e| e.into_inner());
        let rejected = match self
            .state
            .reject_if_disarmed(p.pid, p.uid, p.gid, &p.comm, &command)
        {
            Ok(rejected) => rejected,
            Err(error) => {
                return rpc_error(
                    id,
                    -32603,
                    format!("Internal audit/state error: {error}"),
                    Some(json!({"reason":"AUDIT_FAILURE"})),
                );
            }
        };
        if let Some(message) = rejected {
            return admit_error(id, message);
        }
        let resolved_workdir = match self.executor.resolve_workdir(workdir) {
            Ok(directory) => directory,
            Err(error) => {
                let (code, message, data) = executor::error(error);
                return rpc_error(id, code, message, Some(data));
            }
        };
        let verdict = guardrails::evaluate_at(&command, &resolved_workdir.path);
        if !verdict.allowed {
            let rule = verdict.rule.unwrap_or("RULE_GUARDRAIL");
            let reason = verdict.reason;
            let category = verdict.category;
            if let Err(error) = self.state.audit_event(
                "EXEC_BLOCKED",
                Some(p.pid),
                Some(p.uid),
                Some(p.gid),
                Some(&p.comm),
                object(&[
                    ("command", json!(command)),
                    ("decision", json!("GUARDRAIL_BLOCKED")),
                    ("rule", json!(rule)),
                    ("reason", json!(reason)),
                    ("exit_code", json!(126)),
                    (
                        "category",
                        category.map(|x| json!(x)).unwrap_or(Value::Null),
                    ),
                ]),
            ) {
                return rpc_error(
                    id,
                    -32603,
                    format!("Internal audit error: {error}"),
                    Some(json!({"reason":"AUDIT_FAILURE"})),
                );
            }
            return rpc_error(
                id,
                -32002,
                format!("Destabilization guardrail violation: {reason}"),
                Some(json!({"rule":rule,"reason":reason,"category":category})),
            );
        }
        let admission = match self.state.admit(p.pid, p.uid, p.gid, &p.comm, &command) {
            Ok(a) => a,
            Err(e) => return admit_error(id, e),
        };
        let effective = admission
            .remaining_seconds
            .filter(|x| *x > 0.)
            .map(|x| timeout.min(x))
            .unwrap_or(timeout);
        if let Err(error) = self.state.audit_event(
            "EXEC_START",
            Some(p.pid),
            Some(p.uid),
            Some(p.gid),
            Some(&p.comm),
            object(&[("command", json!(command)), ("decision", json!("ADMITTED"))]),
        ) {
            return rpc_error(
                id,
                -32603,
                format!("Internal audit error: {error}"),
                Some(json!({"reason":"AUDIT_FAILURE"})),
            );
        }
        match self
            .executor
            .execute(&command, effective, &resolved_workdir, env, &admission)
        {
            Err(e) => {
                if let Err(audit_error) = self.state.refund_quota() {
                    return rpc_error(
                        id,
                        -32603,
                        format!(
                            "Execution failed and quota refund could not be audited: {audit_error}"
                        ),
                        Some(json!({"reason":"AUDIT_FAILURE"})),
                    );
                }
                let (code, msg, data) = executor::error(e);
                rpc_error(id, code, msg, Some(data))
            }
            Ok(result) => {
                let val = result.value();
                let event_type = if result.timed_out {
                    "EXEC_TIMEOUT"
                } else {
                    "EXEC_ALLOWED"
                };
                let mut event_data = object(&[
                    ("command", json!(command)),
                    ("exit_code", json!(result.exit_code)),
                    ("duration_ms", json!(result.duration_ms)),
                    ("timed_out", json!(result.timed_out)),
                ]);
                if !result.timed_out {
                    event_data.insert("decision".into(), json!("ALLOWED"));
                }
                if let Err(error) = self
                    .state
                    .record_execution(event_type, p.pid, p.uid, p.gid, &p.comm, event_data)
                {
                    return rpc_error(
                        id,
                        -32603,
                        format!(
                            "Command completed but its result could not be durably audited: {error}"
                        ),
                        Some(json!({"reason":"AUDIT_FAILURE"})),
                    );
                }
                if result.timed_out {
                    rpc_error(
                        id,
                        -32004,
                        format!("Execution timed out after {effective:?}s"),
                        Some(val),
                    )
                } else {
                    rpc_result(id, val)
                }
            }
        }
    }
}

pub(crate) fn admit_error(id: Value, message: String) -> Value {
    let (code, reason) = if message.contains("audit") || message.contains("Audit") {
        (-32603, "AUDIT_FAILURE")
    } else if message.contains("quota") {
        (-32001, "QUOTA_EXHAUSTED")
    } else if message.starts_with("Invalid params") {
        (-32602, "INVALID_PARAMS")
    } else {
        (-32001, "DISARMED")
    };
    rpc_error(id, code, message, Some(json!({"reason": reason})))
}

#[cfg(test)]
mod tests;
