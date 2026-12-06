mod socket;
use self::socket::*;

use serde_json::{Map, Value, json};
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
};
use std::collections::BTreeSet;
use std::io::{self, BufReader};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicI32, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use crate::VERSION;
use crate::audit::{AuditLogger, object};
use crate::executor::{self, Executor};
use crate::guardrails::{self, GuardrailPolicy};
use crate::rpc::{MAX_BUFFER, read_limited_line, rpc_error, rpc_result, send_json_line};
use crate::state::StateMachine;

pub const MAX_COMMAND: usize = 65_536;
const MAX_CLIENTS: usize = 256;
const MAX_QUEUED_EXECS: usize = 32;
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
    pub(crate) exec_waiters: Arc<ConnectionLimiter>,
    #[cfg(test)]
    pub(crate) after_eval_hook: Option<Arc<dyn Fn() + Send + Sync>>,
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
        exec_waiters: Arc::new(ConnectionLimiter::new(MAX_QUEUED_EXECS)),
        #[cfg(test)]
        after_eval_hook: None,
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
            Ok((stream, _)) => {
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
                    let _ = send_json_line(&stream, &response);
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

impl Daemon {
    fn client(&self, stream: UnixStream) -> io::Result<()> {
        let creds = peer(&stream);
        let writer = stream.try_clone()?;
        let mut reader = BufReader::new(stream);
        loop {
            let line = match read_limited_line(&mut reader) {
                Ok(Some(x)) => x,
                Ok(None) => break,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    let resp = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":format!("Line length exceeded buffer limit ({MAX_BUFFER} bytes)")}});
                    let _ = send_json_line(&writer, &resp);
                    break;
                }
                Err(e) => return Err(e),
            };
            let txt = String::from_utf8_lossy(&line);
            if txt.trim().is_empty() {
                continue;
            }
            let response = self.dispatch(txt.trim(), &creds);
            send_json_line(&writer, &response)?;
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
                let seconds = match params.get("seconds") {
                    None | Some(Value::Null) => None,
                    Some(Value::Number(n)) if n.as_u64().is_some() => n.as_u64(),
                    _ => {
                        return rpc_error(
                            id,
                            -32602,
                            "Invalid params: seconds must be a positive integer",
                            Some(json!({"reason":"INVALID_PARAMS"})),
                        );
                    }
                };
                let quota = match params.get("quota") {
                    None | Some(Value::Null) => None,
                    Some(Value::Number(n)) if n.as_u64().is_some() => n.as_u64(),
                    _ => {
                        return rpc_error(
                            id,
                            -32602,
                            "Invalid params: quota must be a positive integer",
                            Some(json!({"reason":"INVALID_PARAMS"})),
                        );
                    }
                };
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
            "guardrails_status" => match self.state.guardrails_status() {
                Ok(result) => rpc_result(id, result),
                Err(error) => rpc_error(
                    id,
                    -32603,
                    format!("Internal audit/state error: {error}"),
                    Some(json!({"reason":"AUDIT_FAILURE"})),
                ),
            },
            "guardrails" => self.guardrails_rpc(id, params, p),
            "exec" => self.exec_rpc(id, params, p),
            "logs" => self.logs_rpc(id, params, p),
            _ => rpc_error(id, -32601, format!("Method '{method}' not found"), None),
        }
    }

    fn guardrails_rpc(&self, id: Value, pms: Map<String, Value>, p: &Peer) -> Value {
        let (policy, acknowledge_risk) = match parse_policy_params(&id, &pms, "disable_all") {
            Ok(v) => v,
            Err(err_resp) => return err_resp,
        };
        let expected_session_id = match pms.get("expected_session_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            _ => {
                return rpc_error(
                    id,
                    -32602,
                    "Invalid params: expected_session_id must be a string",
                    Some(json!({"reason":"INVALID_PARAMS"})),
                );
            }
        };
        let expected_generation = match pms.get("expected_generation") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) if n.as_u64().is_some() => n.as_u64(),
            _ => {
                return rpc_error(
                    id,
                    -32602,
                    "Invalid params: expected_generation must be an unsigned integer",
                    Some(json!({"reason":"INVALID_PARAMS"})),
                );
            }
        };
        match self.state.set_guardrails_checked(
            policy,
            acknowledge_risk,
            expected_session_id,
            expected_generation,
            p.uid,
            p.pid,
        ) {
            Ok(v) => rpc_result(id, v),
            Err(e) => rpc_error(id, e.code, e.message, e.reason.map(|r| json!({"reason":r}))),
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
            Ok(lines) => rpc_result(
                id,
                json!({
                    "lines": lines,
                    "audit_log_path": self.state.audit().path().to_string_lossy(),
                }),
            ),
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
        if forever && quota.is_some() {
            return rpc_error(
                id,
                -32602,
                "Invalid params: 'forever' and command quota are mutually exclusive",
                Some(json!({"reason":"INVALID_PARAMS"})),
            );
        }
        if explicit && quota.is_some() {
            return rpc_error(
                id,
                -32602,
                "Invalid params: duration and command quota are mutually exclusive",
                Some(json!({"reason":"INVALID_PARAMS"})),
            );
        }
        let expected_session_id = match pms.get("expected_session_id") {
            None => None,
            Some(Value::Null) => Some(None),
            Some(Value::String(s)) if !s.is_empty() => Some(Some(s.as_str())),
            _ => {
                return rpc_error(
                    id,
                    -32602,
                    "Invalid params: expected_session_id must be a non-empty string or null",
                    Some(json!({"reason":"INVALID_PARAMS"})),
                );
            }
        };
        let (policy, acknowledge_risk) = match parse_policy_params(&id, &pms, "danger_mode") {
            Ok(v) => v,
            Err(err_resp) => return err_resp,
        };
        match self.state.arm_with_policy_checked(
            duration,
            quota,
            forever,
            policy,
            acknowledge_risk,
            expected_session_id,
            p.uid,
            p.pid,
        ) {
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
        let requested_timeout = match raw {
            None | Some(Value::Null) => 60.0,
            Some(Value::Number(n)) => n.as_f64().unwrap_or(-1.),
            _ => -1.,
        };
        if !requested_timeout.is_finite() || requested_timeout <= 0.0 {
            return rpc_error(
                id,
                -32602,
                "Invalid params: 'timeout_seconds' must be a positive number",
                Some(json!({"reason":"INVALID_PARAMS"})),
            );
        }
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
        let Some(_exec_waiter) = self.exec_waiters.try_acquire() else {
            return rpc_error(
                id,
                -32000,
                format!(
                    "Server busy: more than {MAX_QUEUED_EXECS} exec requests already queued; retry shortly"
                ),
                Some(json!({"reason":"EXEC_QUEUE_FULL"})),
            );
        };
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
        let mut attempt = 0u8;
        let (timeout, resolved_workdir, admission) = loop {
            let (active_policy, policy_gen) = match self.state.active_guardrail_policy() {
                Ok(pair) => pair,
                Err(error) => {
                    return rpc_error(
                        id,
                        -32603,
                        format!("Internal audit/state error: {error}"),
                        Some(json!({"reason":"AUDIT_FAILURE"})),
                    );
                }
            };
            let timeout = requested_timeout.min(active_policy.max_timeout_seconds());
            if let Err(error) = self.executor.validate_environment(env, &active_policy) {
                let (code, message, data) = executor::error(error);
                return rpc_error(id, code, message, Some(data));
            }
            let resolved_workdir = match self.executor.resolve_workdir(workdir) {
                Ok(directory) => directory,
                Err(error) => {
                    let (code, message, data) = executor::error(error);
                    return rpc_error(id, code, message, Some(data));
                }
            };
            let verdict = guardrails::evaluate_at_with_policy(
                &command,
                &resolved_workdir.path,
                &active_policy,
            );
            #[cfg(test)]
            if let Some(hook) = &self.after_eval_hook {
                hook();
            }
            if !verdict.allowed {
                let rule = verdict.rule.unwrap_or("RULE_GUARDRAIL");
                let reason = verdict.reason;
                let category = verdict.category;
                match self.state.audit_blocked_if_generation(
                    policy_gen,
                    p.pid,
                    p.uid,
                    p.gid,
                    &p.comm,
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
                    Ok(true) => {
                        return rpc_error(
                            id,
                            -32002,
                            format!("Destabilization guardrail violation: {reason}"),
                            Some(json!({"rule":rule,"reason":reason,"category":category})),
                        );
                    }
                    Ok(false) => {
                        if attempt == 0 {
                            attempt += 1;
                            continue;
                        }
                        return admit_error(
                            id,
                            "Session or guardrail policy changed concurrently; retry command."
                                .into(),
                        );
                    }
                    Err(error) => {
                        return rpc_error(
                            id,
                            -32603,
                            format!("Internal audit error: {error}"),
                            Some(json!({"reason":"AUDIT_FAILURE"})),
                        );
                    }
                }
            }
            match self.state.admit_with_generation(
                p.pid,
                p.uid,
                p.gid,
                &p.comm,
                &command,
                Some(policy_gen),
            ) {
                Ok(a) => break (timeout, resolved_workdir, a),
                Err(e) if e.contains("changed concurrently") && attempt == 0 => {
                    attempt += 1;
                }
                Err(e) => return admit_error(id, e),
            }
        };
        let effective = admission
            .remaining_seconds
            .filter(|x| *x > 0.)
            .map(|x| timeout.min(x))
            .unwrap_or(timeout);
        let mut start_data = object(&[
            ("session_id", json!(admission.session_id)),
            ("command", json!(command)),
            ("decision", json!("ADMITTED")),
        ]);
        tag_policy_bypass(&admission.policy, &mut start_data);
        let start_emitted = match self
            .state
            .audit_exec_start(p.pid, p.uid, p.gid, &p.comm, start_data)
        {
            Ok(emitted) => emitted,
            Err(error) => {
                return rpc_error(
                    id,
                    -32603,
                    format!("Internal audit error: {error}"),
                    Some(json!({"reason":"AUDIT_FAILURE"})),
                );
            }
        };
        match self
            .executor
            .execute(&command, effective, &resolved_workdir, env, &admission)
        {
            Err(e) => {
                if start_emitted
                    && matches!(e, executor::ExecError::AdmissionInvalid(_))
                    && let Err(audit_error) = self.state.audit_exec_aborted(
                        &admission.session_id,
                        p.pid,
                        p.uid,
                        p.gid,
                        &p.comm,
                        &command,
                    )
                {
                    return rpc_error(
                        id,
                        -32603,
                        format!(
                            "Execution aborted before start and could not be audited: {audit_error}"
                        ),
                        Some(json!({"reason":"AUDIT_FAILURE"})),
                    );
                }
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
                tag_policy_bypass(&admission.policy, &mut event_data);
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

fn parse_policy_params(
    id: &Value,
    pms: &Map<String, Value>,
    flag_label: &str,
) -> Result<(GuardrailPolicy, bool), Value> {
    let disable_all = match pms.get("disable_all").or_else(|| pms.get("danger_mode")) {
        None => false,
        Some(Value::Bool(v)) => *v,
        _ => {
            return Err(rpc_error(
                id.clone(),
                -32602,
                format!("Invalid params: {flag_label} must be a boolean"),
                Some(json!({"reason":"INVALID_PARAMS"})),
            ));
        }
    };
    let acknowledge_risk = match pms.get("acknowledge_risk") {
        None => false,
        Some(Value::Bool(v)) => *v,
        _ => {
            return Err(rpc_error(
                id.clone(),
                -32602,
                "Invalid params: acknowledge_risk must be a boolean",
                Some(json!({"reason":"INVALID_PARAMS"})),
            ));
        }
    };
    let mut disabled_categories = BTreeSet::new();
    match pms.get("disabled_categories") {
        None | Some(Value::Null) => {}
        Some(Value::Array(arr)) => {
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(rpc_error(
                        id.clone(),
                        -32602,
                        "Invalid params: disabled_categories must contain strings",
                        Some(json!({"reason":"INVALID_PARAMS"})),
                    ));
                };
                disabled_categories.insert(s.to_string());
            }
        }
        _ => {
            return Err(rpc_error(
                id.clone(),
                -32602,
                "Invalid params: disabled_categories must be an array of strings",
                Some(json!({"reason":"INVALID_PARAMS"})),
            ));
        }
    }
    Ok((
        GuardrailPolicy {
            disable_all,
            disabled_categories,
        },
        acknowledge_risk,
    ))
}

fn tag_policy_bypass(policy: &GuardrailPolicy, data: &mut Map<String, Value>) {
    if policy.has_any_bypass() {
        data.insert("danger_mode".into(), json!(policy.disable_all));
        if !policy.disabled_categories.is_empty() {
            let cats: Vec<&str> = policy
                .disabled_categories
                .iter()
                .map(String::as_str)
                .collect();
            data.insert("disabled_categories".into(), json!(cats));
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
    } else if message.contains("changed concurrently") {
        (-32001, "CONCURRENT_POLICY_CHANGE")
    } else {
        (-32001, "DISARMED")
    };
    rpc_error(id, code, message, Some(json!({"reason": reason})))
}

#[cfg(test)]
mod tests;
