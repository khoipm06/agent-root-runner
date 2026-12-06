use super::*;

/// F1: bound the command text embedded in audit records. The copy is
/// capped at an absolute byte budget with an explicit truncation marker,
/// so no caller can amplify the audit log regardless of what the RPC
/// layer enforces.
pub(super) fn audit_command(command: &str) -> String {
    if command.len() <= MAX_AUDIT_COMMAND_BYTES {
        return command.to_string();
    }
    // Leave room for the marker inside the cap and never split a UTF-8
    // character.
    let mut cut = MAX_AUDIT_COMMAND_BYTES - AUDIT_COMMAND_MARKER.len();
    while cut > 0 && !command.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{AUDIT_COMMAND_MARKER}", &command[..cut])
}
/// F1/F7: every EXEC_* audit record names the arm session it belongs to
/// (explicit null when no session exists), and the peer-supplied command
/// copy respects the byte cap.
pub(super) fn tag_exec_record(
    g: &Inner,
    event_type: &str,
    data: &mut serde_json::Map<String, Value>,
) {
    if event_type.starts_with("EXEC_") {
        data.entry("session_id".to_string()).or_insert_with(|| {
            g.session
                .as_ref()
                .map(|s| json!(s.id))
                .unwrap_or(Value::Null)
        });
    }
    if let Some(Value::String(command)) = data.get_mut("command")
        && command.len() > MAX_AUDIT_COMMAND_BYTES
    {
        *command = audit_command(command);
    }
}
/// Mirrors `spawn_permit`: would this admission still be allowed to
/// spawn right now? Used to keep EXEC_START truthful (F7).
pub(super) fn admission_still_valid(g: &Inner, a: &Admission) -> bool {
    !g.audit_failed
        && g.generation == a.generation
        && (g.armed || a.final_slot && g.last.as_deref() == Some("QUOTA_EXHAUSTED"))
        && !a
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
}
pub(super) fn expired(g: &Inner) -> bool {
    g.session
        .as_ref()
        .and_then(|s| {
            s.duration
                .map(|d| s.mono.elapsed() >= Duration::from_secs(d))
        })
        .unwrap_or(false)
}
pub(super) fn active_elapsed(g: &Inner) -> f64 {
    g.session
        .as_ref()
        .map(|s| {
            let elapsed = s.mono.elapsed().as_secs_f64();
            s.duration.map(|d| elapsed.min(d as f64)).unwrap_or(elapsed)
        })
        .unwrap_or(0.)
}
pub(super) fn status_inner(g: &Inner) -> Value {
    let s = g.session.as_ref();
    let timed = if g.armed { s } else { None };
    // F9 (documented intent): the quota fields deliberately keep
    // describing the most recent arm session even while disarmed — a
    // QUOTA_LOCK disarm must still report quota_remaining: 0, matching
    // commands_executed and the callers that rely on it. Only the time
    // fields above are nulled when disarmed.
    let duration = timed.and_then(|s| s.duration);
    let forever = g.armed && s.is_some_and(|s| s.duration.is_none() && s.quota.is_none());
    let rem = if !g.armed {
        None
    } else {
        s.and_then(|s| {
            s.duration.map(|d| {
                let left = (d as f64 - s.mono.elapsed().as_secs_f64()).max(0.);
                json!((left * 10.).ceil() / 10.)
            })
        })
    };
    let exp = timed.and_then(|s| s.duration.map(|d| ts(s.started + Duration::from_secs(d))));
    json!({"state":if g.armed{"ARMED"}else{"DISARMED"},"is_armed":g.armed,"forever":forever,"session_id":timed.map(|s|json!(s.id)).unwrap_or(Value::Null),"armed_at":timed.map(|s|json!(ts(s.started))).unwrap_or(Value::Null),"expires_at":exp.map(|x|json!(x)).unwrap_or(Value::Null),"remaining_seconds":rem.unwrap_or(Value::Null),"timeout_seconds":duration.map(|x|json!(x)).unwrap_or(Value::Null),"duration_seconds":duration.map(|x|json!(x)).unwrap_or(Value::Null),"quota_limit":s.and_then(|s|s.quota).map(|x|json!(x)).unwrap_or(Value::Null),"quota":s.and_then(|s|s.quota).map(|x|json!(x)).unwrap_or(Value::Null),"quota_remaining":s.and_then(|s|s.left).map(|x|json!(x)).unwrap_or(Value::Null),"commands_executed":g.commands,"lifetime_commands":g.lifetime})
}
pub(super) fn ts(t: SystemTime) -> String {
    let dt: DateTime<Utc> = t.into();
    dt.to_rfc3339_opts(SecondsFormat::Micros, true)
}
pub(super) fn round2(v: f64) -> f64 {
    (v * 100.).round() / 100.
}

use crate::guardrails::GUARDRAIL_CATEGORIES;

pub(super) fn validate_arm_session_fence(
    g: &Inner,
    policy: &GuardrailPolicy,
    expected_session_id: Option<Option<&str>>,
) -> Result<(), RpcError> {
    let current_sid = if g.armed {
        g.session.as_ref().map(|s| s.id.as_str())
    } else {
        None
    };
    if let Some(expected) = expected_session_id
        && current_sid != expected
    {
        return Err(RpcError {
            code: -32000,
            message:
                "Active ARM session changed before confirmation completed; review current state and retry."
                    .into(),
            reason: Some("SESSION_MISMATCH".into()),
        });
    }
    if policy.has_any_bypass()
        && let Some(active_sid) = current_sid
        && expected_session_id != Some(Some(active_sid))
    {
        return Err(RpcError {
            code: -32000,
            message: "Refusing to replace an active ARM session with bypassed guardrails unless the replaced session ID is explicitly confirmed."
                .into(),
            reason: Some("SESSION_MISMATCH".into()),
        });
    }
    Ok(())
}

pub(super) fn validate_and_normalize_policy(
    mut policy: GuardrailPolicy,
    acknowledge_risk: bool,
) -> Result<GuardrailPolicy, RpcError> {
    for category in &policy.disabled_categories {
        if !GuardrailPolicy::is_valid_category(category) {
            return Err(RpcError::invalid(format!(
                "unknown guardrail category '{category}'"
            )));
        }
    }
    policy.normalize();
    if policy.has_any_bypass() && !acknowledge_risk {
        return Err(RpcError::invalid(
            "disabling OS safety guardrails requires explicit operator risk acceptance (acknowledge_risk=true)",
        ));
    }
    Ok(policy)
}

pub(super) fn guardrails_status_inner(g: &Inner) -> Value {
    let active = if g.armed {
        g.session.as_ref().map(|s| &s.guardrails)
    } else {
        None
    };
    let danger_mode = active.is_some_and(|p| p.disable_all);
    let disabled: Vec<&str> = active
        .map(|p| p.disabled_categories.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let partial_bypass = !danger_mode && !disabled.is_empty();
    let sid = if g.armed {
        g.session
            .as_ref()
            .map(|s| json!(s.id))
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let categories: Vec<Value> = GUARDRAIL_CATEGORIES
        .iter()
        .map(|c| {
            let is_disabled = danger_mode || disabled.contains(&c.id);
            json!({
                "id": c.id,
                "title": c.title,
                "description": c.description,
                "enabled": !is_disabled,
            })
        })
        .collect();
    json!({
        "is_armed": g.armed,
        "session_id": sid,
        "generation": g.generation,
        "danger_mode": danger_mode,
        "partial_bypass": partial_bypass,
        "disabled_categories": disabled,
        "categories": categories,
    })
}

pub struct ActiveProcess {
    pgid: i32,
    reaped: Mutex<bool>,
}
impl ActiveProcess {
    pub fn new(pgid: i32) -> Self {
        Self {
            pgid,
            reaped: Mutex::new(false),
        }
    }

    /// Non-blocking check for whether the direct child has exited without
    /// reaping it yet. While the child remains an unreaped zombie, its PID and
    /// process group ID cannot be recycled, so `sweep_and_reap` and concurrent
    /// `terminate` calls can sweep descendants safely before reaping.
    fn child_ready_without_reap(&self) -> std::io::Result<bool> {
        if self.pgid <= 0 {
            return Ok(true);
        }
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                self.pgid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if rc == 0 {
            return Ok(info.si_signo != 0);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ECHILD) {
            return Ok(true);
        }
        Err(err)
    }

    fn sweep_and_reap(
        &self,
        child: &mut std::process::Child,
    ) -> std::io::Result<Option<std::process::ExitStatus>> {
        let mut reaped = self.reaped.lock().unwrap_or_else(|e| e.into_inner());
        if !*reaped && self.pgid > 0 {
            crate::executor::kill_process_tree(self.pgid);
        }
        let status = child.try_wait()?;
        if status.is_some() {
            *reaped = true;
        }
        Ok(status)
    }

    pub fn try_wait(
        &self,
        child: &mut std::process::Child,
    ) -> std::io::Result<Option<std::process::ExitStatus>> {
        if !self.child_ready_without_reap()? {
            return Ok(None);
        }
        self.sweep_and_reap(child)
    }

    pub fn wait(
        &self,
        child: &mut std::process::Child,
    ) -> std::io::Result<std::process::ExitStatus> {
        loop {
            match self.try_wait(child) {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    pub fn kill_group(&self) {
        let reaped = self.reaped.lock().unwrap_or_else(|e| e.into_inner());
        if !*reaped && self.pgid > 0 {
            unsafe {
                libc::kill(-self.pgid, libc::SIGKILL);
            }
        }
    }

    pub fn terminate(&self) {
        let reaped = self.reaped.lock().unwrap_or_else(|e| e.into_inner());
        if !*reaped && self.pgid > 0 {
            crate::executor::kill_process_tree(self.pgid);
        }
    }
}

pub(super) fn kill_target(target: Option<Arc<ActiveProcess>>) {
    if let Some(proc) = target {
        proc.terminate();
    }
}

impl StateMachine {
    #[cfg(test)]
    pub fn set_guardrails(
        &self,
        policy: GuardrailPolicy,
        acknowledge_risk: bool,
        uid: u32,
        pid: i32,
    ) -> Result<Value, RpcError> {
        self.set_guardrails_checked(policy, acknowledge_risk, None, None, uid, pid)
    }

    pub fn set_guardrails_checked(
        &self,
        policy: GuardrailPolicy,
        acknowledge_risk: bool,
        expected_session_id: Option<&str>,
        expected_generation: Option<u64>,
        uid: u32,
        pid: i32,
    ) -> Result<Value, RpcError> {
        if !self.allows_management_uid(uid) {
            return Err(RpcError::permission(format!(
                "Permission denied: Configuring guardrails requires root privileges (peer_uid == 0, got {uid})."
            )));
        }
        let policy = validate_and_normalize_policy(policy, acknowledge_risk)?;
        let mut g = self
            .inner
            .lock()
            .map_err(|_| RpcError::internal("state mutex poisoned"))?;
        if g.audit_failed {
            return Err(RpcError::internal(
                "Audit logging previously failed; the daemon is fail-closed.",
            ));
        }
        if g.in_flight {
            return Err(RpcError {
                code: -32000,
                message: "Cannot update guardrail policy while a command is executing; \
                          wait for it to complete or disarm first."
                    .into(),
                reason: Some("COMMAND_IN_FLIGHT".into()),
            });
        }
        if g.armed
            && expired(&g)
            && let Err(e) = self.transition(&mut g, "TIMEOUT_EXPIRED", "TIMEOUT_LOCK", None)
        {
            return Err(RpcError::internal(e));
        }
        if !g.armed {
            return Err(RpcError::invalid(
                "No active ARM session; guardrail overrides are session-scoped. Arm the daemon first.",
            ));
        }
        let sid = {
            let Some(session) = g.session.as_ref() else {
                return Err(RpcError::invalid("No active ARM session"));
            };
            if let Some(expected_sid) = expected_session_id
                && session.id != expected_sid
            {
                return Err(RpcError {
                    code: -32001,
                    message: format!(
                        "Active ARM session changed (expected '{expected_sid}', active '{}'); refresh and confirm again.",
                        session.id
                    ),
                    reason: Some("SESSION_MISMATCH".into()),
                });
            }
            if let Some(expected_gen) = expected_generation
                && g.generation != expected_gen
            {
                return Err(RpcError {
                    code: -32001,
                    message: format!(
                        "Guardrail policy or session changed concurrently (expected revision {expected_gen}, active {}); refresh and confirm again.",
                        g.generation
                    ),
                    reason: Some("CONCURRENT_POLICY_CHANGE".into()),
                });
            }
            session.id.clone()
        };
        if let Some(session) = g.session.as_mut() {
            session.guardrails = policy.clone();
        }
        g.generation += 1;
        let disabled_vec: Vec<String> = policy.disabled_categories.iter().cloned().collect();
        let result = guardrails_status_inner(&g);
        if let Err(error) = self.emit_locked(
            &mut g,
            "GUARDRAILS_UPDATED",
            AuditPeer {
                pid: Some(pid),
                uid: Some(uid),
                ..Default::default()
            },
            object(&[
                ("session_id", json!(sid)),
                ("danger_mode", json!(policy.disable_all)),
                ("disabled_categories", json!(disabled_vec)),
                ("acknowledged_risk", json!(acknowledge_risk)),
            ]),
        ) {
            g.armed = false;
            g.session = None;
            let target = g.active_proc.clone();
            drop(g);
            kill_target(target);
            return Err(RpcError::internal(format!(
                "Cannot durably audit guardrail policy update; the daemon is fail-closed: {error}"
            )));
        }
        Ok(result)
    }

    pub fn guardrails_status(&self) -> Result<Value, String> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| "state mutex poisoned".to_string())?;
        if g.armed && expired(&g) {
            self.transition(&mut g, "TIMEOUT_EXPIRED", "TIMEOUT_LOCK", None)?;
        }
        Ok(guardrails_status_inner(&g))
    }

    pub fn active_guardrail_policy(&self) -> Result<(GuardrailPolicy, u64), String> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| "state mutex poisoned".to_string())?;
        if g.audit_failed {
            return Err("Audit logging previously failed; the daemon is fail-closed.".into());
        }
        if g.armed && expired(&g) {
            self.transition(&mut g, "TIMEOUT_EXPIRED", "TIMEOUT_LOCK", None)?;
        }
        let generation = g.generation;
        if !g.armed {
            return Ok((GuardrailPolicy::default(), generation));
        }
        let policy = g
            .session
            .as_ref()
            .map(|s| s.guardrails.clone())
            .unwrap_or_default();
        Ok((policy, generation))
    }

    pub fn admission_expired(&self, admission: &Admission) -> bool {
        if admission
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return true;
        }
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.last.as_deref() == Some("TIMEOUT_EXPIRED")
            && g.session
                .as_ref()
                .is_some_and(|s| s.id == admission.session_id)
    }

    pub fn audit_blocked_if_generation(
        &self,
        expected_generation: u64,
        peer_pid: i32,
        peer_uid: u32,
        peer_gid: u32,
        peer_comm: &str,
        mut data: serde_json::Map<String, Value>,
    ) -> Result<bool, String> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| "state mutex poisoned".to_string())?;
        if g.audit_failed {
            return Err("Audit logging previously failed; the daemon is fail-closed.".into());
        }
        if g.generation != expected_generation {
            return Ok(false);
        }
        tag_exec_record(&g, "EXEC_BLOCKED", &mut data);
        let result = self.emit_locked(
            &mut g,
            "EXEC_BLOCKED",
            AuditPeer {
                pid: Some(peer_pid),
                uid: Some(peer_uid),
                gid: Some(peer_gid),
                comm: Some(peer_comm),
            },
            data,
        );
        if result.is_err() {
            let target = g.active_proc.clone();
            drop(g);
            kill_target(target);
        }
        result.map(|()| true)
    }

    pub fn audit_exec_start(
        &self,
        peer_pid: i32,
        peer_uid: u32,
        peer_gid: u32,
        peer_comm: &str,
        data: serde_json::Map<String, Value>,
    ) -> Result<bool, String> {
        self.audit_event_inner(
            "EXEC_START",
            Some(peer_pid),
            Some(peer_uid),
            Some(peer_gid),
            Some(peer_comm),
            data,
        )
    }

    pub fn audit_exec_aborted(
        &self,
        session_id: &str,
        peer_pid: i32,
        peer_uid: u32,
        peer_gid: u32,
        peer_comm: &str,
        command: &str,
    ) -> Result<(), String> {
        let data = object(&[
            ("session_id", json!(session_id)),
            ("command", json!(command)),
            ("decision", json!("ABORTED")),
            ("reason", json!("ADMISSION_INVALIDATED_BEFORE_SPAWN")),
        ]);
        self.audit_event_inner(
            "EXEC_ABORTED",
            Some(peer_pid),
            Some(peer_uid),
            Some(peer_gid),
            Some(peer_comm),
            data,
        )
        .map(|_| ())
    }

    pub(super) fn audit_event_inner(
        &self,
        event_type: &str,
        peer_pid: Option<i32>,
        peer_uid: Option<u32>,
        peer_gid: Option<u32>,
        peer_comm: Option<&str>,
        mut data: serde_json::Map<String, Value>,
    ) -> Result<bool, String> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| "state mutex poisoned".to_string())?;
        let mut effective_event = event_type;
        let mut emitted_start = event_type == "EXEC_START";
        if event_type == "EXEC_START"
            && let Some(admit) = g.last_admit.as_ref()
            && !admission_still_valid(&g, admit)
        {
            let command = data.get("command").cloned().unwrap_or(Value::Null);
            let sid = admit.session_id.clone();
            effective_event = "EXEC_ABORTED";
            emitted_start = false;
            data = object(&[
                ("session_id", json!(sid)),
                ("command", command),
                ("decision", json!("ABORTED")),
                ("reason", json!("ADMISSION_INVALIDATED_BEFORE_SPAWN")),
            ]);
        }
        tag_exec_record(&g, effective_event, &mut data);
        let result = self.emit_locked(
            &mut g,
            effective_event,
            AuditPeer {
                pid: peer_pid,
                uid: peer_uid,
                gid: peer_gid,
                comm: peer_comm,
            },
            data,
        );
        if result.is_err() {
            let target = g.active_proc.clone();
            drop(g);
            kill_target(target);
        }
        result.map(|()| emitted_start)
    }
}
