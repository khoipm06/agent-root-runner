mod helpers;
pub use self::helpers::ActiveProcess;
use self::helpers::*;

use crate::audit::{AuditLogger, object};
use crate::guardrails::GuardrailPolicy;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, MutexGuard, atomic::AtomicI32};
use std::time::{Duration, Instant, SystemTime};
use uuid::Uuid;

pub const MAX_DURATION_SECONDS: u64 = 86_400;
const DEFAULT_DURATION_SECONDS: u64 = 900;
/// F1: absolute byte cap for the command text embedded in audit records.
/// Whatever the RPC layer does or does not enforce, no caller can
/// amplify the audit log through the command copy.
const MAX_AUDIT_COMMAND_BYTES: usize = 512;
const AUDIT_COMMAND_MARKER: &str = "[truncated]";
pub(super) struct Session {
    pub(super) id: String,
    pub(super) started: SystemTime,
    pub(super) mono: Instant,
    pub(super) duration: Option<u64>,
    pub(super) quota: Option<u64>,
    pub(super) left: Option<u64>,
    pub(super) uid: u32,
    pub(super) pid: i32,
    pub(super) guardrails: GuardrailPolicy,
}
pub(super) struct Inner {
    pub(super) armed: bool,
    pub(super) audit_failed: bool,
    pub(super) session: Option<Session>,
    pub(super) commands: u64,
    pub(super) lifetime: u64,
    pub(super) last: Option<String>,
    pub(super) generation: u64,
    /// F5: an admission lifecycle is in progress (from `admit` until its
    /// result or refund is durably recorded). Re-arm is refused while
    /// set, so an in-flight command is always charged to the session that
    /// authorized it and can never outlive its own accounting.
    pub(super) in_flight: bool,
    /// The most recent successful admission, used to keep EXEC_START
    /// truthful (F7): an admission invalidated before spawn must not be
    /// recorded as ADMITTED.
    pub(super) last_admit: Option<Admission>,
    /// Live child process registered while holding `SpawnPermit`.
    pub(super) active_proc: Option<Arc<ActiveProcess>>,
}
pub struct StateMachine {
    pub(super) inner: Mutex<Inner>,
    #[allow(dead_code)]
    pub(super) pgid: Arc<AtomicI32>,
    pub(super) audit: Arc<AuditLogger>,
    pub(super) allow_user_arm: bool,
}
#[derive(Clone, Debug)]
pub struct Admission {
    pub remaining_seconds: Option<f64>,
    pub policy: GuardrailPolicy,
    pub(crate) deadline: Option<Instant>,
    pub session_id: String,
    pub(super) generation: u64,
    pub(super) final_slot: bool,
}
pub struct SpawnPermit<'a> {
    pub(super) _guard: MutexGuard<'a, Inner>,
}
impl SpawnPermit<'_> {
    pub fn register_child(&mut self, pgid: i32) -> Arc<ActiveProcess> {
        let proc = Arc::new(ActiveProcess::new(pgid));
        self._guard.active_proc = Some(proc.clone());
        proc
    }
}
#[derive(Clone, Copy, Default)]
pub(super) struct AuditPeer<'a> {
    pub(super) pid: Option<i32>,
    pub(super) uid: Option<u32>,
    pub(super) gid: Option<u32>,
    pub(super) comm: Option<&'a str>,
}
#[derive(Debug)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub reason: Option<String>,
}
impl RpcError {
    pub fn invalid(s: impl Into<String>) -> Self {
        Self {
            code: -32602,
            message: format!("Invalid params: {}", s.into()),
            reason: Some("INVALID_PARAMS".into()),
        }
    }
    pub fn permission(s: String) -> Self {
        Self {
            code: -32003,
            message: s,
            reason: Some("PERMISSION_DENIED".into()),
        }
    }
    pub fn internal(s: impl Into<String>) -> Self {
        Self {
            code: -32603,
            message: s.into(),
            reason: None,
        }
    }
}
impl StateMachine {
    pub fn new(audit: Arc<AuditLogger>, pgid: Arc<AtomicI32>, allow_user_arm: bool) -> Self {
        Self {
            inner: Mutex::new(Inner {
                armed: false,
                audit_failed: false,
                session: None,
                commands: 0,
                lifetime: 0,
                last: None,
                generation: 0,
                in_flight: false,
                last_admit: None,
                active_proc: None,
            }),
            pgid,
            audit,
            allow_user_arm,
        }
    }
    pub fn audit(&self) -> &AuditLogger {
        &self.audit
    }
    pub fn allows_management_uid(&self, uid: u32) -> bool {
        uid == 0 || (self.allow_user_arm && uid != u32::MAX)
    }
    /// Adds time and/or quota to the active session.
    pub fn extend(
        &self,
        extra_seconds: Option<u64>,
        extra_quota: Option<u64>,
        uid: u32,
        pid: i32,
    ) -> Result<Value, RpcError> {
        if !self.allows_management_uid(uid) {
            return Err(RpcError::permission(format!(
                "Permission denied: extending ARM requires root privileges (peer_uid == 0, got {uid})."
            )));
        }
        if extra_seconds.is_none() && extra_quota.is_none() {
            return Err(RpcError::invalid(
                "extension must specify positive seconds or quota",
            ));
        }
        if extra_seconds.is_some() && extra_quota.is_some() {
            return Err(RpcError::invalid(
                "extension cannot combine seconds and quota; extend only the active session limit",
            ));
        }
        if let Some(sec) = extra_seconds
            && (sec == 0 || sec > MAX_DURATION_SECONDS)
        {
            return Err(RpcError::invalid(
                "extension seconds must be within 1..=86400",
            ));
        }
        if let Some(q) = extra_quota
            && (q == 0 || q > 1_000_000)
        {
            return Err(RpcError::invalid(
                "extension quota must be within 1..=1000000",
            ));
        }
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
            return Err(RpcError::internal(
                "Cannot extend while a command is executing.",
            ));
        }
        if g.armed
            && expired(&g)
            && let Err(e) = self.transition(&mut g, "TIMEOUT_EXPIRED", "TIMEOUT_LOCK", None)
        {
            return Err(RpcError::internal(e));
        }
        if !g.armed {
            return Err(RpcError::invalid("No active ARM session to extend"));
        }
        let (duration, added_sec, sid, new_left, added_q) = {
            let Some(session) = g.session.as_mut() else {
                return Err(RpcError::invalid("No active ARM session to extend"));
            };
            let (new_duration, added_sec) = if let Some(sec) = extra_seconds {
                let Some(duration) = session.duration else {
                    return Err(RpcError::invalid(
                        "Cannot extend time on a session without a time limit",
                    ));
                };
                let new_duration = duration.saturating_add(sec).min(MAX_DURATION_SECONDS);
                let added = new_duration.saturating_sub(duration);
                session.duration = Some(new_duration);
                (Some(new_duration), added)
            } else {
                (session.duration, 0)
            };

            let (new_left, added_q) = if let Some(q) = extra_quota {
                let Some(current_quota) = session.quota else {
                    return Err(RpcError::invalid(
                        "Cannot extend command quota on a session without a command quota",
                    ));
                };
                let curr_left = session.left.unwrap_or(0);
                let updated = curr_left.saturating_add(q);
                session.left = Some(updated);
                session.quota = Some(current_quota.saturating_add(q));
                (Some(updated), q)
            } else {
                (session.left, 0)
            };

            (
                new_duration,
                added_sec,
                session.id.clone(),
                new_left,
                added_q,
            )
        };
        let result = status_inner(&g);
        if let Err(error) = self.emit_locked(
            &mut g,
            "ARM_EXTEND",
            AuditPeer {
                pid: Some(pid),
                uid: Some(uid),
                ..Default::default()
            },
            object(&[
                ("session_id", json!(sid)),
                ("extension_seconds", json!(added_sec)),
                ("extension_quota", json!(added_q)),
                (
                    "duration_seconds",
                    duration.map(|d| json!(d)).unwrap_or(Value::Null),
                ),
                (
                    "quota_remaining",
                    new_left.map(|l| json!(l)).unwrap_or(Value::Null),
                ),
            ]),
        ) {
            g.armed = false;
            g.session = None;
            let target = g.active_proc.clone();
            drop(g);
            kill_target(target);
            return Err(RpcError::internal(format!(
                "Cannot durably audit ARM extension; the daemon is fail-closed: {error}"
            )));
        }
        Ok(result)
    }
    #[cfg(test)]
    pub fn arm(
        &self,
        duration: Option<u64>,
        quota: Option<u64>,
        forever: bool,
        uid: u32,
        pid: i32,
    ) -> Result<Value, RpcError> {
        self.arm_with_policy(
            duration,
            quota,
            forever,
            GuardrailPolicy::default(),
            false,
            uid,
            pid,
        )
    }
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn arm_with_policy(
        &self,
        duration: Option<u64>,
        quota: Option<u64>,
        forever: bool,
        policy: GuardrailPolicy,
        acknowledge_risk: bool,
        uid: u32,
        pid: i32,
    ) -> Result<Value, RpcError> {
        self.arm_with_policy_checked(
            duration,
            quota,
            forever,
            policy,
            acknowledge_risk,
            None,
            uid,
            pid,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn arm_with_policy_checked(
        &self,
        duration: Option<u64>,
        quota: Option<u64>,
        forever: bool,
        policy: GuardrailPolicy,
        acknowledge_risk: bool,
        expected_session_id: Option<Option<&str>>,
        uid: u32,
        pid: i32,
    ) -> Result<Value, RpcError> {
        if !self.allows_management_uid(uid) {
            return Err(RpcError::permission(format!(
                "Permission denied: Arming requires root privileges (peer_uid == 0, got {uid}). Run 'sudo agent-root-runner arm' to enable."
            )));
        }
        let policy = validate_and_normalize_policy(policy, acknowledge_risk)?;
        if forever && duration.is_some() {
            return Err(RpcError::invalid(
                "'forever' and a duration are mutually exclusive",
            ));
        }
        if forever && quota.is_some() {
            return Err(RpcError::invalid(
                "'forever' and command quota are mutually exclusive",
            ));
        }
        if duration.is_some() && quota.is_some() {
            return Err(RpcError::invalid(
                "duration and command quota are mutually exclusive",
            ));
        }
        if quota == Some(0) {
            return Err(RpcError::invalid(
                "quota must be a positive integer >= 1 or None",
            ));
        }
        let duration = if forever || quota.is_some() {
            None
        } else {
            let n = duration.unwrap_or(DEFAULT_DURATION_SECONDS);
            if n < 1 {
                return Err(RpcError::invalid(
                    "duration_seconds must be a positive integer >= 1",
                ));
            }
            if n > MAX_DURATION_SECONDS {
                return Err(RpcError::invalid(format!(
                    "duration_seconds exceeds maximum limit of {MAX_DURATION_SECONDS}s"
                )));
            }
            Some(n)
        };
        let now = SystemTime::now();
        let id = format!(
            "arm_{}_{}",
            now.duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let mut g = self
            .inner
            .lock()
            .map_err(|_| RpcError::internal("state mutex poisoned"))?;
        if g.audit_failed {
            return Err(RpcError::internal(
                "Audit logging previously failed; the daemon is fail-closed.",
            ));
        }
        // F5: while a command is in flight (from admission until its
        // result or refund is durably recorded) the current session must
        // stay put, so the command is charged to the session that
        // authorized it. Refuse the re-arm instead of killing or
        // re-attributing a running command.
        if g.in_flight {
            return Err(RpcError {
                code: -32000,
                message: "Cannot re-arm while a command is executing; wait for it to \
                          complete or disarm first."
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
        validate_arm_session_fence(&g, &policy, expected_session_id)?;
        g.generation += 1;
        g.armed = true;
        g.commands = 0;
        g.last = None;
        g.last_admit = None;
        let disabled_vec: Vec<String> = policy.disabled_categories.iter().cloned().collect();
        let danger_mode = policy.disable_all;
        let has_bypass = policy.has_any_bypass();
        g.session = Some(Session {
            id: id.clone(),
            started: now,
            mono: Instant::now(),
            duration,
            quota,
            left: quota,
            uid,
            pid,
            guardrails: policy,
        });
        let exp = duration.map(|d| ts(now + Duration::from_secs(d)));
        let dv = duration.map(|d| json!(d)).unwrap_or(Value::Null);
        let mut arm_audit = object(&[
            ("session_id", json!(id)),
            ("forever", json!(duration.is_none() && quota.is_none())),
            ("duration_seconds", dv.clone()),
            ("timeout_seconds", dv),
            ("quota", quota.map(|q| json!(q)).unwrap_or(Value::Null)),
            ("expires_at", exp.map(|e| json!(e)).unwrap_or(Value::Null)),
        ]);
        if has_bypass {
            arm_audit.insert("danger_mode".into(), json!(danger_mode));
            arm_audit.insert("disabled_categories".into(), json!(disabled_vec));
            arm_audit.insert("acknowledged_risk".into(), json!(acknowledge_risk));
        }
        if let Err(error) = self.emit_locked(
            &mut g,
            "ARM",
            AuditPeer {
                pid: Some(pid),
                uid: Some(uid),
                ..Default::default()
            },
            arm_audit,
        ) {
            g.armed = false;
            g.session = None;
            let target = g.active_proc.clone();
            drop(g);
            kill_target(target);
            return Err(RpcError::internal(format!(
                "Cannot durably audit ARM; the daemon is fail-closed: {error}"
            )));
        }
        Ok(status_inner(&g))
    }
    pub fn disarm(&self, uid: u32) -> Result<Value, String> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.audit_failed {
            let target = g.active_proc.clone();
            drop(g);
            kill_target(target);
            return Err("Audit logging previously failed; the daemon is fail-closed.".into());
        }
        let old = g.armed;
        let prev = if old { "ARMED" } else { "DISARMED" };
        let sid = g.session.as_ref().map(|s| json!(s.id));
        let elapsed = active_elapsed(&g);
        let n = g.commands;
        g.armed = false;
        if let Some(session) = g.session.as_mut() {
            session.guardrails = GuardrailPolicy::default();
        }
        g.last = Some("MANUAL_DISARM".into());
        // Invalidate a final-quota command that may be admitted but not yet
        // spawned when an explicit manual disarm arrives.
        g.generation += 1;
        let target = g.active_proc.clone();
        let audit = self.emit_locked(
            &mut g,
            "DISARM",
            AuditPeer {
                uid: Some(uid),
                ..Default::default()
            },
            object(&[
                ("session_id", sid.clone().unwrap_or(Value::Null)),
                ("reason", json!("MANUAL_DISARM")),
                ("disarmed_by_uid", json!(uid)),
                ("active_duration_seconds", json!(round2(elapsed))),
                ("commands_executed", json!(n)),
            ]),
        );
        drop(g);
        kill_target(target);
        audit?;
        Ok(
            json!({"state":"DISARMED","previous_state":prev,"session_id":sid,"reason":"MANUAL_DISARM","commands_executed":n,"active_duration_seconds":round2(elapsed),"already_disarmed":!old,"message":if old{"Service successfully disarmed."}else{"Service was already disarmed."}}),
        )
    }
    pub fn shutdown(&self) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.audit_failed {
            let target = g.active_proc.clone();
            drop(g);
            kill_target(target);
            return Err("Audit logging previously failed; the daemon is fail-closed.".into());
        }
        let sid = g.session.as_ref().map(|s| json!(s.id));
        let elapsed = active_elapsed(&g);
        g.armed = false;
        if let Some(session) = g.session.as_mut() {
            session.guardrails = GuardrailPolicy::default();
        }
        g.last = Some("SHUTDOWN".into());
        g.generation += 1;
        let commands = g.commands;
        let target = g.active_proc.clone();
        let audit = self.emit_locked(
            &mut g,
            "DAEMON_STOP",
            AuditPeer::default(),
            object(&[
                ("session_id", sid.unwrap_or(Value::Null)),
                ("reason", json!("SHUTDOWN")),
                ("active_duration_seconds", json!(round2(elapsed))),
                ("commands_executed", json!(commands)),
            ]),
        );
        drop(g);
        kill_target(target);
        audit
    }
    pub fn status(&self) -> Result<Value, String> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| "state mutex poisoned".to_string())?;
        if g.armed && expired(&g) {
            self.transition(&mut g, "TIMEOUT_EXPIRED", "TIMEOUT_LOCK", None)?;
        }
        Ok(status_inner(&g))
    }
    pub fn check_expiry(&self) -> Result<(), String> {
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
        Ok(())
    }
    pub fn reject_if_disarmed(
        &self,
        pid: i32,
        uid: u32,
        gid: u32,
        comm: &str,
        command: &str,
    ) -> Result<Option<String>, String> {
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
        if g.armed {
            return Ok(None);
        }
        let msg = if g.last.as_deref() == Some("QUOTA_EXHAUSTED") {
            "Execution quota exhausted. Re-arm with 'sudo agent-root-runner arm'."
        } else {
            "Service is DISARMED. Run 'sudo agent-root-runner arm' to enable."
        }
        .to_string();
        let mut data = object(&[
            ("command", json!(audit_command(command))),
            ("decision", json!("DENIED_DISARMED")),
            ("reason", json!(msg)),
        ]);
        tag_exec_record(&g, "EXEC_REJECTED", &mut data);
        let audit = self.emit_locked(
            &mut g,
            "EXEC_REJECTED",
            AuditPeer {
                pid: Some(pid),
                uid: Some(uid),
                gid: Some(gid),
                comm: Some(comm),
            },
            data,
        );
        if let Err(error) = audit {
            let target = g.active_proc.clone();
            drop(g);
            kill_target(target);
            return Err(format!("Cannot durably audit rejected execution: {error}"));
        }
        Ok(Some(msg))
    }
    #[cfg(test)]
    pub fn admit(
        &self,
        pid: i32,
        uid: u32,
        gid: u32,
        comm: &str,
        command: &str,
    ) -> Result<Admission, String> {
        self.admit_with_generation(pid, uid, gid, comm, command, None)
    }
    pub fn admit_with_generation(
        &self,
        pid: i32,
        uid: u32,
        gid: u32,
        comm: &str,
        command: &str,
        expected_generation: Option<u64>,
    ) -> Result<Admission, String> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| "state mutex poisoned".to_string())?;
        if g.audit_failed {
            return Err("Audit logging previously failed; the daemon is fail-closed.".into());
        }
        // F6: a blank or NUL-bearing command can never spawn (the executor
        // rejects it after the fact), so refuse it here — before the quota
        // slot is consumed and before any ADMITTED/ALLOWED audit record
        // can exist for a command that never runs.
        if command.trim().is_empty() || command.contains('\0') {
            return Err(
                "Invalid params: 'command' must not be blank or contain null bytes.".into(),
            );
        }
        if g.armed && expired(&g) {
            self.transition(&mut g, "TIMEOUT_EXPIRED", "TIMEOUT_LOCK", None)?;
        }
        if !g.armed || g.session.is_none() {
            let msg = if g.last.as_deref() == Some("QUOTA_EXHAUSTED") {
                "Execution quota exhausted. Re-arm with 'sudo agent-root-runner arm'."
            } else {
                "Service is DISARMED. Run 'sudo agent-root-runner arm' to enable."
            };
            let mut data = object(&[
                ("command", json!(audit_command(command))),
                ("decision", json!("DENIED_DISARMED")),
                ("reason", json!(msg)),
            ]);
            tag_exec_record(&g, "EXEC_REJECTED", &mut data);
            let audit = self.emit_locked(
                &mut g,
                "EXEC_REJECTED",
                AuditPeer {
                    pid: Some(pid),
                    uid: Some(uid),
                    gid: Some(gid),
                    comm: Some(comm),
                },
                data,
            );
            if let Err(error) = audit {
                let target = g.active_proc.clone();
                drop(g);
                kill_target(target);
                return Err(format!("Cannot durably audit rejected execution: {error}"));
            }
            return Err(msg.into());
        }
        let (remain, deadline, session_id) = {
            let session = g.session.as_ref().unwrap();
            let (remain, deadline) = match session.duration {
                Some(d) => {
                    let deadline = session.mono + Duration::from_secs(d);
                    let remain = deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs_f64();
                    (Some(remain), Some(deadline))
                }
                None => (None, None),
            };
            (remain, deadline, session.id.clone())
        };
        if deadline.is_some_and(|d| Instant::now() >= d) {
            self.transition(&mut g, "TIMEOUT_EXPIRED", "TIMEOUT_LOCK", None)?;
            return Err("Service is DISARMED. Run 'sudo agent-root-runner arm' to enable.".into());
        }
        if let Some(expected) = expected_generation
            && g.generation != expected
        {
            return Err("Session or guardrail policy changed concurrently; retry command.".into());
        }
        let session_policy = g
            .session
            .as_ref()
            .map(|s| s.guardrails.clone())
            .unwrap_or_default();
        let mut final_slot = false;
        if let Some(s) = g.session.as_mut()
            && let Some(left) = s.left.as_mut()
        {
            if *left == 0 {
                drop(g);
                return Err(
                    "Execution quota exhausted. Re-arm with 'sudo agent-root-runner arm'.".into(),
                );
            }
            *left -= 1;
            final_slot = *left == 0;
        }
        if final_slot {
            self.transition(&mut g, "QUOTA_EXHAUSTED", "QUOTA_LOCK", None)?;
        }
        let admission = Admission {
            remaining_seconds: remain,
            policy: session_policy,
            deadline,
            session_id,
            generation: g.generation,
            final_slot,
        };
        // F5: from admission until the result/refund is recorded, the
        // session that authorized this command must remain current.
        g.in_flight = true;
        g.last_admit = Some(admission.clone());
        Ok(admission)
    }
    #[cfg(test)]
    pub fn admission_valid(&self, a: &Admission) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        !g.audit_failed
            && g.generation == a.generation
            && (g.armed || a.final_slot && g.last.as_deref() == Some("QUOTA_EXHAUSTED"))
    }
    pub fn spawn_permit(&self, a: &Admission) -> Result<SpawnPermit<'_>, String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "state mutex poisoned".to_string())?;
        if guard.audit_failed
            || guard.generation != a.generation
            || !(guard.armed || a.final_slot && guard.last.as_deref() == Some("QUOTA_EXHAUSTED"))
        {
            return Err("Execution admission was invalidated before process start.".into());
        }
        if a.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.transition(&mut guard, "TIMEOUT_EXPIRED", "TIMEOUT_LOCK", None)?;
            return Err("ARM deadline expired before process start.".into());
        }
        // F5: the in-flight window covers the spawn itself as well
        // (admissions granted by `admit` already set it).
        guard.in_flight = true;
        Ok(SpawnPermit { _guard: guard })
    }
    pub fn refund_quota(&self) -> Result<(), String> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| "state mutex poisoned".to_string())?;
        if g.audit_failed {
            return Err("Audit logging previously failed; the daemon is fail-closed.".into());
        }
        // F5/F10: the admission lifecycle this refund closes has ended;
        // re-arm becomes possible again and the refund stays attributable
        // to the session that actually admitted the command.
        g.in_flight = false;
        g.last_admit = None;
        g.active_proc = None;
        if expired(&g) && (g.armed || g.last.as_deref() == Some("QUOTA_EXHAUSTED")) {
            self.transition(&mut g, "TIMEOUT_EXPIRED", "TIMEOUT_LOCK", None)?;
        }
        let quota_locked = !g.armed && g.last.as_deref() == Some("QUOTA_EXHAUSTED");
        let Some((session_id, forever, quota, left, uid, pid, remaining)) =
            g.session.as_ref().and_then(|session| {
                session.left.map(|left| {
                    (
                        session.id.clone(),
                        session.duration.is_none(),
                        session.quota,
                        left,
                        session.uid,
                        session.pid,
                        session
                            .duration
                            .map(|d| (d as f64 - session.mono.elapsed().as_secs_f64()).max(0.)),
                    )
                })
            })
        else {
            return Ok(());
        };
        let new_left = quota
            .map(|q| left.saturating_add(1).min(q))
            .unwrap_or_else(|| left.saturating_add(1));
        let rearm = quota_locked && !expired(&g);
        let event_type = if rearm { "ARM" } else { "QUOTA_REFUND" };
        let mut data = object(&[
            ("session_id", json!(session_id)),
            ("forever", json!(forever)),
            ("reason", json!("QUOTA_REFUND")),
            ("quota_remaining", json!(new_left)),
            (
                "remaining_seconds",
                remaining
                    .map(|v| json!((v * 10.).round() / 10.))
                    .unwrap_or(Value::Null),
            ),
        ]);
        if rearm {
            // Re-arming after QUOTA_EXHAUSTED resets overrides to full protection.
            data.insert("danger_mode".into(), json!(false));
            data.insert("disabled_categories".into(), json!(Vec::<String>::new()));
        }
        if let Err(error) = self.emit_locked(
            &mut g,
            event_type,
            AuditPeer {
                pid: Some(pid),
                uid: Some(uid),
                ..Default::default()
            },
            data,
        ) {
            let target = g.active_proc.clone();
            drop(g);
            kill_target(target);
            return Err(format!("Cannot durably audit quota refund: {error}"));
        }
        if let Some(session) = g.session.as_mut() {
            session.left = Some(new_left);
            if rearm {
                session.guardrails = GuardrailPolicy::default();
            }
        }
        if rearm {
            g.armed = true;
            g.last = None;
            g.generation += 1;
        }
        Ok(())
    }
    #[cfg(test)]
    pub fn audit_event(
        &self,
        event_type: &str,
        peer_pid: Option<i32>,
        peer_uid: Option<u32>,
        peer_gid: Option<u32>,
        peer_comm: Option<&str>,
        data: serde_json::Map<String, Value>,
    ) -> Result<(), String> {
        self.audit_event_inner(event_type, peer_pid, peer_uid, peer_gid, peer_comm, data)
            .map(|_| ())
    }
    pub fn record_execution(
        &self,
        event_type: &str,
        peer_pid: i32,
        peer_uid: u32,
        peer_gid: u32,
        peer_comm: &str,
        mut data: serde_json::Map<String, Value>,
    ) -> Result<(), String> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| "state mutex poisoned".to_string())?;
        g.commands += 1;
        g.lifetime += 1;
        // F5: the command lifecycle is complete — its result is charged to
        // the session that authorized it, and re-arm is possible again.
        g.in_flight = false;
        g.last_admit = None;
        g.active_proc = None;
        if !g.armed
            && let Some(session) = g.session.as_mut()
        {
            session.guardrails = GuardrailPolicy::default();
        }
        tag_exec_record(&g, event_type, &mut data);
        let result = self.emit_locked(
            &mut g,
            event_type,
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
        result
    }
    pub(super) fn transition(
        &self,
        g: &mut Inner,
        reason: &str,
        event: &str,
        uid: Option<u32>,
    ) -> Result<(), String> {
        if g.audit_failed {
            return Err("Audit logging previously failed; the daemon is fail-closed.".into());
        }
        let was = g.armed;
        let sid = g
            .session
            .as_ref()
            .map(|s| json!(s.id.clone()))
            .unwrap_or(Value::Null);
        let elapsed = active_elapsed(g);
        g.armed = false;
        if reason != "QUOTA_EXHAUSTED"
            && let Some(session) = g.session.as_mut()
        {
            session.guardrails = GuardrailPolicy::default();
        }
        g.last = Some(reason.into());
        if was {
            g.generation += 1;
        }
        let result = self.emit_locked(
            g,
            event,
            AuditPeer {
                uid,
                ..Default::default()
            },
            object(&[
                ("session_id", sid),
                ("reason", json!(reason)),
                (
                    "disarmed_by_uid",
                    uid.map(|u| json!(u)).unwrap_or(Value::Null),
                ),
                ("active_duration_seconds", json!(round2(elapsed))),
                ("commands_executed", json!(g.commands)),
            ]),
        );
        if was || result.is_err() {
            kill_target(g.active_proc.clone());
        }
        result
    }
    pub(super) fn emit_locked(
        &self,
        g: &mut Inner,
        event_type: &str,
        peer: AuditPeer<'_>,
        data: serde_json::Map<String, Value>,
    ) -> Result<(), String> {
        if g.audit_failed {
            return Err("Audit logging previously failed; the daemon is fail-closed.".into());
        }
        match self
            .audit
            .event(event_type, peer.pid, peer.uid, peer.gid, peer.comm, data)
        {
            Ok(()) => Ok(()),
            Err(error) => {
                g.audit_failed = true;
                g.armed = false;
                g.last = Some("AUDIT_FAILURE".into());
                g.generation += 1;
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests;
