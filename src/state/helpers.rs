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
        "danger_mode": danger_mode,
        "partial_bypass": partial_bypass,
        "disabled_categories": disabled,
        "categories": categories,
    })
}

impl StateMachine {
    pub fn set_guardrails(
        &self,
        policy: GuardrailPolicy,
        acknowledge_risk: bool,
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
            let Some(session) = g.session.as_mut() else {
                return Err(RpcError::invalid("No active ARM session"));
            };
            session.guardrails = policy.clone();
            session.id.clone()
        };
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
            drop(g);
            self.kill();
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
}
