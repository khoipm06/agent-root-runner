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
    let forever = g.armed && s.is_some_and(|s| s.duration.is_none());
    let rem = if !g.armed || forever {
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
