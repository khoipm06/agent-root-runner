use super::*;
use std::{
    fs,
    sync::{Arc, atomic::AtomicI32, mpsc},
    thread,
    time::Duration,
};
fn machine() -> (StateMachine, std::path::PathBuf) {
    let (machine, _, path) = machine_with_audit();
    (machine, path)
}
fn machine_with_audit() -> (StateMachine, Arc<AuditLogger>, std::path::PathBuf) {
    let p = std::env::temp_dir().join(format!(
        "arr-state-{}-{}.log",
        std::process::id(),
        Uuid::new_v4()
    ));
    let a = Arc::new(AuditLogger::open(Some(p.to_str().unwrap()), true).unwrap());
    (
        StateMachine::new(a.clone(), Arc::new(AtomicI32::new(0)), false),
        a,
        p,
    )
}
#[test]
fn extend_respects_exclusive_session_limit_mode() {
    let (m, p) = machine();

    // Duration-only session: can extend time, cannot add quota or combine both.
    let timed = m.arm(Some(30), None, false, 0, 1).unwrap();
    let ext_time = m.extend(Some(10), None, 0, 2).unwrap();
    assert_eq!(ext_time["duration_seconds"], 40);
    assert!(ext_time["quota_remaining"].is_null());
    assert_eq!(ext_time["session_id"], timed["session_id"]);
    assert_eq!(ext_time["armed_at"], timed["armed_at"]);
    assert_eq!(m.extend(None, Some(5), 0, 2).unwrap_err().code, -32602);
    assert_eq!(m.extend(Some(10), Some(5), 0, 2).unwrap_err().code, -32602);
    assert_eq!(m.extend(Some(10), None, 1000, 2).unwrap_err().code, -32003);
    assert_eq!(m.extend(None, None, 0, 2).unwrap_err().code, -32602);

    // Quota-only session: can extend quota, cannot extend time or combine both.
    let quota_sess = m.arm(None, Some(4), false, 0, 1).unwrap();
    assert!(quota_sess["duration_seconds"].is_null());
    assert_eq!(quota_sess["forever"], false);
    assert_eq!(quota_sess["quota_remaining"], 4);
    let q_res = m.extend(None, Some(5), 0, 2).unwrap();
    assert!(q_res["duration_seconds"].is_null());
    assert_eq!(q_res["quota_remaining"], 9);
    assert_eq!(m.extend(Some(10), None, 0, 2).unwrap_err().code, -32602);
    assert_eq!(m.extend(Some(10), Some(3), 0, 2).unwrap_err().code, -32602);

    // Unlimited (forever) session: neither time nor quota can be extended.
    let unlimited = m.arm(None, None, true, 0, 1).unwrap();
    assert_eq!(unlimited["forever"], true);
    assert!(unlimited["duration_seconds"].is_null());
    assert!(unlimited["quota_remaining"].is_null());
    assert_eq!(m.extend(Some(10), None, 0, 2).unwrap_err().code, -32602);
    assert_eq!(m.extend(None, Some(5), 0, 2).unwrap_err().code, -32602);

    let _ = fs::remove_file(p);
}

#[test]
fn root_auth_duration_and_forever_contract() {
    let (m, p) = machine();
    assert_eq!(
        m.arm(Some(30), None, false, 1000, 1).unwrap_err().code,
        -32003
    );
    assert_eq!(m.arm(Some(0), None, false, 0, 1).unwrap_err().code, -32602);
    assert_eq!(
        m.arm(Some(86_401), None, false, 0, 1).unwrap_err().code,
        -32602
    );
    assert_eq!(m.arm(Some(2), None, true, 0, 1).unwrap_err().code, -32602);
    assert_eq!(
        m.arm(Some(30), Some(2), false, 0, 1).unwrap_err().code,
        -32602
    );
    assert_eq!(m.arm(None, Some(2), true, 0, 1).unwrap_err().code, -32602);

    let q = m.arm(None, Some(2), false, 0, 1).unwrap();
    assert_eq!(q["forever"], false);
    assert!(q["expires_at"].is_null());
    assert!(q["duration_seconds"].is_null());
    assert_eq!(q["quota_remaining"], 2);

    let f = m.arm(None, None, true, 0, 1).unwrap();
    assert_eq!(f["forever"], true);
    assert!(f["expires_at"].is_null());
    assert!(f["quota_remaining"].is_null());
    let _ = fs::remove_file(p);
}
#[test]
fn quota_refund_only_reopens_quota_lock() {
    let (m, p) = machine();
    m.arm(None, Some(1), false, 0, 1).unwrap();
    let a = m.admit(1, 0, 0, "test", "echo x").unwrap();
    assert!(a.final_slot);
    assert_eq!(m.status().unwrap()["is_armed"], false);
    m.refund_quota().unwrap();
    let s = m.status().unwrap();
    assert!(s["is_armed"].as_bool().unwrap());
    assert_eq!(s["quota_remaining"], 1);
    let a = m.admit(1, 0, 0, "test", "echo y").unwrap();
    assert!(a.remaining_seconds.is_none());
    m.disarm(0).unwrap();
    m.refund_quota().unwrap();
    assert_eq!(m.status().unwrap()["is_armed"], false);
    let _ = fs::remove_file(p);
}

#[test]
fn failed_quota_refund_audit_does_not_rearm() {
    let (m, audit, p) = machine_with_audit();
    m.arm(None, Some(1), false, 0, 1).unwrap();
    let admission = m.admit(1, 0, 0, "test", "echo x").unwrap();
    assert!(admission.final_slot);
    assert!(!m.status().unwrap()["is_armed"].as_bool().unwrap());

    audit.fail_next_event_for_test();
    assert!(m.refund_quota().is_err());

    assert!(!m.status().unwrap()["is_armed"].as_bool().unwrap());
    assert!(m.arm(Some(30), None, false, 0, 2).is_err());
    assert!(m.admit(2, 0, 0, "test", "echo y").is_err());
    assert!(m.inner.lock().unwrap().audit_failed);
    let _ = fs::remove_file(p);
}

#[test]
fn failed_quota_lock_audit_rejects_final_admission() {
    let (m, audit, p) = machine_with_audit();
    m.arm(None, Some(1), false, 0, 1).unwrap();
    audit.fail_next_event_for_test();

    assert!(m.admit(1, 0, 0, "test", "echo final").is_err());
    assert!(!m.status().unwrap()["is_armed"].as_bool().unwrap());
    assert!(m.inner.lock().unwrap().audit_failed);
    assert!(m.arm(Some(30), None, false, 0, 2).is_err());
    let _ = fs::remove_file(p);
}

#[test]
fn failed_execution_result_audit_is_reported_and_fail_closed() {
    let (m, audit, p) = machine_with_audit();
    m.arm(Some(30), None, false, 0, 1).unwrap();
    audit.fail_next_event_for_test();

    assert!(
        m.record_execution("EXEC_ALLOWED", 1, 0, 0, "test", object(&[]))
            .is_err()
    );
    assert!(!m.status().unwrap()["is_armed"].as_bool().unwrap());
    assert!(m.inner.lock().unwrap().audit_failed);
    assert!(m.admit(2, 0, 0, "test", "echo later").is_err());
    let _ = fs::remove_file(p);
}

#[test]
fn failed_disarmed_execution_rejection_audit_latches_failure() {
    let (m, audit, p) = machine_with_audit();
    audit.fail_next_event_for_test();

    assert!(
        m.reject_if_disarmed(1, 0, 0, "test", "echo denied")
            .is_err()
    );
    assert!(m.inner.lock().unwrap().audit_failed);
    assert!(m.arm(Some(30), None, false, 0, 2).is_err());
    let _ = fs::remove_file(p);
}

#[test]
fn failed_arm_audit_never_leaves_the_machine_armed() {
    let (m, audit, p) = machine_with_audit();
    audit.fail_next_event_for_test();

    assert!(m.arm(Some(30), None, false, 0, 1).is_err());
    assert!(!m.status().unwrap()["is_armed"].as_bool().unwrap());
    assert!(m.inner.lock().unwrap().audit_failed);
    let _ = fs::remove_file(p);
}

#[test]
fn real_audit_write_error_from_full_device_fails_closed() {
    let audit = Arc::new(AuditLogger::full_for_test());
    let machine = StateMachine::new(audit, Arc::new(AtomicI32::new(0)), false);

    assert!(machine.arm(Some(30), None, false, 0, 1).is_err());
    assert!(!machine.status().unwrap()["is_armed"].as_bool().unwrap());
    assert!(machine.inner.lock().unwrap().audit_failed);
    assert!(machine.admit(2, 0, 0, "test", "echo later").is_err());
}

#[test]
fn actual_audit_sync_stage_error_fails_closed_after_write() {
    let (machine, audit, path) = machine_with_audit();
    audit.fail_next_sync_for_test();

    assert!(machine.arm(Some(30), None, false, 0, 1).is_err());
    assert!(!machine.status().unwrap()["is_armed"].as_bool().unwrap());
    assert!(machine.inner.lock().unwrap().audit_failed);
    assert!(fs::metadata(&path).unwrap().len() > 0);
    assert!(machine.admit(2, 0, 0, "test", "echo later").is_err());
    let _ = fs::remove_file(path);
}

#[test]
fn failed_disarm_audit_still_disarms_and_latches_failure() {
    let (m, audit, p) = machine_with_audit();
    m.arm(Some(30), None, false, 0, 1).unwrap();
    audit.fail_next_event_for_test();

    assert!(m.disarm(0).is_err());
    assert!(!m.status().unwrap()["is_armed"].as_bool().unwrap());
    assert!(m.inner.lock().unwrap().audit_failed);
    assert!(m.arm(Some(30), None, false, 0, 2).is_err());
    let _ = fs::remove_file(p);
}

#[test]
fn failed_timeout_transition_blocks_followup_work() {
    let (m, audit, p) = machine_with_audit();
    m.arm(Some(30), None, false, 0, 1).unwrap();
    {
        let mut inner = m.inner.lock().unwrap();
        let session = inner.session.as_mut().unwrap();
        session.duration = Some(0);
        session.mono = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    }
    audit.fail_next_event_for_test();

    assert!(m.check_expiry().is_err());
    assert!(!m.status().unwrap()["is_armed"].as_bool().unwrap());
    assert!(m.inner.lock().unwrap().audit_failed);
    assert!(m.admit(2, 0, 0, "test", "echo later").is_err());
    let _ = fs::remove_file(p);
}

#[test]
fn failed_exec_start_and_block_events_are_fail_closed() {
    for event in ["EXEC_START", "EXEC_BLOCKED"] {
        let (m, audit, p) = machine_with_audit();
        m.arm(Some(30), None, false, 0, 1).unwrap();
        audit.fail_next_event_for_test();

        assert!(
            m.audit_event(event, Some(1), Some(0), Some(0), Some("test"), object(&[]))
                .is_err()
        );
        assert!(!m.status().unwrap()["is_armed"].as_bool().unwrap());
        assert!(m.inner.lock().unwrap().audit_failed);
        assert!(m.admit(2, 0, 0, "test", "echo later").is_err());
        let _ = fs::remove_file(p);
    }
}

#[test]
fn failed_shutdown_audit_latches_fail_closed_state() {
    let (m, audit, p) = machine_with_audit();
    m.arm(Some(30), None, false, 0, 1).unwrap();
    audit.fail_next_event_for_test();

    assert!(m.shutdown().is_err());
    assert!(!m.status().unwrap()["is_armed"].as_bool().unwrap());
    assert!(m.inner.lock().unwrap().audit_failed);
    let _ = fs::remove_file(p);
}

#[test]
fn disarm_waits_for_the_spawn_permit_and_invalidates_admission() {
    let (machine, p) = machine();
    let machine = Arc::new(machine);
    machine.arm(None, Some(1), false, 0, 1).unwrap();
    let admission = machine.admit(1, 0, 0, "test", "echo final").unwrap();
    let permit = machine.spawn_permit(&admission).unwrap();

    let other = machine.clone();
    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let disarm = thread::spawn(move || {
        started_tx.send(()).unwrap();
        other.disarm(0).unwrap();
        done_tx.send(()).unwrap();
    });
    started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(done_rx.recv_timeout(Duration::from_millis(50)).is_err());
    drop(permit);
    done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    disarm.join().unwrap();
    assert!(machine.spawn_permit(&admission).is_err());
    let _ = fs::remove_file(p);
}

#[test]
fn expired_ordinary_admission_cannot_acquire_spawn_permit() {
    let (machine, path) = machine();
    machine.arm(Some(30), None, false, 0, 1).unwrap();
    let admission = machine.admit(1, 0, 0, "test", "echo expired").unwrap();
    let admission = Admission {
        deadline: Some(Instant::now() - Duration::from_secs(1)),
        ..admission
    };
    {
        let mut inner = machine.inner.lock().unwrap();
        let session = inner.session.as_mut().unwrap();
        session.duration = Some(0);
        session.mono = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    }

    assert!(machine.spawn_permit(&admission).is_err());
    assert!(!machine.status().unwrap()["is_armed"].as_bool().unwrap());
    assert_eq!(
        machine.inner.lock().unwrap().last.as_deref(),
        Some("TIMEOUT_EXPIRED")
    );
    let _ = fs::remove_file(path);
}

#[test]
fn expired_final_quota_admission_cannot_acquire_spawn_permit_or_rearm() {
    let (machine, path) = machine();
    machine.arm(None, Some(1), false, 0, 1).unwrap();
    let admission = machine.admit(1, 0, 0, "test", "echo final").unwrap();
    assert!(admission.final_slot);
    let admission = Admission {
        deadline: Some(Instant::now() - Duration::from_secs(1)),
        ..admission
    };
    {
        let mut inner = machine.inner.lock().unwrap();
        let session = inner.session.as_mut().unwrap();
        session.duration = Some(0);
        session.mono = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    }

    assert!(machine.spawn_permit(&admission).is_err());
    machine.refund_quota().unwrap();
    assert!(!machine.status().unwrap()["is_armed"].as_bool().unwrap());
    assert_eq!(
        machine.inner.lock().unwrap().last.as_deref(),
        Some("TIMEOUT_EXPIRED")
    );
    let _ = fs::remove_file(path);
}
#[test]
fn explicit_disarm_invalidates_an_unspawned_final_quota_admission() {
    let (m, p) = machine();
    m.arm(None, Some(1), false, 0, 1).unwrap();
    let admitted = m.admit(1, 0, 0, "test", "echo final").unwrap();
    assert!(admitted.final_slot);
    assert!(m.admission_valid(&admitted));
    m.disarm(0).unwrap();
    assert!(!m.admission_valid(&admitted));
    let _ = fs::remove_file(p);
}
#[test]
fn every_new_machine_starts_disarmed() {
    let (m, p) = machine();
    m.arm(Some(60), None, false, 0, 1).unwrap();
    let (a, p2) = machine();
    assert_eq!(a.status().unwrap()["state"], "DISARMED");
    let _ = fs::remove_file(p);
    let _ = fs::remove_file(p2);
}
#[test]
fn disarmed_status_omits_stale_session_times() {
    let (m, p) = machine();
    m.arm(Some(60), None, false, 0, 1).unwrap();
    let armed = m.status().unwrap();
    assert!(armed["armed_at"].is_string());
    assert!(armed["expires_at"].is_string());
    assert!(armed["remaining_seconds"].is_number());

    m.disarm(0).unwrap();
    let s = m.status().unwrap();
    assert_eq!(s["state"], "DISARMED");
    for key in [
        "session_id",
        "armed_at",
        "expires_at",
        "remaining_seconds",
        "timeout_seconds",
        "duration_seconds",
    ] {
        assert!(
            s[key].is_null(),
            "disarmed status leaked stale {key}: {}",
            s[key]
        );
    }
    let _ = fs::remove_file(p);
}
#[test]
fn audit_active_duration_uses_monotonic_and_caps_at_session_duration() {
    let (m, p) = machine();
    m.arm(Some(1), None, false, 0, 1).unwrap();
    thread::sleep(Duration::from_millis(1_200));
    // status() performs the TIMEOUT_EXPIRED transition for the expired session.
    assert_eq!(m.status().unwrap()["state"], "DISARMED");
    let log = fs::read_to_string(&p).unwrap();
    let expired = log
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["event_type"] == "TIMEOUT_LOCK")
        .expect("timeout audit record");
    let active = expired["active_duration_seconds"]
        .as_f64()
        .expect("active duration");
    assert!(
        active <= 1.0,
        "active duration {active}s exceeded the 1s session"
    );
    let _ = fs::remove_file(p);
}

// ---- F1: the audited command copy can never amplify the log ----

#[test]
fn disarmed_rejection_caps_the_audited_command_copy() {
    let (m, p) = machine();
    let huge = "x".repeat(2 * 1024 * 1024);
    m.reject_if_disarmed(1, 0, 0, "probe", &huge).unwrap();

    let log = fs::read_to_string(&p).unwrap();
    assert!(
        log.len() < 4096,
        "one disarmed rejection appended {} bytes to the audit log",
        log.len()
    );
    let record: Value =
        serde_json::from_str(log.lines().next().unwrap()).expect("audit record parses");
    assert_eq!(record["event_type"], "EXEC_REJECTED");
    assert_eq!(record["decision"], "DENIED_DISARMED");
    let command = record["command"].as_str().unwrap();
    assert!(
        command.len() <= MAX_AUDIT_COMMAND_BYTES,
        "command copy is {} bytes",
        command.len()
    );
    assert!(command.ends_with(AUDIT_COMMAND_MARKER));
    assert!(command.starts_with(&"x".repeat(256)));
    // Session correlation is explicit even before any arm exists.
    assert!(
        record.get("session_id").is_some() && record["session_id"].is_null(),
        "pre-arm rejection must carry an explicit null session_id: {record}"
    );
    let _ = fs::remove_file(p);
}

#[test]
fn audit_command_copy_caps_at_exactly_512_bytes() {
    let fits = "a".repeat(MAX_AUDIT_COMMAND_BYTES);
    assert_eq!(audit_command(&fits), fits);
    assert_eq!(audit_command("").len(), 0);
    let over = audit_command(&"a".repeat(MAX_AUDIT_COMMAND_BYTES + 1));
    assert!(over.len() <= MAX_AUDIT_COMMAND_BYTES);
    assert!(over.ends_with(AUDIT_COMMAND_MARKER));
    assert!(over.starts_with(&"a".repeat(488)));
    // Multi-byte UTF-8 is never split mid-character.
    let euro = "€".repeat(200); // 600 bytes
    let capped = audit_command(&euro);
    assert!(capped.len() <= MAX_AUDIT_COMMAND_BYTES);
    assert!(capped.ends_with(AUDIT_COMMAND_MARKER));
    assert!(capped.starts_with(&"€".repeat(166)));
}

// ---- F5/F10: a command lifecycle pins its arm session ----

#[test]
fn rearm_is_refused_while_an_admission_is_in_flight() {
    let (m, p) = machine();
    m.arm(None, Some(2), false, 0, 1).unwrap();
    // An admitted-but-not-yet-spawned admission already blocks re-arm:
    // the executor-error refund path must stay attributable to the
    // session that admitted the command (F10).
    let admission = m.admit(1, 0, 0, "test", "echo x").unwrap();
    let refused = m.arm(Some(30), None, false, 0, 1).unwrap_err();
    assert_eq!(refused.code, -32000);
    assert_eq!(refused.reason.as_deref(), Some("COMMAND_IN_FLIGHT"));

    // Executor-error path: the refund ends the admission lifecycle
    // and re-arm becomes possible again.
    drop(m.spawn_permit(&admission).unwrap());
    m.refund_quota().unwrap();
    m.arm(Some(30), None, false, 0, 1).unwrap();

    // Successful-command path: record_execution ends it too. The
    // spawn permit is dropped right after spawn, exactly like the
    // executor does.
    let admission = m.admit(1, 0, 0, "test", "echo y").unwrap();
    drop(m.spawn_permit(&admission).unwrap());
    m.record_execution("EXEC_ALLOWED", 1, 0, 0, "test", object(&[]))
        .unwrap();
    m.arm(Some(30), None, false, 0, 1).unwrap();
    let _ = fs::remove_file(p);
}

// ---- F6: invalid commands must not burn quota or reach the log ----

#[test]
fn empty_or_nul_command_rejection_does_not_consume_quota() {
    let (m, p) = machine();
    m.arm(None, Some(1), false, 0, 1).unwrap();
    for bad in ["", "   ", "echo \u{0} x"] {
        let error = m.admit(1, 0, 0, "test", bad).unwrap_err();
        assert!(
            error.contains("Invalid params"),
            "invalid command {bad:?} misclassified: {error}"
        );
    }
    let status = m.status().unwrap();
    assert_eq!(status["is_armed"], true);
    assert_eq!(
        status["quota_remaining"], 1,
        "invalid commands must not burn the quota slot"
    );
    let log = fs::read_to_string(&p).unwrap();
    assert!(
        !log.contains("EXEC_"),
        "invalid commands must not reach the audit log: {log}"
    );
    // The final slot is still spendable on a real command.
    let admission = m.admit(1, 0, 0, "test", "echo ok").unwrap();
    assert!(admission.final_slot);
    let _ = fs::remove_file(p);
}

// ---- F7: EXEC_START truthfulness and session correlation ----

#[test]
fn invalidated_admission_is_never_audited_as_started() {
    let (m, p) = machine();
    m.arm(None, Some(2), false, 0, 1).unwrap();
    let admission = m.admit(1, 0, 0, "test", "echo x").unwrap();
    // A disarm lands between admission and process start.
    m.disarm(0).unwrap();

    m.audit_event(
        "EXEC_START",
        Some(1),
        Some(0),
        Some(0),
        Some("test"),
        object(&[
            ("command", json!("echo x")),
            ("decision", json!("ADMITTED")),
        ]),
    )
    .unwrap();
    assert!(m.spawn_permit(&admission).is_err());

    let log = fs::read_to_string(&p).unwrap();
    assert!(!log.contains("EXEC_START"), "audit log: {log}");
    assert!(!log.contains("ADMITTED"), "audit log: {log}");
    let aborted = log
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["event_type"] == "EXEC_ABORTED")
        .expect("EXEC_ABORTED compensating record");
    assert_eq!(aborted["decision"], "ABORTED");
    assert_eq!(aborted["reason"], "ADMISSION_INVALIDATED_BEFORE_SPAWN");
    assert_eq!(aborted["command"], "echo x");
    assert!(aborted["session_id"].is_string());
    let _ = fs::remove_file(p);
}

#[test]
fn final_slot_admission_is_still_audited_as_started() {
    let (m, p) = machine();
    m.arm(None, Some(1), false, 0, 1).unwrap();
    let admission = m.admit(1, 0, 0, "test", "echo final").unwrap();
    assert!(admission.final_slot);
    // QUOTA_LOCK disarmed the machine, but the final-slot admission
    // remains spawnable: EXEC_START must still be recorded.
    m.audit_event(
        "EXEC_START",
        Some(1),
        Some(0),
        Some(0),
        Some("test"),
        object(&[
            ("command", json!("echo final")),
            ("decision", json!("ADMITTED")),
        ]),
    )
    .unwrap();
    assert!(m.spawn_permit(&admission).is_ok());
    let log = fs::read_to_string(&p).unwrap();
    assert!(log.contains("EXEC_START"), "audit log: {log}");
    assert!(log.contains("ADMITTED"), "audit log: {log}");
    assert!(!log.contains("EXEC_ABORTED"), "audit log: {log}");
    let _ = fs::remove_file(p);
}

#[test]
fn exec_audit_records_carry_the_authorizing_session_id() {
    let (m, p) = machine();
    // A rejection before any arm carries an explicit null session_id.
    m.reject_if_disarmed(1, 0, 0, "test", "echo denied")
        .unwrap();
    let armed = m.arm(Some(30), None, false, 0, 1).unwrap();
    let sid = armed["session_id"].as_str().unwrap().to_string();
    m.audit_event(
        "EXEC_BLOCKED",
        Some(1),
        Some(0),
        Some(0),
        Some("test"),
        object(&[
            ("command", json!("echo blocked")),
            ("decision", json!("GUARDRAIL_BLOCKED")),
        ]),
    )
    .unwrap();
    let _admission = m.admit(1, 0, 0, "test", "echo x").unwrap();
    m.audit_event(
        "EXEC_START",
        Some(1),
        Some(0),
        Some(0),
        Some("test"),
        object(&[
            ("command", json!("echo x")),
            ("decision", json!("ADMITTED")),
        ]),
    )
    .unwrap();
    m.record_execution(
        "EXEC_ALLOWED",
        1,
        0,
        0,
        "test",
        object(&[("command", json!("echo x")), ("decision", json!("ALLOWED"))]),
    )
    .unwrap();
    m.disarm(0).unwrap();
    m.reject_if_disarmed(1, 0, 0, "test", "echo after").unwrap();

    let mut saw_pre_arm_rejection = false;
    let mut correlated = 0;
    for line in fs::read_to_string(&p).unwrap().lines() {
        let record: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("unparseable audit line: {e}: {line}"));
        let event = record["event_type"].as_str().unwrap_or_default();
        match event {
            "EXEC_REJECTED" if record["session_id"].is_null() => {
                saw_pre_arm_rejection = true;
            }
            "EXEC_BLOCKED" | "EXEC_START" | "EXEC_ALLOWED" | "EXEC_REJECTED" => {
                assert_eq!(
                    record["session_id"].as_str(),
                    Some(sid.as_str()),
                    "{event} lacks session correlation: {record}"
                );
                correlated += 1;
            }
            _ => {}
        }
    }
    assert!(
        saw_pre_arm_rejection,
        "pre-arm rejection lacks its explicit null session_id"
    );
    assert!(
        correlated >= 4,
        "expected EXEC_BLOCKED/EXEC_START/EXEC_ALLOWED/post-disarm EXEC_REJECTED, got {correlated}"
    );
    let _ = fs::remove_file(p);
}

#[test]
fn session_guardrails_require_risk_ack_bump_generation_and_reset_on_disarm_or_expiry() {
    let (m, p) = machine();
    let mut evasion_only = GuardrailPolicy::default();
    evasion_only.disabled_categories.insert("evasion".into());
    assert_eq!(
        m.set_guardrails(evasion_only.clone(), true, 0, 1)
            .unwrap_err()
            .code,
        -32602
    );
    assert_eq!(
        m.arm_with_policy(Some(30), None, false, evasion_only.clone(), false, 0, 1)
            .unwrap_err()
            .code,
        -32602
    );

    let mut invalid = GuardrailPolicy::default();
    invalid.disabled_categories.insert("unknown_rule".into());
    assert_eq!(
        m.arm_with_policy(Some(30), None, false, invalid, true, 0, 1)
            .unwrap_err()
            .code,
        -32602
    );

    m.arm(None, Some(2), false, 0, 1).unwrap();
    let (initial_policy, gen_before) = m.active_guardrail_policy().unwrap();
    assert!(!initial_policy.has_any_bypass());

    assert_eq!(
        m.set_guardrails(evasion_only.clone(), true, 1000, 1)
            .unwrap_err()
            .code,
        -32003
    );

    let updated = m.set_guardrails(evasion_only.clone(), true, 0, 1).unwrap();
    assert_eq!(updated["danger_mode"], false);
    assert_eq!(updated["partial_bypass"], true);
    assert_eq!(updated["disabled_categories"], json!(["evasion"]));
    let (active_after, gen_after) = m.active_guardrail_policy().unwrap();
    assert_eq!(active_after, evasion_only);
    assert!(
        gen_after > gen_before,
        "policy mutation must advance generation to prevent TOCTOU admission"
    );

    // Stale generation from before set_guardrails must be rejected without burning quota.
    let stale_err = m
        .admit_with_generation(1, 0, 0, "test", "echo stale", Some(gen_before))
        .unwrap_err();
    assert!(stale_err.contains("changed concurrently"), "{stale_err}");
    assert_eq!(m.status().unwrap()["quota_remaining"], 2);

    // Matching generation succeeds and embeds the active policy into Admission.
    let admitted = m
        .admit_with_generation(1, 0, 0, "test", "echo fresh", Some(gen_after))
        .unwrap();
    assert_eq!(admitted.policy, evasion_only);
    m.record_execution("EXEC_ALLOWED", 1, 0, 0, "test", object(&[]))
        .unwrap();

    // Enabling all 13 categories normalizes to full danger_mode.
    let mut all_cats = GuardrailPolicy::default();
    for info in crate::guardrails::GUARDRAIL_CATEGORIES {
        all_cats.disabled_categories.insert(info.id.to_string());
    }
    let updated_full = m.set_guardrails(all_cats, true, 0, 1).unwrap();
    assert_eq!(updated_full["danger_mode"], true);
    assert_eq!(updated_full["partial_bypass"], false);
    assert!(m.active_guardrail_policy().unwrap().0.disable_all);

    // Restoring default protection does not require acknowledge_risk.
    let restored = m
        .set_guardrails(GuardrailPolicy::default(), false, 0, 1)
        .unwrap();
    assert_eq!(restored["danger_mode"], false);
    assert!(!m.active_guardrail_policy().unwrap().0.has_any_bypass());

    // Disarming wipes active overrides.
    let full_danger = GuardrailPolicy {
        disable_all: true,
        disabled_categories: std::collections::BTreeSet::new(),
    };
    m.set_guardrails(full_danger.clone(), true, 0, 1).unwrap();
    m.disarm(0).unwrap();
    assert!(!m.active_guardrail_policy().unwrap().0.has_any_bypass());

    // Timeout expiry also wipes active overrides.
    m.arm_with_policy(Some(1), None, false, full_danger, true, 0, 1)
        .unwrap();
    thread::sleep(Duration::from_millis(1100));
    let post_expiry = m.guardrails_status().unwrap();
    assert_eq!(post_expiry["is_armed"], false);
    assert_eq!(post_expiry["danger_mode"], false);
    assert!(!m.active_guardrail_policy().unwrap().0.has_any_bypass());

    let _ = fs::remove_file(p);
}

#[test]
fn extend_keeps_start_fixed_and_rejects_expired_session() {
    let (m, p) = machine();
    m.arm(Some(10), None, false, 0, 1).unwrap();
    let before_admit = m.admit(1, 0, 0, "test", "true").unwrap();
    let before_deadline = before_admit.deadline.unwrap();
    m.record_execution("EXEC_ALLOWED", 1, 0, 0, "test", object(&[]))
        .unwrap();

    let extended = m.extend(Some(5), None, 0, 1).unwrap();
    assert_eq!(extended["duration_seconds"], 15);
    let after_admit = m.admit(1, 0, 0, "test", "true").unwrap();
    let after_deadline = after_admit.deadline.unwrap();
    m.record_execution("EXEC_ALLOWED", 1, 0, 0, "test", object(&[]))
        .unwrap();
    let delta = after_deadline.saturating_duration_since(before_deadline);
    assert_eq!(
        delta,
        Duration::from_secs(5),
        "extending by 5s must shift enforced deadline by exactly 5s, not 10s"
    );

    // An expired session must transition to DISARMED and reject extend.
    m.disarm(0).unwrap();
    m.arm(Some(1), None, false, 0, 1).unwrap();
    thread::sleep(Duration::from_millis(1100));
    let err = m.extend(Some(10), None, 0, 1).unwrap_err();
    assert_eq!(err.code, -32602);
    assert_eq!(m.status().unwrap()["is_armed"], false);
    let _ = fs::remove_file(p);
}

#[test]
fn refund_quota_rearm_resets_guardrails_and_binding_rejects_stale_updates() {
    let (m, p) = machine();
    let full_danger = GuardrailPolicy {
        disable_all: true,
        disabled_categories: std::collections::BTreeSet::new(),
    };
    m.arm_with_policy(None, Some(1), false, full_danger.clone(), true, 0, 1)
        .unwrap();
    let admitted = m.admit(1, 0, 0, "test", "true").unwrap();
    assert!(admitted.policy.disable_all);
    // Final slot transitions to QUOTA_EXHAUSTED; refunding re-arms with full protection.
    assert_eq!(m.status().unwrap()["is_armed"], false);
    m.refund_quota().unwrap();
    assert_eq!(m.status().unwrap()["is_armed"], true);
    let post_refund = m.guardrails_status().unwrap();
    assert_eq!(post_refund["danger_mode"], false);
    assert!(!m.active_guardrail_policy().unwrap().0.has_any_bypass());

    // Binding checks reject mismatched session_id or stale generation without mutating policy.
    let sid = post_refund["session_id"].as_str().unwrap().to_string();
    let rev = post_refund["generation"].as_u64().unwrap();
    let bad_sid = m
        .set_guardrails_checked(
            full_danger.clone(),
            true,
            Some("arm_wrong"),
            Some(rev),
            0,
            1,
        )
        .unwrap_err();
    assert_eq!(bad_sid.reason.as_deref(), Some("SESSION_MISMATCH"));
    assert!(!m.active_guardrail_policy().unwrap().0.has_any_bypass());

    let bad_gen = m
        .set_guardrails_checked(full_danger.clone(), true, Some(&sid), Some(rev + 99), 0, 1)
        .unwrap_err();
    assert_eq!(bad_gen.reason.as_deref(), Some("CONCURRENT_POLICY_CHANGE"));
    assert!(!m.active_guardrail_policy().unwrap().0.has_any_bypass());

    let ok = m
        .set_guardrails_checked(full_danger, true, Some(&sid), Some(rev), 0, 1)
        .unwrap();
    assert_eq!(ok["danger_mode"], true);
    assert!(ok["generation"].as_u64().unwrap() > rev);
    let _ = fs::remove_file(p);
}

#[test]
fn audit_exec_aborted_attributes_to_original_session_even_after_rearm() {
    let (m, p) = machine();
    let arm_a = m.arm(Some(30), None, false, 0, 1).unwrap();
    let sid_a = arm_a["session_id"].as_str().unwrap().to_string();
    let admitted = m.admit(10, 0, 0, "tester", "echo hi").unwrap();
    assert_eq!(admitted.session_id, sid_a);

    // Disarm A, refund its in_flight slot, and re-arm B before emitting abort for A.
    m.disarm(0).unwrap();
    assert!(m.spawn_permit(&admitted).is_err());
    m.refund_quota().unwrap();
    let arm_b = m.arm(Some(30), None, false, 0, 1).unwrap();
    let sid_b = arm_b["session_id"].as_str().unwrap().to_string();
    assert_ne!(sid_a, sid_b);

    m.audit_exec_aborted(&admitted.session_id, 10, 0, 0, "tester", "echo hi")
        .unwrap();
    let raw = fs::read_to_string(&p).unwrap();
    let aborted: Value = raw
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["event_type"] == "EXEC_ABORTED")
        .expect("expected EXEC_ABORTED record");
    assert_eq!(
        aborted["session_id"], sid_a,
        "EXEC_ABORTED must retain session A rather than newly armed session B: {aborted}"
    );
    let _ = fs::remove_file(p);
}

#[test]
fn bypass_arm_refuses_to_replace_active_session_unless_explicitly_named() {
    let (m, p) = machine();
    let protected = m.arm(Some(60), None, false, 0, 1).unwrap();
    let sid_a = protected["session_id"].as_str().unwrap().to_string();
    let full_danger = GuardrailPolicy {
        disable_all: true,
        disabled_categories: std::collections::BTreeSet::new(),
    };

    // Unfenced bypass ARM must not silently replace an active protected session.
    let err1 = m
        .arm_with_policy(Some(60), None, false, full_danger.clone(), true, 0, 1)
        .unwrap_err();
    assert_eq!(err1.reason.as_deref(), Some("SESSION_MISMATCH"));
    assert_eq!(m.status().unwrap()["session_id"], sid_a);
    assert!(!m.active_guardrail_policy().unwrap().0.has_any_bypass());

    // Expect-disarmed fence also refuses when another operator armed session A.
    let err2 = m
        .arm_with_policy_checked(
            Some(60),
            None,
            false,
            full_danger.clone(),
            true,
            Some(None),
            0,
            1,
        )
        .unwrap_err();
    assert_eq!(err2.reason.as_deref(), Some("SESSION_MISMATCH"));

    // Explicitly naming the active session A allows deliberate replacement.
    let ok = m
        .arm_with_policy_checked(
            Some(60),
            None,
            false,
            full_danger,
            true,
            Some(Some(&sid_a)),
            0,
            1,
        )
        .unwrap();
    assert_ne!(ok["session_id"], sid_a);
    assert!(m.active_guardrail_policy().unwrap().0.disable_all);
    let _ = fs::remove_file(p);
}
