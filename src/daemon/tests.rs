use super::*;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;

#[test]
fn root_socket_parent_policy_rejects_shared_or_redirected_paths_without_mutation() {
    assert!(root_socket_directory_is_safe(0, 0o750));
    assert!(!root_socket_directory_is_safe(0, 0o1777));
    assert!(!root_socket_directory_is_safe(1000, 0o700));
    assert!(writable_socket_ancestor_is_safe(0, 0o755));
    assert!(writable_socket_ancestor_is_safe(0, 0o1777));
    assert!(!writable_socket_ancestor_is_safe(1000, 0o1777));
    assert!(!writable_socket_ancestor_is_safe(1000, 0o700));
    assert!(!writable_socket_ancestor_is_safe(0, 0o0777));

    let root = std::env::temp_dir().join(format!(
        "arr-socket-parent-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir(&root).unwrap();
    let direct = root.join("shared");
    fs::create_dir(&direct).unwrap();
    fs::set_permissions(&direct, fs::Permissions::from_mode(0o1777)).unwrap();
    let shared_mode_before = fs::metadata(&direct).unwrap().permissions().mode() & 0o7777;
    assert!(prepare_socket_parent(&direct, true).is_err());
    assert_eq!(
        fs::metadata(&direct).unwrap().permissions().mode() & 0o7777,
        shared_mode_before
    );

    let owner_writable = root.join("owner-writable");
    fs::create_dir(&owner_writable).unwrap();
    fs::set_permissions(&owner_writable, fs::Permissions::from_mode(0o700)).unwrap();
    let owner_mode_before = fs::metadata(&owner_writable).unwrap().permissions().mode() & 0o7777;
    assert!(prepare_socket_parent(&owner_writable, true).is_err());
    assert_eq!(
        fs::metadata(&owner_writable).unwrap().permissions().mode() & 0o7777,
        owner_mode_before
    );

    let redirected = root.join("redirected");
    std::os::unix::fs::symlink(&direct, &redirected).unwrap();
    assert!(prepare_socket_parent(&redirected, true).is_err());
    assert_eq!(
        fs::metadata(&direct).unwrap().permissions().mode() & 0o7777,
        shared_mode_before
    );
    let shared_before = fs::metadata("/tmp").unwrap();
    assert!(prepare_socket_parent(Path::new("/tmp"), true).is_err());
    let shared_after = fs::metadata("/tmp").unwrap();
    assert_eq!(shared_before.uid(), shared_after.uid());
    assert_eq!(
        shared_before.permissions().mode() & 0o7777,
        shared_after.permissions().mode() & 0o7777
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn accept_error_policy_treats_resource_errors_as_transient() {
    for errno in [
        libc::EMFILE,
        libc::ENFILE,
        libc::ENOMEM,
        libc::ENOBUFS,
        libc::EAGAIN,
        libc::ECONNABORTED,
        libc::EINTR,
    ] {
        assert!(
            matches!(
                accept_error_policy(&io::Error::from_raw_os_error(errno)),
                AcceptErrorPolicy::Continue
            ),
            "accept() errno {errno} must never terminate the daemon"
        );
    }
    assert!(matches!(
        accept_error_policy(&io::Error::from(io::ErrorKind::WouldBlock)),
        AcceptErrorPolicy::Continue
    ));
    assert!(matches!(
        accept_error_policy(&io::Error::from(io::ErrorKind::Interrupted)),
        AcceptErrorPolicy::Continue
    ));
    for errno in [libc::EACCES, libc::EINVAL, libc::EBADF] {
        assert!(
            matches!(
                accept_error_policy(&io::Error::from_raw_os_error(errno)),
                AcceptErrorPolicy::Fatal
            ),
            "accept() errno {errno} is a fatal listener defect"
        );
    }
}

#[test]
fn connection_limiter_bounds_concurrent_clients() {
    let limiter = Arc::new(ConnectionLimiter::new(2));
    let first = limiter.try_acquire().expect("first connection allowed");
    let _second = limiter.try_acquire().expect("second connection allowed");
    assert!(
        limiter.try_acquire().is_none(),
        "a third connection must be refused without allocating a thread"
    );
    drop(_second);
    let third = limiter.try_acquire().expect("freed slot is reusable");
    drop(first);
    drop(third);
    assert!(limiter.try_acquire().is_some());
}

#[test]
fn shutdown_unlinks_only_the_socket_this_daemon_bound() {
    let root = std::env::temp_dir().join(format!(
        "arr-socket-identity-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let path = root.join("runner.sock");
    let first = UnixListener::bind(&path).unwrap();
    let ident_first = socket_identity(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let second = UnixListener::bind(&path).unwrap();
    let ident_second = socket_identity(&path).unwrap();
    assert_ne!(
        (ident_first.dev, ident_first.ino),
        (ident_second.dev, ident_second.ino)
    );
    assert!(!remove_owned_socket(&path, &ident_first));
    assert!(
        path.exists(),
        "orphan shutdown deleted a live daemon socket"
    );
    assert!(UnixStream::connect(&path).is_ok());
    assert!(remove_owned_socket(&path, &ident_second));
    assert!(!path.exists());
    assert!(!remove_owned_socket(&path, &ident_second));
    drop(first);
    drop(second);
    fs::remove_dir_all(&root).unwrap();
}

fn exec_rpc_test_daemon(audit: &Path) -> (Daemon, Arc<StateMachine>) {
    let logger = Arc::new(AuditLogger::open(audit.to_str(), true).unwrap());
    let pgid = Arc::new(AtomicI32::new(0));
    let state = Arc::new(StateMachine::new(logger, pgid.clone(), false));
    let executor = Arc::new(Executor::new(pgid, state.clone(), true));
    let daemon = Daemon {
        socket: PathBuf::from("/nonexistent/runner.sock"),
        started: Instant::now(),
        state: state.clone(),
        executor,
        exec_lock: Arc::new(Mutex::new(())),
        exec_waiters: Arc::new(ConnectionLimiter::new(MAX_QUEUED_EXECS)),
        after_eval_hook: None,
    };
    (daemon, state)
}

fn test_peer() -> Peer {
    Peer {
        pid: 1,
        uid: 0,
        gid: 0,
        comm: "test".into(),
    }
}

#[test]
fn missing_or_blank_command_is_rejected_without_consuming_a_quota_slot() {
    let root = std::env::temp_dir().join(format!(
        "arr-exec-blank-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let audit = root.join("audit.log");
    let (daemon, state) = exec_rpc_test_daemon(&audit);
    state.arm(None, Some(1), false, 0, 1).unwrap();
    let peer = test_peer();

    for params in [Map::new(), {
        let mut p = Map::new();
        p.insert("command".into(), json!("   "));
        p
    }] {
        let response = daemon.exec_rpc(json!(1), params, &peer);
        assert_eq!(
            response["error"]["code"], -32602,
            "blank/missing command must be a usage error: {response}"
        );
    }

    let status = state.status().unwrap();
    assert_eq!(status["is_armed"], true, "blank exec must not disarm");
    assert_eq!(
        status["quota_remaining"], 1,
        "blank exec must not burn the last quota slot"
    );
    assert_eq!(status["commands_executed"], 0);
    let log = fs::read_to_string(&audit).unwrap();
    assert!(
        !log.contains("EXEC_START") && !log.contains("EXEC_ALLOWED"),
        "blank exec reached the audit log: {log}"
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn over_length_command_is_rejected_before_any_audit_write() {
    let root = std::env::temp_dir().join(format!(
        "arr-exec-toolong-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let audit = root.join("audit.log");
    let (daemon, state) = exec_rpc_test_daemon(&audit);
    let peer = test_peer();
    let huge = "x".repeat(MAX_COMMAND + 1);
    let mut params = Map::new();
    params.insert("command".into(), json!(huge));

    let before = fs::metadata(&audit).map(|m| m.len()).unwrap_or(0);
    let response = daemon.exec_rpc(json!(1), params.clone(), &peer);
    assert_eq!(
        response["error"]["code"], -32602,
        "over-length command must be a usage error: {response}"
    );
    assert_eq!(response["error"]["data"]["reason"], "COMMAND_TOO_LONG");
    assert_eq!(
        fs::metadata(&audit).map(|m| m.len()).unwrap_or(0),
        before,
        "over-length command reached the audit log"
    );
    assert!(
        !fs::read_to_string(&audit)
            .unwrap()
            .contains("EXEC_REJECTED")
    );

    state.arm(None, Some(1), false, 0, 1).unwrap();
    let response = daemon.exec_rpc(json!(2), params, &peer);
    assert_eq!(response["error"]["code"], -32602);
    let status = state.status().unwrap();
    assert_eq!(status["is_armed"], true);
    assert_eq!(status["quota_remaining"], 1);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn admit_errors_are_classified_by_cause() {
    let id = json!(1);
    let audit = admit_error(
        id.clone(),
        "Audit logging previously failed; the daemon is fail-closed.".into(),
    );
    assert_eq!(audit["error"]["code"], -32603);
    assert_eq!(audit["error"]["data"]["reason"], "AUDIT_FAILURE");

    let quota = admit_error(
        id.clone(),
        "Execution quota exhausted. Re-arm with 'sudo agent-root-runner arm'.".into(),
    );
    assert_eq!(quota["error"]["code"], -32001);
    assert_eq!(quota["error"]["data"]["reason"], "QUOTA_EXHAUSTED");

    let invalid = admit_error(
        id.clone(),
        "Invalid params: 'command' must not be blank or contain null bytes.".into(),
    );
    assert_eq!(invalid["error"]["code"], -32602);
    assert_eq!(invalid["error"]["data"]["reason"], "INVALID_PARAMS");

    let concurrent = admit_error(
        id.clone(),
        "Session or guardrail policy changed concurrently; retry command.".into(),
    );
    assert_eq!(concurrent["error"]["code"], -32001);
    assert_eq!(
        concurrent["error"]["data"]["reason"],
        "CONCURRENT_POLICY_CHANGE"
    );

    let disarmed = admit_error(
        id,
        "Service is DISARMED. Run 'sudo agent-root-runner arm' to enable.".into(),
    );
    assert_eq!(disarmed["error"]["code"], -32001);
    assert_eq!(disarmed["error"]["data"]["reason"], "DISARMED");
}

#[test]
fn daemon_handles_logs_rpc_and_tail_lines() {
    let root = std::env::temp_dir().join(format!(
        "arr-logs-test-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let audit = root.join("audit.log");
    let (daemon, _state) = exec_rpc_test_daemon(&audit);
    let peer = test_peer();

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "logs",
        "params": { "limit": 5 }
    })
    .to_string();
    let response = daemon.dispatch(&req, &peer);
    assert!(response["error"].is_null());
    assert!(response["result"]["lines"].is_array());
    let mut unprivileged = peer.clone();
    unprivileged.uid = 1000;
    let denied = daemon.dispatch(&req, &unprivileged);
    assert_eq!(denied["error"]["code"], -32003);

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn daemon_handles_extend_rpc_with_quota_and_time() {
    let root = std::env::temp_dir().join(format!(
        "arr-extend-test-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let audit = root.join("audit.log");
    let (daemon, state) = exec_rpc_test_daemon(&audit);
    let peer = test_peer();

    // Duration session: extend seconds succeeds; quota or combined extend rejected.
    state.arm(Some(30), None, false, 0, 1).unwrap();

    let req_sec = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "extend",
        "params": { "seconds": 20 }
    })
    .to_string();
    let response = daemon.dispatch(&req_sec, &peer);
    assert!(response["error"].is_null());
    assert_eq!(response["result"]["duration_seconds"], 50);
    assert!(response["result"]["quota_remaining"].is_null());

    let req_both = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "extend",
        "params": { "seconds": 20, "quota": 5 }
    })
    .to_string();
    assert_eq!(daemon.dispatch(&req_both, &peer)["error"]["code"], -32602);

    // Quota session: extend quota succeeds; seconds extend rejected.
    state.arm(None, Some(3), false, 0, 1).unwrap();
    let req_quota = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "extend",
        "params": { "quota": 5 }
    })
    .to_string();
    let q_resp = daemon.dispatch(&req_quota, &peer);
    assert!(q_resp["error"].is_null());
    assert!(q_resp["result"]["duration_seconds"].is_null());
    assert_eq!(q_resp["result"]["quota_remaining"], 8);
    assert_eq!(daemon.dispatch(&req_sec, &peer)["error"]["code"], -32602);

    // Dual-limit arm RPC rejected.
    let dual_arm = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "arm",
        "params": { "duration_seconds": 30, "quota": 3 }
    })
    .to_string();
    assert_eq!(daemon.dispatch(&dual_arm, &peer)["error"]["code"], -32602);

    let mut unprivileged = peer.clone();
    unprivileged.uid = 1000;
    let denied = daemon.dispatch(&req_quota, &unprivileged);
    assert_eq!(denied["error"]["code"], -32003);

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn invalid_env_is_rejected_before_admission_without_exec_start_or_quota_refund_noise() {
    let root = std::env::temp_dir().join(format!(
        "arr-exec-env-precheck-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let audit = root.join("audit.log");
    let (daemon, state) = exec_rpc_test_daemon(&audit);
    let peer = test_peer();

    state.arm(None, Some(1), false, 0, 1).unwrap();
    let mut params = Map::new();
    params.insert("command".into(), json!("true"));
    params.insert("env".into(), json!({"LD_PRELOAD": "/tmp/evil.so"}));

    let resp = daemon.exec_rpc(json!(1), params, &peer);
    assert_eq!(resp["error"]["code"], -32602);
    assert_eq!(state.status().unwrap()["quota_remaining"], 1);
    let log = fs::read_to_string(&audit).unwrap();
    assert!(
        !log.contains("EXEC_START") && !log.contains("QUOTA_REFUND"),
        "invalid env should fail before admission: {log}"
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn concurrent_exec_and_guardrail_toggles_never_leak_quota_or_misreport_disarmed() {
    use std::sync::{Condvar, Mutex};

    struct Gate {
        entered: bool,
        released: bool,
    }
    struct ReleaseOnDrop(Arc<(Mutex<Gate>, Condvar)>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let (lock, cv) = &*self.0;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            g.released = true;
            cv.notify_all();
        }
    }

    let root = std::env::temp_dir().join(format!(
        "arr-exec-policy-race-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let audit = root.join("audit.log");
    let (mut daemon, state) = exec_rpc_test_daemon(&audit);

    // Deterministic bounded synchronization: pause exec right after guardrail
    // evaluation (before admission) while a second thread applies a verified
    // policy update, ensuring exec retries under the new policy and consumes
    // exactly 1 quota slot.
    let gate = Arc::new((
        Mutex::new(Gate {
            entered: false,
            released: false,
        }),
        Condvar::new(),
    ));
    let _release_guard = ReleaseOnDrop(Arc::clone(&gate));
    let fired = Arc::new(AtomicBool::new(false));
    let worker_timed_out = Arc::new(AtomicBool::new(false));
    let gate_hook = Arc::clone(&gate);
    let fired_hook = Arc::clone(&fired);
    let worker_timed_out_hook = Arc::clone(&worker_timed_out);
    daemon.after_eval_hook = Some(Arc::new(move || {
        if !fired_hook.swap(true, Ordering::SeqCst) {
            let (lock, cv) = &*gate_hook;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            g.entered = true;
            cv.notify_all();
            let (g, _) = cv
                .wait_timeout_while(g, Duration::from_secs(5), |s| !s.released)
                .unwrap_or_else(|e| e.into_inner());
            if !g.released {
                worker_timed_out_hook.store(true, Ordering::SeqCst);
            }
        }
    }));

    let daemon = Arc::new(daemon);
    state.arm(None, Some(5), false, 0, 1).unwrap();

    // Verify our fixture is genuinely denied under default guardrails first.
    let probe_cmd = "echo 'printf policy-ok' | sh";
    assert!(
        !crate::guardrails::evaluate(probe_cmd).allowed,
        "fixture command must be denied under default policy"
    );

    let d_exec = Arc::clone(&daemon);
    let exec_worker = std::thread::spawn(move || {
        let peer = test_peer();
        let mut p = Map::new();
        // Piped shell: blocked under default policy, exits 0 under Dangerous Mode.
        p.insert("command".into(), json!(probe_cmd));
        d_exec.exec_rpc(json!(1), p, &peer)
    });

    {
        let (lock, cv) = &*gate;
        let g = lock.lock().unwrap();
        let (g, _) = cv
            .wait_timeout_while(g, Duration::from_secs(5), |s| !s.entered)
            .unwrap();
        assert!(g.entered, "exec worker did not reach guardrail evaluation");
    }
    let danger = GuardrailPolicy {
        disable_all: true,
        disabled_categories: BTreeSet::new(),
    };
    state.set_guardrails(danger, true, 0, 1).unwrap();
    drop(_release_guard);

    let resp = exec_worker.join().unwrap();
    assert!(
        !worker_timed_out.load(Ordering::SeqCst),
        "exec worker gate timed out before policy update was released"
    );
    assert!(
        resp.get("error").is_none(),
        "exec must retry under newly applied Dangerous Mode without misattributing old denial: {resp}"
    );
    assert_eq!(
        resp["result"]["exit_code"], 0,
        "unexpected exec result: {resp}"
    );
    assert_eq!(resp["result"]["stdout"], "policy-ok");
    let status = state.status().unwrap();
    assert_eq!(status["is_armed"], true);
    assert_eq!(status["commands_executed"], 1);
    assert_eq!(status["quota_remaining"], 4);
    let log = fs::read_to_string(&audit).unwrap();
    assert!(
        !log.contains("EXEC_BLOCKED"),
        "stale denial from superseded generation must not be audited under new policy: {log}"
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn extend_rejects_malformed_limit_fields_without_modifying_session() {
    let root = std::env::temp_dir().join(format!(
        "arr-extend-malformed-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let audit = root.join("audit.log");
    let (daemon, state) = exec_rpc_test_daemon(&audit);
    let peer = test_peer();

    state.arm(Some(30), None, false, 0, 1).unwrap();
    let resp = daemon.dispatch(
        r#"{"jsonrpc":"2.0","id":1,"method":"extend","params":{"seconds":20,"quota":"5"}}"#,
        &peer,
    );
    assert_eq!(resp["error"]["code"], -32602);
    assert_eq!(state.status().unwrap()["duration_seconds"], 30);

    let ok = daemon.dispatch(
        r#"{"jsonrpc":"2.0","id":2,"method":"extend","params":{"seconds":20}}"#,
        &peer,
    );
    assert!(ok.get("error").is_none(), "valid extend failed: {ok}");
    assert_eq!(state.status().unwrap()["duration_seconds"], 50);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn non_root_prepare_socket_parent_rejects_writable_existing_dir_without_chmod() {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "arr-sock-parent-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let shared = root.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o770)).unwrap();

    assert!(prepare_socket_parent(&shared, false).is_err());
    let mode_after = fs::symlink_metadata(&shared).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode_after, 0o770,
        "prepare_socket_parent must not mutate permissions of an existing directory"
    );

    let fresh = root.join("created-by-daemon");
    assert!(prepare_socket_parent(&fresh, false).is_ok());
    let fresh_mode = fs::symlink_metadata(&fresh).unwrap().permissions().mode() & 0o777;
    assert_eq!(fresh_mode, 0o700);
    assert_eq!(socket_bind_umask(false), 0o177);
    assert_eq!(socket_bind_umask(true), 0o117);
    fs::remove_dir_all(&root).unwrap();
}
