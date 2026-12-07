use super::*;
use crate::guardrails::GUARDRAIL_CATEGORIES;

#[test]
fn single_instance_lock_writes_focus_signal_on_duplicate_launch() {
    let dir = std::env::temp_dir().join(format!(
        "arr-gui-lock-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let lock_path = dir.join("gui.lock");
    let focus_path = dir.join("gui.focus");

    let first = try_acquire_gui_lock_at(&lock_path, &focus_path, None)
        .unwrap()
        .expect("first GUI instance acquires lock");
    assert!(!focus_path.exists());

    let second =
        try_acquire_gui_lock_at(&lock_path, &focus_path, Some(ActiveTab::Guardrails)).unwrap();
    assert!(second.is_none(), "second GUI instance must yield to first");
    assert_eq!(std::fs::read_to_string(&focus_path).unwrap(), "guardrails");

    drop(first);
    let third = try_acquire_gui_lock_at(&lock_path, &focus_path, None).unwrap();
    assert!(
        third.is_some(),
        "lock is released when first instance drops"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn guardrail_category_filter_matches_id_title_and_bypassed_state() {
    let auth = GUARDRAIL_CATEGORIES
        .iter()
        .find(|c| c.id == "auth")
        .unwrap();
    assert!(guardrails::category_matches_filter(
        auth, "shadow", false, false
    ));
    assert!(!guardrails::category_matches_filter(
        auth, "shadow", true, false
    ));
    assert!(guardrails::category_matches_filter(
        auth, "shadow", true, true
    ));
    assert!(!guardrails::category_matches_filter(
        auth, "grub", false, true
    ));
}

#[test]
fn rpc_arm_params_builder_encodes_exclusive_limits_and_danger_mode() {
    let mut disabled = BTreeSet::new();
    disabled.insert("evasion".to_string());
    let p_dur = build_rpc_arm_params(&["--duration".into(), "600".into()], false, &disabled, true);
    assert_eq!(p_dur["duration_seconds"], 600);
    assert!(p_dur.get("quota").is_none());
    assert_eq!(p_dur["forever"], false);
    assert_eq!(p_dur["danger_mode"], false);
    assert_eq!(p_dur["disabled_categories"], json!(["evasion"]));
    assert_eq!(p_dur["acknowledge_risk"], true);

    let p_quota = build_rpc_arm_params(
        &["--quota".into(), "15".into()],
        false,
        &BTreeSet::new(),
        false,
    );
    assert_eq!(p_quota["quota"], 15);
    assert!(p_quota.get("duration_seconds").is_none());
    assert_eq!(p_quota["forever"], false);

    let p_forever = build_rpc_arm_params(&["--forever".into()], true, &BTreeSet::new(), true);
    assert_eq!(p_forever["forever"], true);
    assert!(p_forever.get("duration_seconds").is_none());
    assert!(p_forever.get("quota").is_none());
    assert_eq!(p_forever["danger_mode"], true);
}

#[test]
fn pkexec_command_disables_internal_textual_agent() {
    let cmd =
        runtime::build_pkexec_command(std::ffi::OsStr::new("/usr/local/bin/agent-root-runner"));
    assert_eq!(cmd.get_program(), "pkexec");
    let args: Vec<&std::ffi::OsStr> = cmd.get_args().collect();
    assert_eq!(
        args,
        vec![
            std::ffi::OsStr::new("--disable-internal-agent"),
            std::ffi::OsStr::new("/usr/local/bin/agent-root-runner"),
        ]
    );
    assert_eq!(
        runtime::format_privileged_cmd_error(
            Some(127),
            "Error executing command as another user: No authentication agent found.\n",
            "",
            "fallback",
        ),
        "No Polkit authentication agent is active in this desktop session."
    );
    assert!(
        runtime::format_privileged_cmd_error(
            Some(127),
            "Error executing command as another user: Not authorized\n\nThis incident has been reported.\n",
            "",
            "fallback",
        )
        .contains("Authorization rejected by Polkit")
    );
}

#[test]
fn privileged_auth_handle_cancels_running_child_promptly() {
    let auth = PrivilegedAuthHandle::default();
    auth.reset();
    let canceller = auth.clone();
    let started = Instant::now();
    let worker = std::thread::spawn(move || {
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", "sleep 30"]);
        auth.run_command(cmd, Duration::from_secs(10), "sleep failed")
    });
    let wait_deadline = Instant::now() + Duration::from_secs(3);
    while !canceller.has_active_child() {
        assert!(
            Instant::now() < wait_deadline,
            "run_command did not register active child within timeout"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    canceller.cancel();
    let err = worker.join().unwrap().unwrap_err();
    assert_eq!(err, "Authorization cancelled.");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "cancellation took too long: {:?}",
        started.elapsed()
    );

    // Pre-cancelled handle must refuse to spawn until reset() is called.
    let pre_cancelled = canceller.run_command(
        std::process::Command::new("/bin/true"),
        Duration::from_secs(2),
        "should not run",
    );
    assert_eq!(pre_cancelled.unwrap_err(), "Authorization cancelled.");
}

#[test]
fn partial_bypass_modal_discloses_non_ast_effects_from_policy_predicates() {
    use crate::guardrails::GuardrailPolicy;

    let mut resource_only = GuardrailPolicy::default();
    resource_only.disabled_categories.insert("resource".into());
    let res_warns = guardrails::policy_non_ast_warnings(&resource_only);
    assert_eq!(res_warns.len(), 1);
    assert!(res_warns[0].contains("RLIMIT_"));

    let mut evasion_only = GuardrailPolicy::default();
    evasion_only.disabled_categories.insert("evasion".into());
    assert!(guardrails::policy_non_ast_warnings(&evasion_only).is_empty());

    let mut env_pair = GuardrailPolicy::default();
    env_pair.disabled_categories.insert("evasion".into());
    env_pair.disabled_categories.insert("linker".into());
    let env_warns = guardrails::policy_non_ast_warnings(&env_pair);
    assert_eq!(env_warns.len(), 1);
    assert!(env_warns[0].contains("environment variable blacklist"));

    let mut both = env_pair;
    both.disabled_categories.insert("resource".into());
    assert_eq!(guardrails::policy_non_ast_warnings(&both).len(), 2);

    let danger = GuardrailPolicy {
        disable_all: true,
        disabled_categories: BTreeSet::new(),
    };
    let danger_warns = guardrails::policy_non_ast_warnings(&danger);
    assert!(
        danger_warns.iter().any(|w| w.contains("24 hours")),
        "Dangerous Mode warnings must disclose 24-hour command timeout ceiling: {danger_warns:?}"
    );
}

#[test]
fn privileged_run_command_errors_when_stdout_pipe_remains_open_past_deadline() {
    let dir = std::env::temp_dir().join(format!(
        "arr-gui-stdout-gate-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let gate = dir.join("release.gate");
    let ack = dir.join("holder.ack");
    let ack_tmp = dir.join("holder.ack.tmp");

    let auth = PrivilegedAuthHandle::default();
    auth.reset();
    let mut cmd = std::process::Command::new("/bin/sh");
    // Background subshell holds stdout open until the test writes `release.gate`
    // (or until the fixture dir disappears / bounded ~5s failsafe), then atomically
    // writes `holder.ack` before exiting so cleanup never races or signals a PID.
    cmd.args([
        "-c",
        "printf 'partial'; (i=0; while [ ! -f \"$1\" ] && [ -d \"$4\" ] && [ \"$i\" -lt 250 ]; do sleep 0.02; i=$((i + 1)); done; printf 'done' > \"$2\" 2>/dev/null && mv \"$2\" \"$3\" 2>/dev/null || true) & exit 0",
        "sh",
        gate.to_str().unwrap(),
        ack_tmp.to_str().unwrap(),
        ack.to_str().unwrap(),
        dir.to_str().unwrap(),
    ]);
    let res = auth.run_command(cmd, Duration::from_millis(150), "helper failed");

    // Always release the stdout holder and wait for acknowledgment before removing
    // the fixture directory or asserting on `res`.
    let _ = std::fs::write(&gate, b"go");
    let ack_deadline = Instant::now() + Duration::from_secs(2);
    let mut acked = false;
    while Instant::now() < ack_deadline {
        if ack.exists() {
            acked = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = std::fs::remove_dir_all(&dir);

    let err = res.expect_err("incomplete stdout must return an error instead of empty Ok");
    assert!(
        err.contains("incomplete") || err.contains("Timed out"),
        "incomplete stdout must return an error instead of empty Ok: {err}"
    );
    assert!(acked, "stdout holder did not acknowledge release within 2s");
}

#[test]
fn gui_lock_rejects_symlink_without_truncating_target() {
    let dir = std::env::temp_dir().join(format!(
        "arr-gui-symlink-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, "keep-me").unwrap();
    let lock_link = dir.join("gui.lock");
    std::os::unix::fs::symlink(&victim, &lock_link).unwrap();
    let focus_path = dir.join("gui.focus");

    assert!(try_acquire_gui_lock_at(&lock_link, &focus_path, None).is_err());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep-me");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn status_notice_collapses_newlines_and_expires_after_ttl() {
    let t0 = Instant::now();
    let notice = StatusNotice::with_ttl("Line one\n\nLine two", true, t0, Duration::from_secs(5));
    assert_eq!(notice.text, "Line one Line two");
    assert!(notice.is_err);
    assert!(notice.remaining(t0 + Duration::from_secs(2)).is_some());
    assert!(notice.remaining(t0 + Duration::from_secs(5)).is_none());
    assert!(notice.remaining(t0 + Duration::from_secs(6)).is_none());
}
