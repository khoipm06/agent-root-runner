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
    let canceller = auth.clone();
    let worker = std::thread::spawn(move || {
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", "sleep 30"]);
        auth.run_command(cmd, Duration::from_secs(10), "sleep failed")
    });
    std::thread::sleep(Duration::from_millis(80));
    canceller.cancel();
    let err = worker.join().unwrap().unwrap_err();
    assert_eq!(err, "Authorization cancelled.");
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
