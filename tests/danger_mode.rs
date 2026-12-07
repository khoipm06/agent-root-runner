mod common;

use common::{Harness, call};
use serde_json::{Value, json};
use std::fs;

#[test]
fn unprivileged_peer_cannot_enable_danger_mode_or_modify_guardrails() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let h = Harness::start(false);
    let r_arm = call(
        &h.socket,
        "arm",
        json!({"duration_seconds": 30, "danger_mode": true, "acknowledge_risk": true, "peer_uid": 0}),
    )
    .unwrap();
    assert_eq!(r_arm["error"]["code"], -32003);
    assert_eq!(r_arm["error"]["data"]["reason"], "PERMISSION_DENIED");

    let r_gr = call(
        &h.socket,
        "guardrails",
        json!({"disable_all": true, "acknowledge_risk": true, "peer_uid": 0}),
    )
    .unwrap();
    assert_eq!(r_gr["error"]["code"], -32003);
    assert_eq!(r_gr["error"]["data"]["reason"], "PERMISSION_DENIED");
}

#[test]
fn full_dangerous_mode_skips_ast_env_blacklist_and_child_rlimits_then_resets_cleanly() {
    let h = Harness::start(true);

    let init_gr = call(&h.socket, "guardrails_status", json!({})).unwrap();
    assert_eq!(init_gr["result"]["danger_mode"], false);
    assert_eq!(init_gr["result"]["partial_bypass"], false);
    assert_eq!(
        init_gr["result"]["categories"].as_array().unwrap().len(),
        13
    );

    // 1. Standard armed session enforces AST guardrails, env blacklist, and 500 MiB RLIMIT_FSIZE.
    h.arm(60, None);
    let ast_blocked = call(
        &h.socket,
        "exec",
        json!({"command": "echo 'echo bypass_ok' | sh"}),
    )
    .unwrap();
    assert_eq!(ast_blocked["error"]["code"], -32002);
    assert_eq!(ast_blocked["error"]["data"]["category"], "evasion");

    let env_blocked = call(
        &h.socket,
        "exec",
        json!({"command": "true", "env": {"PATH": "/custom/bin:/usr/bin:/bin"}}),
    )
    .unwrap();
    assert_eq!(env_blocked["error"]["code"], -32602);

    let big_file = h.dir.join("fsize-probe.bin");
    let rlimit_blocked = call(
        &h.socket,
        "exec",
        json!({
            "command": format!("dd if=/dev/zero of={} bs=1048576 seek=505 count=1", big_file.display()),
            "workdir": h.dir
        }),
    )
    .unwrap();
    let rlimit_code = rlimit_blocked["result"]["exit_code"]
        .as_i64()
        .unwrap_or_else(|| {
            panic!("expected numeric exit_code from RLIMIT_FSIZE probe, got: {rlimit_blocked}")
        });
    assert_ne!(
        rlimit_code, 0,
        "506 MiB offset write must fail under normal 500 MiB RLIMIT_FSIZE: {rlimit_blocked}"
    );
    if let Ok(meta) = fs::metadata(&big_file) {
        assert!(
            meta.len() <= 500 * 1024 * 1024,
            "file grew past 500 MiB RLIMIT_FSIZE cap: {} bytes",
            meta.len()
        );
    }
    let _ = fs::remove_file(&big_file);

    // 2. Enabling Dangerous Mode without acknowledge_risk=true is rejected and leaves policy intact.
    let no_ack = call(
        &h.socket,
        "guardrails",
        json!({"disable_all": true, "acknowledge_risk": false}),
    )
    .unwrap();
    assert_eq!(no_ack["error"]["code"], -32602);
    let after_no_ack = call(&h.socket, "guardrails_status", json!({})).unwrap();
    assert_eq!(after_no_ack["result"]["danger_mode"], false);
    assert_eq!(after_no_ack["result"]["partial_bypass"], false);
    assert_eq!(after_no_ack["result"]["disabled_categories"], json!([]));

    // 3. Enable Full Dangerous Mode on the active session.
    let danger = call(
        &h.socket,
        "guardrails",
        json!({"disable_all": true, "acknowledge_risk": true}),
    )
    .unwrap();
    assert_eq!(danger["result"]["danger_mode"], true);
    assert_eq!(danger["result"]["partial_bypass"], false);

    // JSON-RPC status field count contract (16 keys) stays strictly unchanged.
    let st = call(&h.socket, "status", json!({})).unwrap()["result"].clone();
    assert_eq!(st.as_object().unwrap().len(), 16);

    // AST guardrails + prohibited environment variables (`PATH`, `LD_LIBRARY_PATH`, `PYTHONPATH`) are skipped.
    let danger_exec = call(
        &h.socket,
        "exec",
        json!({
            "command": "echo 'printf \"%s|%s|%s\" \"$PATH\" \"$LD_LIBRARY_PATH\" \"$PYTHONPATH\"' | sh",
            "workdir": h.dir,
            "timeout_seconds": 7200,
            "env": {
                "PATH": "/opt/custom/bin:/usr/local/bin:/usr/bin:/bin",
                "LD_LIBRARY_PATH": "/opt/custom/lib",
                "PYTHONPATH": "/opt/custom/py"
            }
        }),
    )
    .unwrap();
    assert_eq!(danger_exec["result"]["exit_code"], 0, "{danger_exec}");
    assert_eq!(
        danger_exec["result"].as_object().unwrap().len(),
        6,
        "exec contract must preserve 6 keys"
    );
    assert_eq!(
        danger_exec["result"]["stdout"],
        "/opt/custom/bin:/usr/local/bin:/usr/bin:/bin|/opt/custom/lib|/opt/custom/py"
    );

    // Child RLIMIT_FSIZE 500 MiB cap is skipped: writing past 500 MiB succeeds.
    let big_ok = call(
        &h.socket,
        "exec",
        json!({
            "command": format!("dd if=/dev/zero of={} bs=1048576 seek=505 count=1 status=none", big_file.display()),
            "workdir": h.dir
        }),
    )
    .unwrap();
    assert_eq!(big_ok["result"]["exit_code"], 0, "{big_ok}");
    assert_eq!(fs::metadata(&big_file).unwrap().len(), 506 * 1024 * 1024);
    let _ = fs::remove_file(&big_file);

    // 4. Disarming resets Dangerous Mode immediately and preserves 8-key disarm contract.
    let disarmed = call(&h.socket, "disarm", json!({})).unwrap()["result"].clone();
    assert_eq!(disarmed.as_object().unwrap().len(), 8);
    let after_disarm = call(&h.socket, "guardrails_status", json!({})).unwrap();
    assert_eq!(after_disarm["result"]["danger_mode"], false);
    assert_eq!(after_disarm["result"]["partial_bypass"], false);

    // 5. Arming directly in Dangerous Mode preserves 14-key arm contract and records audit metadata.
    let armed_danger = call(
        &h.socket,
        "arm",
        json!({"duration_seconds": 30, "danger_mode": true, "acknowledge_risk": true}),
    )
    .unwrap();
    assert!(armed_danger.get("error").is_none(), "{armed_danger}");
    assert_eq!(armed_danger["result"].as_object().unwrap().len(), 14);
    assert_eq!(
        call(&h.socket, "guardrails_status", json!({})).unwrap()["result"]["danger_mode"],
        true
    );
    call(&h.socket, "disarm", json!({})).unwrap();

    // Fresh normal arm starts fully protected again.
    h.arm(30, None);
    assert_eq!(
        call(&h.socket, "guardrails_status", json!({})).unwrap()["result"]["danger_mode"],
        false
    );

    // Verify audit trail captured GUARDRAILS_UPDATED and danger_mode=true.
    let audit_lines = fs::read_to_string(&h.audit).unwrap();
    let parsed: Vec<Value> = audit_lines
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();
    assert!(
        parsed
            .iter()
            .any(|v| v["event_type"] == "GUARDRAILS_UPDATED" && v["danger_mode"] == true)
    );
    assert!(
        parsed
            .iter()
            .any(|v| v["event_type"] == "EXEC_ALLOWED" && v["danger_mode"] == true)
    );
}

#[test]
fn cli_guardrails_check_subcommands_log_json_and_tray_flags_work_end_to_end() {
    use common::BIN;
    use std::process::{Command, Stdio};

    // 1. `guardrails check` exits 0 for safe commands and 126 for blocked commands.
    let ok_out = Command::new(BIN)
        .args(["guardrails", "check", "--json", "--", "ls", "-la"])
        .output()
        .unwrap();
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["allowed"], true);

    let blocked_out = Command::new(BIN)
        .args([
            "guardrails",
            "check",
            "--json",
            "--",
            "chmod 777 /etc/shadow",
        ])
        .output()
        .unwrap();
    assert_eq!(blocked_out.status.code(), Some(126));
    let blocked_json: Value = serde_json::from_slice(&blocked_out.stdout).unwrap();
    assert_eq!(blocked_json["allowed"], false);
    assert_eq!(blocked_json["category"], "auth");
    assert_eq!(blocked_json["rule"], "RULE_AUTH_FILE_MUTATION");

    let danger_check = Command::new(BIN)
        .args([
            "guardrails",
            "check",
            "--danger-mode",
            "--json",
            "--",
            "chmod 777 /etc/shadow",
        ])
        .output()
        .unwrap();
    assert_eq!(danger_check.status.code(), Some(0));

    // 2. Non-interactive CLI `arm --danger-mode` without `--accept-risk` fails closed (exit 1).
    let h = Harness::start(true);
    let refused = Command::new(BIN)
        .arg("--socket")
        .arg(&h.socket)
        .args(["arm", "--duration", "30", "--danger-mode"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));

    // With `--accept-risk`, CLI `arm --danger-mode` succeeds (isolate XDG_RUNTIME_DIR so tray check doesn't touch host).
    let accepted = Command::new(BIN)
        .env("XDG_RUNTIME_DIR", &h.dir)
        .env("SUDO_UID", "0")
        .arg("--socket")
        .arg(&h.socket)
        .args(["arm", "--duration", "30", "--danger-mode", "--accept-risk"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        accepted.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );

    // `status --json` strictly keeps 16 keys while `status` plain text displays Guardrails line.
    let status_json_out = Command::new(BIN)
        .arg("--socket")
        .arg(&h.socket)
        .args(["status", "--json"])
        .output()
        .unwrap();
    let status_json: Value = serde_json::from_slice(&status_json_out.stdout).unwrap();
    assert_eq!(status_json.as_object().unwrap().len(), 16);

    let status_txt_out = Command::new(BIN)
        .arg("--socket")
        .arg(&h.socket)
        .arg("status")
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&status_txt_out.stdout).contains("Guardrails: Dangerous Mode"),
        "{}",
        String::from_utf8_lossy(&status_txt_out.stdout)
    );

    // `guardrails disable auth` while already in Dangerous Mode must keep all 13 categories disabled.
    let disable_during_danger = Command::new(BIN)
        .arg("--socket")
        .arg(&h.socket)
        .args(["guardrails", "disable", "auth", "--accept-risk"])
        .output()
        .unwrap();
    assert_eq!(disable_during_danger.status.code(), Some(0));
    let still_danger_out = Command::new(BIN)
        .arg("--socket")
        .arg(&h.socket)
        .args(["guardrails", "status", "--json"])
        .output()
        .unwrap();
    let still_danger: Value = serde_json::from_slice(&still_danger_out.stdout).unwrap();
    assert_eq!(
        still_danger["danger_mode"], true,
        "disabling a category during Dangerous Mode must not re-enable the remaining 12 categories"
    );

    // Invalid category names fail immediately before confirmation.
    let bad_cat = Command::new(BIN)
        .arg("--socket")
        .arg(&h.socket)
        .args(["guardrails", "disable", "not_a_real_category"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(bad_cat.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_cat.stderr).contains("Unknown guardrail category"),
        "{}",
        String::from_utf8_lossy(&bad_cat.stderr)
    );

    for subcmd in ["disable", "enable"] {
        let blank_cat = Command::new(BIN)
            .arg("--socket")
            .arg(&h.socket)
            .args(["guardrails", subcmd, ","])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(blank_cat.status.code(), Some(1), "{subcmd}");
    }

    // `guardrails enable auth` transitions from Dangerous Mode to 12-category partial bypass.
    let enable_auth = Command::new(BIN)
        .arg("--socket")
        .arg(&h.socket)
        .args(["guardrails", "enable", "auth"])
        .output()
        .unwrap();
    assert_eq!(enable_auth.status.code(), Some(0));

    let gr_status = Command::new(BIN)
        .arg("--socket")
        .arg(&h.socket)
        .args(["guardrails", "status", "--json"])
        .output()
        .unwrap();
    let gr_val: Value = serde_json::from_slice(&gr_status.stdout).unwrap();
    assert_eq!(gr_val["danger_mode"], false);
    assert_eq!(gr_val["partial_bypass"], true);
    assert_eq!(gr_val["disabled_categories"].as_array().unwrap().len(), 12);

    // `guardrails reset` restores full protection.
    let reset = Command::new(BIN)
        .arg("--socket")
        .arg(&h.socket)
        .args(["guardrails", "reset"])
        .output()
        .unwrap();
    assert_eq!(reset.status.code(), Some(0));

    // `log --json` emits valid JSONL lines.
    let log_json = Command::new(BIN)
        .arg("--socket")
        .arg(&h.socket)
        .args(["log", "--json", "--limit", "10"])
        .output()
        .unwrap();
    assert_eq!(log_json.status.code(), Some(0));
    let log_lines: Vec<Value> = String::from_utf8_lossy(&log_json.stdout)
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(!log_lines.is_empty());

    // `tray --status --json` and `tray --stop` work cleanly in isolated XDG_RUNTIME_DIR.
    let tray_st = Command::new(BIN)
        .env("XDG_RUNTIME_DIR", &h.dir)
        .args(["tray", "--status", "--json"])
        .output()
        .unwrap();
    assert_eq!(tray_st.status.code(), Some(0));
    let tray_val: Value = serde_json::from_slice(&tray_st.stdout).unwrap();
    assert_eq!(tray_val["running"], false);

    let tray_stop = Command::new(BIN)
        .env("XDG_RUNTIME_DIR", &h.dir)
        .args(["tray", "--stop"])
        .output()
        .unwrap();
    assert_eq!(tray_stop.status.code(), Some(0));
}
