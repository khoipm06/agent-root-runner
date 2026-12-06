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
    assert_ne!(
        rlimit_blocked["result"]["exit_code"], 0,
        "506 MiB offset write must fail under normal 500 MiB RLIMIT_FSIZE: {rlimit_blocked}"
    );
    let _ = fs::remove_file(&big_file);

    // 2. Enabling Dangerous Mode without acknowledge_risk=true is rejected.
    let no_ack = call(
        &h.socket,
        "guardrails",
        json!({"disable_all": true, "acknowledge_risk": false}),
    )
    .unwrap();
    assert_eq!(no_ack["error"]["code"], -32602);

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
