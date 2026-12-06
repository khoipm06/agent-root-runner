mod common;

use common::{BIN, Harness, call};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[test]
fn paired_backtick_command_does_not_crash_daemon() {
    let mut h = Harness::start(true);
    h.arm(30, None);
    let response = call(&h.socket, "exec", json!({"command":"echo `id -u`"})).unwrap();
    assert!(
        response.get("result").is_some(),
        "paired-backtick command failed: {response}"
    );
    assert!(
        h.child.try_wait().unwrap().is_none(),
        "daemon exited after command"
    );
}

#[test]
fn finite_arm_bounds_its_final_quota_command() {
    let h = Harness::start(true);
    h.arm(1, Some(1));
    let start = Instant::now();
    let r = call(
        &h.socket,
        "exec",
        json!({"command":"sleep 5","timeout_seconds":10}),
    )
    .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(r["error"]["code"], -32004, "{r}");
    assert!(
        elapsed >= Duration::from_millis(700),
        "unexpectedly early timeout: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "command exceeded finite ARM deadline: {elapsed:?}"
    );
    assert_eq!(
        call(&h.socket, "status", json!({})).unwrap()["result"]["state"],
        "DISARMED"
    );
}

#[test]
fn native_executor_sanitizes_environment_and_validates_workdir() {
    let h = Harness::start(true);
    h.arm(30, Some(2));
    let invalid_env = call(
        &h.socket,
        "exec",
        json!({"command":"true","env":{"LD_PRELOAD":"/tmp/evil.so"}}),
    )
    .unwrap();
    assert_eq!(invalid_env["error"]["code"], -32602);
    assert!(
        invalid_env["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Prohibited environment")
    );
    let zsh_startup_dir = h.dir.join("zsh-startup");
    fs::create_dir(&zsh_startup_dir).unwrap();
    let zsh_startup_marker = h.dir.join("zsh-startup-marker");
    fs::write(
        zsh_startup_dir.join(".zshenv"),
        format!("touch {}\n", zsh_startup_marker.display()),
    )
    .unwrap();
    for (name, value) in [
        ("ZDOTDIR", zsh_startup_dir.clone()),
        ("ZSHENV", zsh_startup_dir.join(".zshenv")),
    ] {
        let mut environment = serde_json::Map::new();
        environment.insert(name.into(), json!(value.display().to_string()));
        let response = call(
            &h.socket,
            "exec",
            json!({"command":"zsh -c true","env":environment}),
        )
        .unwrap();
        assert_eq!(response["error"]["code"], -32602, "{name}: {response}");
        assert!(
            response["error"]["message"]
                .as_str()
                .unwrap()
                .contains("Prohibited environment")
        );
    }
    assert!(!zsh_startup_marker.exists());
    assert_eq!(
        call(&h.socket, "status", json!({})).unwrap()["result"]["quota_remaining"],
        2
    );

    let invalid_workdir = call(
        &h.socket,
        "exec",
        json!({"command":"true","workdir":"/path/that/does/not/exist"}),
    )
    .unwrap();
    assert_eq!(invalid_workdir["error"]["code"], -32602);
    assert_eq!(
        call(&h.socket, "status", json!({})).unwrap()["result"]["quota_remaining"],
        2
    );

    let command = "printf '%s|%s|%s' \"$PATH\" \"$HOME\" \"$ARR_TEST_VALUE\"; pwd";
    let valid = call(
        &h.socket,
        "exec",
        json!({"command":command,"workdir":h.dir,"env":{"ARR_TEST_VALUE":"controlled"}}),
    )
    .unwrap();
    let output = valid["result"]["stdout"].as_str().unwrap();
    let home = if unsafe { libc::geteuid() } == 0 {
        "/root".to_string()
    } else {
        std::env::var("HOME").unwrap_or_else(|_| "/tmp".into())
    };
    assert!(
        output.starts_with(&format!(
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin|{home}|controlled"
        )),
        "unexpected sanitized output: {output:?}"
    );
    assert!(
        output
            .trim_end()
            .ends_with(h.dir.to_string_lossy().as_ref())
    );
    let timing = call(
        &h.socket,
        "exec",
        json!({"command":"sleep 0.1","timeout_seconds":2}),
    )
    .unwrap();
    assert!(
        timing["result"]["duration_ms"].as_f64().unwrap() >= 50.0,
        "duration_ms was not reported in milliseconds: {}",
        timing["result"]["duration_ms"]
    );
    assert_eq!(
        call(&h.socket, "status", json!({})).unwrap()["result"]["quota_remaining"],
        0
    );
}

#[test]
fn native_client_accepts_capped_large_command_output() {
    let h = Harness::start(true);
    h.arm(30, None);
    let result = call(
        &h.socket,
        "exec",
        json!({"command":"head -c 10485800 /dev/zero | tr '\\000' x","timeout_seconds":10}),
    )
    .unwrap();
    assert!(
        result.get("result").is_some(),
        "large valid response was rejected: {result}"
    );
    assert_eq!(result["result"]["truncated"], true);
    assert!(
        result["result"]["stdout"]
            .as_str()
            .unwrap()
            .contains("stdout truncated at 10MB limit")
    );
}

#[test]
fn manual_disarm_kills_the_active_process_group() {
    let h = Harness::start(true);
    h.arm(60, None);
    let marker = h.dir.join("child.pid");
    let socket = h.socket.clone();
    let command = format!("sleep 30 & echo $! > {}; wait", marker.display());
    let run = thread::spawn(move || {
        call(
            &socket,
            "exec",
            json!({"command":command,"timeout_seconds":40}),
        )
        .unwrap()
    });
    let until = Instant::now() + Duration::from_secs(3);
    while !marker.exists() && Instant::now() < until {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(marker.exists(), "child process never started");
    let child_pid: i32 = fs::read_to_string(&marker).unwrap().trim().parse().unwrap();
    let disarm = call(&h.socket, "disarm", json!({})).unwrap();
    assert_eq!(disarm["result"]["state"], "DISARMED");
    let response = run.join().unwrap();
    assert!(
        response.get("result").is_some(),
        "active command did not return after disarm: {response}"
    );
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let state = fs::read_to_string(format!("/proc/{child_pid}/stat"))
            .ok()
            .and_then(|s| s.split_whitespace().nth(2).map(str::to_string));
        if state.is_none() || state.as_deref() == Some("Z") {
            break;
        }
        assert!(
            Instant::now() < until,
            "child survived process-group disarm: {child_pid}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn manual_disarm_kills_a_setsid_detached_descendant() {
    let h = Harness::start(true);
    h.arm(60, None);
    let marker = h.dir.join("detached.pid");
    let socket = h.socket.clone();
    let command = format!(
        "setsid sh -c 'echo $$ > {}; exec sleep 30' & wait",
        marker.display()
    );
    let run = thread::spawn(move || {
        call(
            &socket,
            "exec",
            json!({"command":command,"timeout_seconds":40}),
        )
        .unwrap()
    });
    let until = Instant::now() + Duration::from_secs(3);
    while !marker.exists() && Instant::now() < until {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(marker.exists(), "setsid descendant never started");
    let child_pid: i32 = fs::read_to_string(&marker).unwrap().trim().parse().unwrap();
    call(&h.socket, "disarm", json!({})).unwrap();
    let response = run.join().unwrap();
    assert!(
        response.get("result").is_some(),
        "command did not stop after disarm: {response}"
    );

    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let state = fs::read_to_string(format!("/proc/{child_pid}/stat"))
            .ok()
            .and_then(|stat| stat.split_whitespace().nth(2).map(str::to_string));
        if state.is_none() || state.as_deref() == Some("Z") {
            break;
        }
        assert!(
            Instant::now() < until,
            "setsid child survived disarm: {child_pid}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn native_mcp_stdout_is_only_json_rpc() {
    let h = Harness::start(true);
    h.arm(30, None);
    let mut child = Command::new(BIN)
        .arg("mcp")
        .arg("--socket")
        .arg(&h.socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut input = child.stdin.take().unwrap();
        writeln!(input,"{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{\"protocolVersion\":\"2025-03-26\"}}}}").unwrap();
        writeln!(
            input,
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}"
        )
        .unwrap();
        writeln!(
            input,
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{{}}}}"
        )
        .unwrap();
        writeln!(input,"{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"run_privileged_command\",\"arguments\":{{\"command\":\"echo from-mcp\"}}}}}}").unwrap();
    }
    let out = child.stdout.take().unwrap();
    let mut reader = BufReader::new(out);
    let mut lines = Vec::new();
    for _ in 0..3 {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        lines.push(serde_json::from_str::<Value>(&line).unwrap());
    }
    let _ = child.wait();
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(
        lines[1]["result"]["tools"][0]["name"],
        "run_privileged_command"
    );
    assert_eq!(lines[2]["result"]["content"][0]["text"], "from-mcp\n");
}

#[test]
fn unprivileged_peer_cannot_arm_production_mode() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let h = Harness::start(false);
    let r = call(&h.socket, "arm", json!({"duration_seconds":5})).unwrap();
    assert_eq!(r["error"]["code"], -32003);
    assert_eq!(r["error"]["data"]["reason"], "PERMISSION_DENIED");

    // Spoofed peer_uid parameter in JSON payload must be ignored
    let r_spoof = call(
        &h.socket,
        "arm",
        json!({"duration_seconds":5, "peer_uid":0}),
    )
    .unwrap();
    assert_eq!(r_spoof["error"]["code"], -32003);
}

#[test]
fn daemon_restart_resets_state_to_disarmed() {
    let dir = std::env::temp_dir().join(format!("arr-restart-test-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("runner.sock");
    let audit = dir.join("audit.log");

    // Start daemon 1 and arm --forever
    let mut c1 = Command::new(BIN);
    c1.arg("daemon")
        .arg("--socket")
        .arg(&socket)
        .arg("--audit-log")
        .arg(&audit)
        .arg("--allow-user-arm")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child1 = c1.spawn().unwrap();

    let until = Instant::now() + Duration::from_secs(8);
    while Instant::now() < until {
        if socket.exists() && call(&socket, "ping", json!({})).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let arm_res = call(&socket, "arm", json!({"forever": true})).unwrap();
    assert!(arm_res.get("error").is_none(), "arm failed: {arm_res}");
    assert_eq!(arm_res["result"]["state"], "ARMED");
    assert_eq!(arm_res["result"]["forever"], true);

    // Terminate daemon 1
    unsafe { libc::kill(child1.id() as i32, libc::SIGTERM) };
    let _ = child1.wait();
    let _ = fs::remove_file(&socket);

    // Start daemon 2 on same socket and audit path
    let mut c2 = Command::new(BIN);
    c2.arg("daemon")
        .arg("--socket")
        .arg(&socket)
        .arg("--audit-log")
        .arg(&audit)
        .arg("--allow-user-arm")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child2 = c2.spawn().unwrap();

    let until2 = Instant::now() + Duration::from_secs(8);
    while Instant::now() < until2 {
        if socket.exists() && call(&socket, "ping", json!({})).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let st = call(&socket, "status", json!({})).unwrap();
    assert_eq!(
        st["result"]["state"], "DISARMED",
        "daemon restart must reset state to DISARMED"
    );
    assert_eq!(st["result"]["is_armed"], false);

    unsafe { libc::kill(child2.id() as i32, libc::SIGTERM) };
    let _ = child2.wait();
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn daemon_survives_abrupt_client_disconnect_without_sigpipe_termination() {
    let mut h = Harness::start(true);
    for _ in 0..8 {
        let mut s = UnixStream::connect(&h.socket).unwrap();
        writeln!(
            s,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"status","params":{}})
        )
        .unwrap();
        drop(s);
    }
    thread::sleep(Duration::from_millis(50));
    assert!(
        h.child.try_wait().unwrap().is_none(),
        "daemon must not exit when a client drops the socket before reading its response"
    );
    let pong = call(&h.socket, "ping", json!({})).unwrap();
    assert_eq!(pong["result"]["status"], "ok");
}
