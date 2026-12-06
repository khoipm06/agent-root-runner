mod common;

use common::{BIN, Harness, call, spawn_daemon_at};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

fn wait_for_pid_marker(marker: &Path, timeout: Duration) -> i32 {
    let until = Instant::now() + timeout;
    while Instant::now() < until {
        if let Ok(txt) = fs::read_to_string(marker)
            && let Ok(pid) = txt.trim().parse::<i32>()
            && pid > 1
        {
            return pid;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!(
        "child process did not publish a valid PID marker at {} within {timeout:?}",
        marker.display()
    );
}

fn assert_pid_exited_within(pid: i32, timeout: Duration, context: &str) {
    let until = Instant::now() + timeout;
    loop {
        let state = fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| {
                s.rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().next())
                    .map(str::to_string)
            });
        if state.is_none() || state.as_deref() == Some("Z") {
            return;
        }
        assert!(Instant::now() < until, "{context}: pid {pid} still alive");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn paired_backtick_command_does_not_crash_daemon() {
    let mut h = Harness::start(true);
    let sock_mode = fs::symlink_metadata(&h.socket)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let expected_mode = if unsafe { libc::geteuid() } == 0 {
        0o660
    } else {
        0o600
    };
    assert_eq!(
        sock_mode, expected_mode,
        "daemon socket permissions must stay owner-only when unprivileged and 0660 under root"
    );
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
fn finite_arm_bounds_its_in_flight_command() {
    let h = Harness::start(true);
    h.arm(1, None);
    let marker = h.dir.join("finite-child.pid");
    let tmp_marker = h.dir.join("finite-child.pid.tmp");
    let command = format!(
        "sleep 30 & pid=$!; printf '%s' \"$pid\" > {} && mv {} {}; wait",
        tmp_marker.display(),
        tmp_marker.display(),
        marker.display()
    );
    let start = Instant::now();
    let r = call(
        &h.socket,
        "exec",
        json!({"command":command,"timeout_seconds":10}),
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
    let child_pid = wait_for_pid_marker(&marker, Duration::from_secs(1));
    assert_pid_exited_within(
        child_pid,
        Duration::from_secs(3),
        "descendant survived finite ARM deadline",
    );
    let audit = fs::read_to_string(&h.audit).unwrap();
    assert!(
        audit.contains("\"event_type\":\"EXEC_TIMEOUT\""),
        "expiry-terminated command must audit EXEC_TIMEOUT consistently: {audit}"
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

    // Also exercise the shipped client's `RpcClient::exchange` reader via `BIN exec`.
    let cli_out = Command::new(BIN)
        .arg("--socket")
        .arg(&h.socket)
        .args([
            "exec",
            "--timeout",
            "10",
            "--",
            "sh",
            "-c",
            "head -c 10485800 /dev/zero | tr '\\000' x",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cli_out.status.code(),
        Some(0),
        "BIN exec failed on large output: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_stdout = String::from_utf8_lossy(&cli_out.stdout);
    assert!(
        cli_stdout.contains("stdout truncated at 10MB limit"),
        "shipped CLI did not receive truncated large stdout"
    );
}

#[test]
fn manual_disarm_kills_the_active_process_group() {
    let h = Harness::start(true);
    h.arm(60, None);
    let marker = h.dir.join("child.pid");
    let tmp_marker = h.dir.join("child.pid.tmp");
    let socket = h.socket.clone();
    let command = format!(
        "sleep 30 & pid=$!; printf '%s' \"$pid\" > {} && mv {} {}; wait",
        tmp_marker.display(),
        tmp_marker.display(),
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
    let child_pid = wait_for_pid_marker(&marker, Duration::from_secs(3));
    let disarm = call(&h.socket, "disarm", json!({})).unwrap();
    assert_eq!(disarm["result"]["state"], "DISARMED");
    let response = run.join().unwrap();
    assert!(
        response.get("result").is_some(),
        "active command did not return after disarm: {response}"
    );
    assert_pid_exited_within(
        child_pid,
        Duration::from_secs(3),
        "child survived process-group disarm",
    );
}

#[test]
fn manual_disarm_kills_a_setsid_detached_descendant() {
    let h = Harness::start(true);
    h.arm(60, None);
    let marker = h.dir.join("detached.pid");
    let tmp_marker = h.dir.join("detached.pid.tmp");
    let socket = h.socket.clone();
    let command = format!(
        "setsid sh -c 'printf \"%s\" \"$$\" > {} && mv {} {}; exec sleep 30' & wait",
        tmp_marker.display(),
        tmp_marker.display(),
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
    let child_pid = wait_for_pid_marker(&marker, Duration::from_secs(3));
    call(&h.socket, "disarm", json!({})).unwrap();
    let response = run.join().unwrap();
    assert!(
        response.get("result").is_some(),
        "command did not stop after disarm: {response}"
    );
    assert_pid_exited_within(
        child_pid,
        Duration::from_secs(3),
        "setsid child survived disarm",
    );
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
    let mut raw_stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut raw_stdout)
        .unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "MCP server exited non-zero: {status}");
    let raw_lines: Vec<&str> = raw_stdout.lines().collect();
    assert_eq!(
        raw_lines.len(),
        3,
        "expected exactly 3 JSON-RPC replies through EOF, got: {raw_stdout:?}"
    );
    let lines: Vec<Value> = raw_lines
        .iter()
        .map(|l| serde_json::from_str::<Value>(l).expect("non-JSON output on MCP stdout"))
        .collect();
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(
        lines[1]["result"]["tools"][0]["name"],
        "run_privileged_command"
    );
    assert_eq!(lines[2]["result"]["content"][0]["text"], "from-mcp\n");
}

#[test]
fn mcp_ping_stays_responsive_and_queued_tool_calls_serialize_cleanly() {
    use std::sync::mpsc;

    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    let h = Harness::start(true);
    h.arm(30, None);
    let mut child = KillOnDrop(
        Command::new(BIN)
            .arg("mcp")
            .arg("--socket")
            .arg(&h.socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut input = child.0.stdin.take().unwrap();
    let stdout = child.0.stdout.take().unwrap();
    let (line_tx, line_rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if line_tx.send(line).is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Queue a slow command, a second command behind it, and a ping; ping must
    // reply immediately without blocking, and the queued command must serialize
    // before its own timeout window starts.
    writeln!(
        input,
        "{{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{{\"name\":\"run_privileged_command\",\"arguments\":{{\"command\":\"sleep 2 && echo slow-done\",\"timeout\":10}}}}}}"
    )
    .unwrap();
    writeln!(
        input,
        "{{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/call\",\"params\":{{\"name\":\"run_privileged_command\",\"arguments\":{{\"command\":\"echo queued-done\",\"timeout\":1}}}}}}"
    )
    .unwrap();
    let ping_sent = Instant::now();
    writeln!(
        input,
        "{{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"ping\"}}"
    )
    .unwrap();
    input.flush().unwrap();

    let first_line = line_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("MCP ping timed out without replying");
    let first: Value = serde_json::from_str(&first_line).unwrap();
    assert_eq!(
        first["id"], 11,
        "ping must reply before slow tool call finishes: {first}"
    );
    assert_eq!(first["result"]["pong"], true);
    assert!(
        ping_sent.elapsed() < Duration::from_secs(1),
        "ping stalled behind slow tool call: {:?}",
        ping_sent.elapsed()
    );

    drop(input);
    let second_line = line_rx
        .recv_timeout(Duration::from_secs(8))
        .expect("slow MCP tool call did not reply in time");
    let second: Value = serde_json::from_str(&second_line).unwrap();
    assert_eq!(second["id"], 10);
    assert_eq!(second["result"]["content"][0]["text"], "slow-done\n");

    let third_line = line_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("queued MCP tool call did not reply in time");
    let third: Value = serde_json::from_str(&third_line).unwrap();
    assert_eq!(third["id"], 12);
    assert_eq!(third["result"]["content"][0]["text"], "queued-done\n");

    let exit_deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        match child.0.try_wait().unwrap() {
            Some(st) => break st,
            None if Instant::now() >= exit_deadline => {
                panic!("MCP server did not exit cleanly after EOF");
            }
            None => thread::sleep(Duration::from_millis(20)),
        }
    };
    assert!(status.success(), "MCP exited non-zero: {status}");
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
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.join("runner.sock");
    let audit = dir.join("audit.log");

    // Start daemon 1 and arm --forever (UID-aware: omits --allow-user-arm under root)
    let mut child1 = spawn_daemon_at(&socket, &audit, true);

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
    let mut child2 = spawn_daemon_at(&socket, &audit, true);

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
