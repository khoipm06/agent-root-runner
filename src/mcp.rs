use serde_json::{Map, Value, json};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use crate::VERSION;
use crate::rpc::{read_limited_line_with, resolve_socket, rpc, rpc_error, rpc_result};

// Cap for MCP stdio request lines; the daemon rejects anything above
// MAX_BUFFER anyway, so forwarding larger lines is pure waste.
const MAX_MCP_LINE: usize = 12 * 1024 * 1024;
const MAX_CONCURRENT_MCP_CALLS: usize = 16;

pub fn shell_join(argv: &[String]) -> String {
    argv.iter()
        .map(|word| shell_quote(word))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn shell_quote(word: &str) -> String {
    let safe = !word.is_empty()
        && word.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'-' | b'_' | b'/' | b':' | b'=' | b'%' | b'+' | b','
                )
        });
    if safe {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

pub fn strip_leading_sudo_argv(args: &[String]) -> &[String] {
    if args.is_empty() || args[0] != "sudo" {
        return args;
    }
    let mut index = 1;
    while let Some(option) = args.get(index).map(String::as_str) {
        match option {
            "--" => {
                index += 1;
                break;
            }
            "-E" | "-H" | "-n" | "-S" | "-b" | "-P" => index += 1,
            opt if opt.starts_with('-') => return &args[..0],
            _ => break,
        }
    }
    &args[index..]
}

pub fn strip_leading_sudo(cmd: &str) -> &str {
    let trimmed = cmd.trim();
    if trimmed == "sudo" {
        return "";
    }
    let Some(mut rest) = trimmed.strip_prefix("sudo") else {
        return trimmed;
    };
    if !rest.starts_with(char::is_whitespace) {
        return trimmed;
    }
    rest = rest.trim_start();
    while !rest.is_empty() {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        match &rest[..end] {
            "--" => {
                rest = rest[end..].trim_start();
                break;
            }
            "-E" | "-H" | "-n" | "-S" | "-b" | "-P" => {
                rest = rest[end..].trim_start();
            }
            opt if opt.starts_with('-') => return "",
            _ => break,
        }
    }
    rest
}

enum McpAction {
    Ignore,
    Immediate(Value),
    ToolCall {
        id: Value,
        params: Map<String, Value>,
    },
}

struct McpJob {
    id: Value,
    params: Map<String, Value>,
    socket: PathBuf,
}

fn write_mcp_response<W: Write>(writer: &Mutex<W>, response: &Value) -> Result<(), String> {
    let mut output = writer
        .lock()
        .map_err(|_| "MCP output writer mutex poisoned".to_string())?;
    serde_json::to_writer(&mut *output, response).map_err(|e| e.to_string())?;
    output.write_all(b"\n").map_err(|e| e.to_string())?;
    output.flush().map_err(|e| e.to_string())
}

fn resolve_mcp_pinned_socket(socket: Option<&Path>) -> Option<PathBuf> {
    let explicit = socket.is_some()
        || std::env::var("AGENT_ROOT_RUNNER_SOCKET").is_ok_and(|p| !p.is_empty())
        || unsafe { libc::geteuid() } == 0;
    explicit.then(|| resolve_socket(socket))
}

pub fn mcp(socket: Option<&Path>) -> Result<i32, String> {
    let pinned_socket = resolve_mcp_pinned_socket(socket);
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let writer = Arc::new(Mutex::new(io::stdout()));
    let (job_tx, job_rx) = mpsc::sync_channel::<McpJob>(MAX_CONCURRENT_MCP_CALLS);
    let worker_out = Arc::clone(&writer);
    // Serialize daemon tool forwarding on one dedicated worker so queued tool
    // calls do not start their RPC read timeout while blocked behind an earlier
    // command's daemon exec_lock, while stdio stays responsive for `ping`.
    let worker = thread::Builder::new()
        .name("arr-mcp-exec".into())
        .spawn(move || {
            while let Ok(job) = job_rx.recv() {
                let response = mcp_call(job.id, &job.params, &job.socket);
                if write_mcp_response(&worker_out, &response).is_err() {
                    break;
                }
            }
        })
        .map_err(|e| format!("Cannot spawn MCP tool worker: {e}"))?;

    let read_result: Result<(), String> = loop {
        let line = match read_limited_line_with(&mut input, MAX_MCP_LINE) {
            Ok(Some(line)) => line,
            Ok(None) => break Ok(()),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let response = rpc_error(
                    Value::Null,
                    -32600,
                    format!("Invalid Request: Line length exceeded limit ({MAX_MCP_LINE} bytes)"),
                    None,
                );
                if let Err(err) = write_mcp_response(&writer, &response) {
                    break Err(err);
                }
                continue;
            }
            Err(e) => break Err(e.to_string()),
        };
        let text = String::from_utf8_lossy(&line);
        match classify_mcp_line(text.trim()) {
            McpAction::Ignore => {}
            McpAction::Immediate(response) => {
                if let Err(err) = write_mcp_response(&writer, &response) {
                    break Err(err);
                }
            }
            McpAction::ToolCall { id, params } => {
                let target_socket = pinned_socket
                    .clone()
                    .unwrap_or_else(|| resolve_socket(None));
                match job_tx.try_send(McpJob {
                    id,
                    params,
                    socket: target_socket,
                }) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full(job)) => {
                        let busy = rpc_error(
                            job.id,
                            -32000,
                            format!(
                                "Too many queued MCP tool calls (limit {MAX_CONCURRENT_MCP_CALLS}); retry shortly"
                            ),
                            Some(json!({"reason":"MCP_BUSY"})),
                        );
                        if let Err(err) = write_mcp_response(&writer, &busy) {
                            break Err(err);
                        }
                    }
                    Err(mpsc::TrySendError::Disconnected(job)) => {
                        let resp = rpc_error(
                            job.id,
                            -32603,
                            "MCP tool worker terminated unexpectedly",
                            None,
                        );
                        if let Err(err) = write_mcp_response(&writer, &resp) {
                            break Err(err);
                        }
                    }
                }
            }
        }
    };
    drop(job_tx);
    let _ = worker.join();
    read_result.map(|()| 0)
}

/// Handle one MCP stdio line, returning the JSON-RPC response to emit, or
/// `None` for blank lines and notifications (which are never answered).
#[cfg(test)]
pub fn mcp_handle_line(line: &str, socket: &Path) -> Option<Value> {
    match classify_mcp_line(line) {
        McpAction::Ignore => None,
        McpAction::Immediate(response) => Some(response),
        McpAction::ToolCall { id, params } => Some(mcp_call(id, &params, socket)),
    }
}

fn classify_mcp_line(line: &str) -> McpAction {
    if line.is_empty() {
        return McpAction::Ignore;
    }
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return McpAction::Immediate(rpc_error(Value::Null, -32700, "Parse error", None)),
    };
    let notification = req.get("id").is_none();
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = req["method"].as_str() else {
        if !notification {
            return McpAction::Immediate(rpc_error(
                id,
                -32600,
                "Invalid Request: missing method",
                None,
            ));
        }
        return McpAction::Ignore;
    };
    if method.starts_with("notifications/") {
        return McpAction::Ignore;
    }
    let params = match req.get("params") {
        None | Some(Value::Null) => Map::new(),
        Some(value) => match value.as_object() {
            Some(params) => params.clone(),
            None => {
                if !notification {
                    return McpAction::Immediate(rpc_error(
                        id,
                        -32602,
                        "Invalid params: expected an object",
                        None,
                    ));
                }
                return McpAction::Ignore;
            }
        },
    };
    if notification {
        return McpAction::Ignore;
    }
    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            let protocol = if ["2024-11-05", "2025-03-26", "2025-06-18"].contains(&requested) {
                requested
            } else {
                "2024-11-05"
            };
            McpAction::Immediate(rpc_result(
                id,
                json!({"protocolVersion":protocol,"capabilities":{"tools":{}},"serverInfo":{"name":"agent-root-runner","version":VERSION}}),
            ))
        }
        "tools/list" => McpAction::Immediate(rpc_result(id, tools_schema())),
        "ping" => McpAction::Immediate(rpc_result(id, json!({"pong":true}))),
        "tools/call" => McpAction::ToolCall { id, params },
        _ => McpAction::Immediate(rpc_error(
            id,
            -32601,
            format!("Method not found: {method}"),
            None,
        )),
    }
}

pub fn tools_schema() -> Value {
    json!({
        "tools": [
            {
                "name": "run_privileged_command",
                "description": "Execute a shell command with root/superuser privileges via the agent-root-runner daemon. ALWAYS use this tool instead of running 'sudo' in bash or shell execution tools. Trigger this tool whenever a task requires root, administrative privileges, package installation (apt, dnf, pacman), service management (systemctl), filesystem operations (mount, umount), or privileged diagnostics (dmesg, journalctl, smartctl). The daemon must be armed by the operator. Pass the command directly without prefixing 'sudo'.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "command": {
                            "type": "string",
                            "description": "Shell command to execute with root privileges (e.g. 'dnf install -y nginx', 'systemctl restart nginx', 'smartctl -a /dev/nvme0n1'). Do not prefix with 'sudo'."
                        },
                        "timeout": {
                            "type": "integer",
                            "description": "Command timeout in seconds (default: 60; clamped to 3600 unless Dangerous Mode is active, up to 86400)",
                            "default": 60,
                            "minimum": 1,
                            "maximum": 86400
                        },
                        "workdir": {
                            "type": "string",
                            "description": "Working directory (default: /)",
                            "default": "/"
                        },
                        "env": {
                            "type": "object",
                            "description": "Additional environment variables",
                            "additionalProperties": {
                                "type": "string"
                            }
                        }
                    },
                    "required": ["command"]
                }
            }
        ]
    })
}

fn mcp_call(id: Value, params: &Map<String, Value>, socket: &Path) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    if name != "run_privileged_command" {
        return rpc_error(id, -32601, format!("Unknown tool: {name}"), None);
    }
    let args = params.get("arguments").and_then(Value::as_object);
    let Some(args) = args else {
        return rpc_error(
            id,
            -32602,
            "Invalid params: 'arguments' must be an object",
            None,
        );
    };
    let Some(raw_command) = args
        .get("command")
        .and_then(Value::as_str)
        .filter(|x| !x.is_empty())
    else {
        return rpc_error(
            id,
            -32602,
            "Missing or invalid required argument: command",
            None,
        );
    };
    let command = strip_leading_sudo(raw_command);
    if command.is_empty() {
        return rpc_error(
            id,
            -32602,
            "Missing or invalid required argument: command",
            None,
        );
    }
    let timeout = match args.get("timeout") {
        None => 60,
        Some(value) => match value.as_u64() {
            Some(value) if value > 0 => value,
            _ => {
                return rpc_error(
                    id,
                    -32602,
                    "Invalid argument: 'timeout' must be a positive integer",
                    None,
                );
            }
        },
    };
    let workdir = match args.get("workdir") {
        None => "/",
        Some(Value::String(value)) => value.as_str(),
        _ => {
            return rpc_error(
                id,
                -32602,
                "Invalid argument: 'workdir' must be a string",
                None,
            );
        }
    };
    let env = args.get("env").cloned().unwrap_or_else(|| json!({}));
    let mut call = Map::new();
    call.insert("command".into(), json!(command));
    call.insert("timeout_seconds".into(), json!(timeout));
    call.insert("workdir".into(), json!(workdir));
    call.insert("env".into(), env);
    let response = match rpc(
        socket,
        "exec",
        call,
        Duration::from_secs(timeout.min(86_400) + 10),
    ) {
        Ok(v) => v,
        Err(e) => {
            return rpc_error(
                id,
                -32000,
                format!("Daemon connection failed: {e}"),
                Some(json!({"reason":"DAEMON_ERROR"})),
            );
        }
    };
    if let Some(err) = response.get("error") {
        let code = err["code"].as_i64().unwrap_or(-32603);
        let reason = err["data"]["reason"].as_str().unwrap_or("");
        if (-32004..=-32001).contains(&code) {
            let text = err["message"].as_str().unwrap_or(reason);
            return rpc_result(
                id,
                json!({"content":[{"type":"text","text":text}],"isError":true,"_meta":{"daemon_code":code,"reason":reason,"stderr":err["data"]["stderr"]}}),
            );
        }
        return rpc_error(
            id,
            code,
            err["message"].as_str().unwrap_or("Daemon error"),
            Some(json!({"reason":reason})),
        );
    }
    let result = &response["result"];
    let stdout = result["stdout"].as_str().unwrap_or("");
    let stderr = result["stderr"].as_str().unwrap_or("");
    let code = result["exit_code"].as_i64().unwrap_or(0);
    let text = if code != 0 {
        if !stdout.is_empty() {
            format!("{stdout}\n{stderr}").trim().to_string()
        } else {
            stderr.into()
        }
    } else {
        stdout.into()
    };
    rpc_result(
        id,
        json!({"content":[{"type":"text","text":text}],"isError":code!=0,"_meta":{"exit_code":code,"stderr":stderr,"duration_ms":result["duration_ms"]}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn exec_cli_argv_is_shell_quoted_word_by_word() {
        assert_eq!(
            shell_join(&["printf".to_string(), "%s".to_string(), "a;b".to_string()]),
            "printf %s 'a;b'"
        );
        assert_eq!(
            shell_join(&["echo".to_string(), "it's".to_string(), "a b|c".to_string()]),
            "echo 'it'\\''s' 'a b|c'"
        );
        assert_eq!(shell_join(&[]), "");
        assert_eq!(shell_join(&["".to_string()]), "''");
        assert_eq!(
            shell_join(&[
                "systemctl".to_string(),
                "restart".to_string(),
                "nginx.service".to_string()
            ]),
            "systemctl restart nginx.service"
        );
        assert_eq!(
            shell_join(&["FOO=bar".to_string(), "cmd".to_string()]),
            "FOO=bar cmd"
        );
    }

    #[test]
    fn quoted_argv_does_not_execute_a_second_command() {
        let joined = shell_join(&["printf".to_string(), "%s".to_string(), "a;b".to_string()]);
        let output = Command::new("bash")
            .arg("-c")
            .arg(&joined)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "argv data must not run as a second command: {joined}"
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout), "a;b");
        assert!(String::from_utf8_lossy(&output.stderr).trim().is_empty());
    }

    #[test]
    fn mcp_stdin_survives_bad_utf8_and_oversized_lines() {
        let mut data = Vec::new();
        data.extend_from_slice(b"\xff\xfe not utf8, not json\n");
        data.extend_from_slice(&[b'a'; 200]);
        data.extend_from_slice(b"\n");
        data.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
        let mut reader = io::Cursor::new(data);
        let socket = Path::new("/nonexistent/runner.sock");

        let line = read_limited_line_with(&mut reader, 128).unwrap().unwrap();
        let text = String::from_utf8_lossy(&line);
        let response = mcp_handle_line(text.trim(), socket).unwrap();
        assert_eq!(response["error"]["code"], -32700);

        let error = read_limited_line_with(&mut reader, 128).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        let line = read_limited_line_with(&mut reader, 128).unwrap().unwrap();
        let text = String::from_utf8_lossy(&line);
        let response = mcp_handle_line(text.trim(), socket).unwrap();
        assert_eq!(response["result"]["pong"], true);

        let mut chunk_data = Vec::new();
        chunk_data.extend_from_slice(&[b'a'; 200]);
        chunk_data.extend_from_slice(b"\n");
        chunk_data.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
        let mut chunked = io::BufReader::with_capacity(16, io::Cursor::new(chunk_data));
        let error = read_limited_line_with(&mut chunked, 128).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let line = read_limited_line_with(&mut chunked, 128).unwrap().unwrap();
        let text = String::from_utf8_lossy(&line);
        let response = mcp_handle_line(text.trim(), socket).unwrap();
        assert_eq!(response["result"]["pong"], true);
    }

    #[test]
    fn strip_leading_sudo_removes_prefix_correctly() {
        assert_eq!(
            strip_leading_sudo("sudo dnf install -y nginx"),
            "dnf install -y nginx"
        );
        assert_eq!(
            strip_leading_sudo("sudo -E systemctl restart foo"),
            "systemctl restart foo"
        );
        assert_eq!(
            strip_leading_sudo("sudo -- smartctl -a /dev/sda"),
            "smartctl -a /dev/sda"
        );
        assert_eq!(strip_leading_sudo("  sudo apt update  "), "apt update");
        assert_eq!(
            strip_leading_sudo("systemctl restart nginx"),
            "systemctl restart nginx"
        );
        assert_eq!(strip_leading_sudo("sudo"), "");
        assert_eq!(
            strip_leading_sudo("sudo -n systemctl restart foo"),
            "systemctl restart foo"
        );
        assert_eq!(strip_leading_sudo("sudo -u root id"), "");
        assert_eq!(strip_leading_sudo("sudo   -E   id"), "id");
        assert_eq!(strip_leading_sudo("sudo   --   id"), "id");
        assert_eq!(
            strip_leading_sudo("sudo\t-n\tsystemctl status"),
            "systemctl status"
        );
        assert_eq!(strip_leading_sudo("sudo  \u{3000}-E id"), "id");
        assert_eq!(
            strip_leading_sudo("sudoers_check --verify"),
            "sudoers_check --verify"
        );
        assert_eq!(strip_leading_sudo(""), "");

        let argv1 = vec!["sudo".into(), "systemctl".into(), "restart".into()];
        assert_eq!(strip_leading_sudo_argv(&argv1), &["systemctl", "restart"]);

        let argv2 = vec!["sudo".into(), "-E".into(), "dnf".into(), "upgrade".into()];
        assert_eq!(strip_leading_sudo_argv(&argv2), &["dnf", "upgrade"]);

        let argv3 = vec!["ls".into(), "-la".into()];
        assert_eq!(strip_leading_sudo_argv(&argv3), &["ls", "-la"]);
        let argv4 = vec![
            "sudo".into(),
            "-n".into(),
            "systemctl".into(),
            "restart".into(),
        ];
        assert_eq!(strip_leading_sudo_argv(&argv4), &["systemctl", "restart"]);
        let argv5 = vec!["sudo".into(), "-u".into(), "root".into(), "id".into()];
        assert!(strip_leading_sudo_argv(&argv5).is_empty());
        assert_eq!(
            tools_schema()["tools"][0]["inputSchema"]["properties"]["timeout"]["maximum"],
            86400
        );
    }
}
