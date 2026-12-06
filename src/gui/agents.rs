use eframe::egui::{self, Align, Layout, RichText};
use serde_json::Value;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::StatusNotice;
use super::theme::{
    INK_MUTED, INK_PRIMARY, INK_SECONDARY, STATUS_DANGER, STATUS_OK, TYPE_META,
    compact_primary_button, compact_secondary_button, section_frame, section_heading,
    status_dot_label,
};
use crate::installer::{BIN_PATH, resolve_executable_path};

#[derive(Clone, Copy, Debug)]
pub struct AgentSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub scope_flags: &'static [&'static str],
    pub uses_double_dash: bool,
}

pub const KNOWN_AGENTS: &[AgentSpec] = &[
    AgentSpec {
        id: "agy",
        display_name: "Antigravity CLI",
        scope_flags: &[],
        uses_double_dash: false,
    },
    AgentSpec {
        id: "claude",
        display_name: "Claude Code CLI",
        scope_flags: &["--scope", "user"],
        uses_double_dash: true,
    },
    AgentSpec {
        id: "codex",
        display_name: "Codex CLI",
        scope_flags: &[],
        uses_double_dash: true,
    },
    AgentSpec {
        id: "opencode",
        display_name: "OpenCode CLI",
        scope_flags: &["--global"],
        uses_double_dash: true,
    },
];

#[derive(Clone, Debug)]
pub struct DetectedAgent {
    pub spec: AgentSpec,
    pub binary_path: Option<PathBuf>,
    pub cli_command: String,
    pub args: Vec<String>,
}

#[derive(Default)]
pub struct AgentsHubState {
    pub detected: Vec<DetectedAgent>,
    pub initialized: bool,
    pub feedback: Arc<Mutex<Option<StatusNotice>>>,
    pub busy: Arc<Mutex<bool>>,
}

const USER_TOOL_SUBDIRS: &[&str] = &[
    ".local/bin",
    ".local/share/mise/shims",
    ".opencode/bin",
    ".bun/bin",
    ".cargo/bin",
    ".volta/bin",
    ".asdf/shims",
    ".fnm/aliases/default/bin",
];

pub fn candidate_search_dirs(home: Option<&Path>, path_env: Option<&str>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(raw_path) = path_env {
        for entry in std::env::split_paths(raw_path) {
            if !entry.as_os_str().is_empty() && !dirs.contains(&entry) {
                dirs.push(entry);
            }
        }
    }
    if let Some(h) = home {
        for rel in USER_TOOL_SUBDIRS {
            let p = h.join(rel);
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    dirs
}

pub fn build_augmented_tool_path(
    home: Option<&Path>,
    path_env: Option<&str>,
    bin_path: Option<&Path>,
) -> OsString {
    let mut dirs = Vec::new();
    if let Some(parent) = bin_path.and_then(Path::parent)
        && !parent.as_os_str().is_empty()
    {
        dirs.push(parent.to_path_buf());
    }
    for dir in candidate_search_dirs(home, path_env) {
        if dir.is_dir() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    if let Some(h) = home {
        let nvm_versions = h.join(".nvm/versions/node");
        if let Ok(entries) = std::fs::read_dir(nvm_versions) {
            let mut node_bins: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path().join("bin"))
                .filter(|p| p.is_dir())
                .collect();
            node_bins.sort();
            if let Some(latest) = node_bins.pop()
                && !dirs.contains(&latest)
            {
                dirs.push(latest);
            }
        }
    }
    std::env::join_paths(dirs).unwrap_or_else(|_| OsString::from("/usr/local/bin:/usr/bin:/bin"))
}

pub fn find_executable_in_dirs(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        let candidate = dir.join(name);
        if let Ok(meta) = std::fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(candidate);
        }
    }
    None
}

pub fn agent_registration_args(spec: AgentSpec, socket: &Path) -> Vec<String> {
    let mut args = vec!["mcp".into(), "add".into()];
    for flag in spec.scope_flags {
        args.push((*flag).into());
    }
    args.push("agent-root-runner".into());
    if spec.uses_double_dash {
        args.push("--".into());
    }
    args.push(BIN_PATH.into());
    if socket != Path::new(crate::rpc::DEFAULT_SOCKET) {
        args.push("--socket".into());
        args.push(socket.to_string_lossy().into_owned());
    }
    args.push("mcp".into());
    args
}

pub fn mcp_json_config_snippet(socket: &Path) -> String {
    let mut mcp_args: Vec<String> = Vec::new();
    if socket != Path::new(crate::rpc::DEFAULT_SOCKET) {
        mcp_args.push("--socket".into());
        mcp_args.push(socket.to_string_lossy().into_owned());
    }
    mcp_args.push("mcp".into());
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "agent-root-runner": {
                "command": BIN_PATH,
                "args": mcp_args
            }
        }
    }))
    .unwrap_or_default()
}

pub fn scan_installed_agents(socket: &Path) -> Vec<DetectedAgent> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let path_env = std::env::var("PATH").ok();
    let dirs = candidate_search_dirs(home.as_deref(), path_env.as_deref());

    KNOWN_AGENTS
        .iter()
        .map(|&spec| {
            let binary_path = find_executable_in_dirs(spec.id, &dirs);
            let args = agent_registration_args(spec, socket);
            let cli_command = format!("{} {}", spec.id, args.join(" "));
            DetectedAgent {
                spec,
                binary_path,
                cli_command,
                args,
            }
        })
        .collect()
}

const MCP_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

fn kill_child_group(child: &mut std::process::Child) {
    let pgid = child.id() as libc::pid_t;
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub fn verify_mcp_handshake_with_exe(exe: &Path, socket: &Path) -> Result<String, String> {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    use std::sync::mpsc;

    let mut cmd = Command::new(exe);
    if socket != Path::new(crate::rpc::DEFAULT_SOCKET) {
        cmd.arg("--socket").arg(socket);
    }
    cmd.arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn '{}' mcp: {e}", exe.display()))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Failed to open MCP stdin pipe".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to open MCP stdout pipe".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "Failed to open MCP stderr pipe".to_string())?;

    let (line_tx, line_rx) = mpsc::channel::<Result<String, String>>();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut buf = String::new();
            match reader.read_line(&mut buf) {
                Ok(0) => break,
                Ok(_) => {
                    if line_tx.send(Ok(buf)).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = line_tx.send(Err(e.to_string()));
                    break;
                }
            }
        }
    });

    let (err_tx, err_rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut pipe = stderr;
        let _ = pipe.read_to_end(&mut buf);
        let _ = err_tx.send(buf);
    });

    let deadline = Instant::now() + MCP_PROBE_TIMEOUT;
    let init_req = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"arr-gui-probe","version":"1.0"}}}"#,
        "\n"
    );
    if let Err(e) = stdin
        .write_all(init_req.as_bytes())
        .and_then(|()| stdin.flush())
    {
        kill_child_group(&mut child);
        return Err(format!("Failed writing MCP initialize request: {e}"));
    }

    let init_line = match recv_non_empty_line(&line_rx, deadline) {
        Ok(line) => line,
        Err(msg) => {
            kill_child_group(&mut child);
            return Err(msg);
        }
    };
    let init_val: Value = match serde_json::from_str(&init_line) {
        Ok(v) => v,
        Err(e) => {
            kill_child_group(&mut child);
            return Err(format!("Invalid JSON on MCP initialize response: {e}"));
        }
    };
    let protocol_ok = init_val["result"]["protocolVersion"]
        .as_str()
        .is_some_and(|v| ["2024-11-05", "2025-03-26", "2025-06-18"].contains(&v));
    let server_name_ok =
        init_val["result"]["serverInfo"]["name"].as_str() == Some("agent-root-runner");
    let server_ver = init_val["result"]["serverInfo"]["version"]
        .as_str()
        .map(str::to_string);
    if init_val["id"].as_i64() != Some(1) || !protocol_ok || !server_name_ok || server_ver.is_none()
    {
        kill_child_group(&mut child);
        return Err("MCP initialize response missing valid protocolVersion or serverInfo.".into());
    }

    let followup = concat!(
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        "\n"
    );
    if let Err(e) = stdin
        .write_all(followup.as_bytes())
        .and_then(|()| stdin.flush())
    {
        kill_child_group(&mut child);
        return Err(format!("Failed writing MCP tools/list request: {e}"));
    }
    drop(stdin);

    let tools_line = match recv_non_empty_line(&line_rx, deadline) {
        Ok(line) => line,
        Err(msg) => {
            kill_child_group(&mut child);
            return Err(msg);
        }
    };
    let tools_val: Value = match serde_json::from_str(&tools_line) {
        Ok(v) => v,
        Err(e) => {
            kill_child_group(&mut child);
            return Err(format!("Invalid JSON on MCP tools/list response: {e}"));
        }
    };
    let found_tool = tools_val["id"].as_i64() == Some(2)
        && tools_val["result"]["tools"]
            .as_array()
            .is_some_and(|tools| {
                tools
                    .iter()
                    .any(|t| t["name"].as_str() == Some("run_privileged_command"))
            });

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() >= deadline => {
                kill_child_group(&mut child);
                return Err("MCP handshake timed out waiting for process exit.".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(e) => {
                kill_child_group(&mut child);
                return Err(format!("Failed waiting for MCP server: {e}"));
            }
        }
    };

    if !status.success() {
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(250));
        let stderr_bytes = err_rx.recv_timeout(rem).unwrap_or_default();
        let stderr_txt = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        return Err(format!("MCP server exited non-zero: {stderr_txt}"));
    }

    match (server_ver, found_tool) {
        (Some(ver), true) => Ok(format!(
            "MCP handshake verified: agent-root-runner v{ver}, tool 'run_privileged_command' ready."
        )),
        _ => Err(
            "MCP stdio responses did not include expected initialize or tools/list payload.".into(),
        ),
    }
}

fn recv_non_empty_line(
    rx: &std::sync::mpsc::Receiver<Result<String, String>>,
    deadline: Instant,
) -> Result<String, String> {
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("MCP handshake timed out waiting for server response.".into());
        }
        match rx.recv_timeout(rem) {
            Ok(Ok(line)) => {
                if !line.trim().is_empty() {
                    return Ok(line);
                }
            }
            Ok(Err(e)) => return Err(format!("Failed reading MCP stdout: {e}")),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return Err("MCP handshake timed out waiting for server response.".into());
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("MCP server closed stdout before completing handshake.".into());
            }
        }
    }
}

pub fn render_agents_hub_card(ui: &mut egui::Ui, state: &mut AgentsHubState, socket: &Path) {
    if !state.initialized {
        state.initialized = true;
        state.detected = scan_installed_agents(socket);
    }

    let is_busy = state.busy.lock().map(|b| *b).unwrap_or(false);
    let now = Instant::now();
    let fb_msg = state
        .feedback
        .lock()
        .ok()
        .and_then(|mut g| match g.as_ref() {
            Some(notice) => match notice.remaining(now) {
                Some(rem) => Some((notice.text.clone(), notice.is_err, rem)),
                None => {
                    *g = None;
                    None
                }
            },
            None => None,
        });

    section_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_heading(ui, "AI Agent & MCP Hub", None);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if compact_secondary_button(ui, "Copy mcpServers JSON", true) {
                    ui.ctx().copy_text(mcp_json_config_snippet(socket));
                    if let Ok(mut f) = state.feedback.lock() {
                        *f = Some(StatusNotice::new(
                            "Copied mcpServers JSON snippet to clipboard.",
                            false,
                        ));
                    }
                }
                if compact_secondary_button(ui, "Verify MCP Handshake", !is_busy) {
                    let busy = Arc::clone(&state.busy);
                    let fb = Arc::clone(&state.feedback);
                    let sock = socket.to_path_buf();
                    let ctx = ui.ctx().clone();
                    if let Ok(mut b) = busy.lock() {
                        *b = true;
                    }
                    std::thread::spawn(move || {
                        let exe = if Path::new(BIN_PATH).is_file() {
                            PathBuf::from(BIN_PATH)
                        } else {
                            resolve_executable_path()
                        };
                        let res = verify_mcp_handshake_with_exe(&exe, &sock);
                        if let Ok(mut b) = busy.lock() {
                            *b = false;
                        }
                        if let Ok(mut f) = fb.lock() {
                            *f = Some(match res {
                                Ok(m) => StatusNotice::new(m, false),
                                Err(e) => StatusNotice::new(e, true),
                            });
                        }
                        ctx.request_repaint();
                    });
                }
                if compact_secondary_button(ui, "Rescan", !is_busy) {
                    state.detected = scan_installed_agents(socket);
                }
            });
        });

        ui.label(
            RichText::new(format!(
                "Scans PATH and user tool directories (~/.local/bin, mise, bun, cargo, opencode) and registers '{BIN_PATH} mcp'."
            ))
            .size(TYPE_META)
            .color(INK_SECONDARY),
        );

        if let Some((msg, is_err, rem)) = fb_msg {
            ui.ctx().request_repaint_after(rem);
            ui.add_space(6.0);
            ui.label(
                RichText::new(msg)
                    .size(TYPE_META)
                    .color(if is_err { STATUS_DANGER } else { INK_PRIMARY }),
            );
        }

        ui.add_space(10.0);
        for (idx, agent) in state.detected.iter().enumerate() {
            if idx > 0 {
                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);
            }
            ui.horizontal_wrapped(|ui| {
                if let Some(path) = &agent.binary_path {
                    status_dot_label(ui, STATUS_OK, agent.spec.display_name, INK_PRIMARY);
                    ui.label(
                        RichText::new(path.display().to_string())
                            .monospace()
                            .size(TYPE_META)
                            .color(INK_MUTED),
                    );
                } else {
                    status_dot_label(ui, INK_MUTED, agent.spec.display_name, INK_SECONDARY);
                    ui.label(RichText::new("not installed").size(TYPE_META).color(INK_MUTED));
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if compact_secondary_button(ui, "Copy CLI", true) {
                        ui.ctx().copy_text(agent.cli_command.clone());
                        if let Ok(mut f) = state.feedback.lock() {
                            *f = Some(StatusNotice::new(
                                format!("Copied {} registration command.", agent.spec.display_name),
                                false,
                            ));
                        }
                    }
                    if let Some(bin) = &agent.binary_path
                        && ui
                            .add_enabled(!is_busy, compact_primary_button("Register MCP"))
                            .clicked()
                    {
                        spawn_agent_register(
                            bin.clone(),
                            agent.spec.display_name,
                            agent.args.clone(),
                            Arc::clone(&state.busy),
                            Arc::clone(&state.feedback),
                            ui.ctx().clone(),
                        );
                    }
                });
            });
            ui.label(
                RichText::new(&agent.cli_command)
                    .monospace()
                    .size(TYPE_META)
                    .color(INK_MUTED),
            );
        }
    });
}

fn spawn_agent_register(
    bin: PathBuf,
    display_name: &'static str,
    args: Vec<String>,
    busy: Arc<Mutex<bool>>,
    feedback: Arc<Mutex<Option<StatusNotice>>>,
    ctx: egui::Context,
) {
    if let Ok(mut b) = busy.lock() {
        *b = true;
    }
    std::thread::spawn(move || {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let path_env = std::env::var("PATH").ok();
        let augmented_path =
            build_augmented_tool_path(home.as_deref(), path_env.as_deref(), Some(&bin));

        use std::os::unix::process::CommandExt;
        use std::sync::mpsc;

        let mut cmd = Command::new(&bin);
        cmd.args(&args)
            .env("PATH", augmented_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let outcome: Result<String, String> = match cmd.spawn() {
            Ok(mut child) => {
                let out_rx = child.stdout.take().map(|mut p| {
                    let (tx, rx) = mpsc::channel();
                    std::thread::spawn(move || {
                        let mut b = Vec::new();
                        let _ = p.read_to_end(&mut b);
                        let _ = tx.send(b);
                    });
                    rx
                });
                let err_rx = child.stderr.take().map(|mut p| {
                    let (tx, rx) = mpsc::channel();
                    std::thread::spawn(move || {
                        let mut b = Vec::new();
                        let _ = p.read_to_end(&mut b);
                        let _ = tx.send(b);
                    });
                    rx
                });
                let deadline = Instant::now() + Duration::from_secs(15);
                let mut timed_out = false;
                let status = loop {
                    match child.try_wait() {
                        Ok(Some(st)) => break Ok(st),
                        Ok(None) if Instant::now() >= deadline => {
                            timed_out = true;
                            kill_child_group(&mut child);
                            break Err(format!("{display_name} registration timed out after 15s."));
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                        Err(e) => {
                            kill_child_group(&mut child);
                            break Err(format!("Failed waiting for {}: {e}", bin.display()));
                        }
                    }
                };
                if !timed_out {
                    // Clean up any leftover descendants in the registration process group
                    // so they cannot hold stdout/stderr pipes open past completion.
                    let pgid = child.id() as libc::pid_t;
                    if pgid > 0 {
                        unsafe {
                            libc::kill(-pgid, libc::SIGKILL);
                        }
                    }
                }
                let drain_deadline = if timed_out {
                    Instant::now() + Duration::from_millis(150)
                } else {
                    deadline.min(Instant::now() + Duration::from_secs(1))
                };
                let recv_bounded = |rx: Option<mpsc::Receiver<Vec<u8>>>| {
                    rx.and_then(|r| {
                        let rem = drain_deadline.saturating_duration_since(Instant::now());
                        r.recv_timeout(rem).ok()
                    })
                    .unwrap_or_default()
                };
                let stdout = recv_bounded(out_rx);
                let stderr = recv_bounded(err_rx);
                if timed_out {
                    Err(format!("{display_name} registration timed out after 15s."))
                } else {
                    match status {
                        Ok(st) if st.success() => Ok(format!(
                            "Registered agent-root-runner MCP with {display_name}."
                        )),
                        Ok(_) => {
                            let err_txt = String::from_utf8_lossy(&stderr).trim().to_string();
                            let out_txt = String::from_utf8_lossy(&stdout).trim().to_string();
                            let detail = if !err_txt.is_empty() {
                                err_txt
                            } else {
                                out_txt
                            };
                            let single = detail.split_whitespace().collect::<Vec<_>>().join(" ");
                            Err(format!(
                                "{display_name} registration returned non-zero: {single}"
                            ))
                        }
                        Err(e) => Err(e),
                    }
                }
            }
            Err(e) => Err(format!("Failed to run {}: {e}", bin.display())),
        };

        if let Ok(mut b) = busy.lock() {
            *b = false;
        }
        if let Ok(mut fb) = feedback.lock() {
            *fb = Some(match outcome {
                Ok(msg) => StatusNotice::new(msg, false),
                Err(err) => StatusNotice::new(err, true),
            });
        }
        ctx.request_repaint();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_scanner_checks_path_and_user_tool_directories() {
        let dir = std::env::temp_dir().join(format!("arr-agent-scan-{}", uuid::Uuid::new_v4()));
        let opencode_dir = dir.join(".opencode/bin");
        std::fs::create_dir_all(&opencode_dir).unwrap();
        let fake_bin = opencode_dir.join("opencode");
        std::fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let search = candidate_search_dirs(Some(&dir), Some("/nonexistent/bin"));
        assert_eq!(find_executable_in_dirs("opencode", &search), Some(fake_bin));
        assert_eq!(find_executable_in_dirs("missing-cli", &search), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_handshake_verifier_validates_initialize_and_tools_list_stdio_stream() {
        let dir = std::env::temp_dir().join(format!("arr-mcp-probe-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("mock-arr-mcp.sh");
        // Strictly verify request order: initialize -> notifications/initialized -> tools/list.
        std::fs::write(
            &script,
            concat!(
                "#!/bin/sh\n",
                "read -r line1 || exit 1\n",
                "case \"$line1\" in *'\"method\":\"initialize\"'*) ;; *) exit 2 ;; esac\n",
                r#"printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"agent-root-runner","version":"1.2.1"}}}'"#,
                "\n",
                "read -r line2 || exit 3\n",
                "case \"$line2\" in *'\"method\":\"notifications/initialized\"'*) ;; *) exit 4 ;; esac\n",
                "read -r line3 || exit 5\n",
                "case \"$line3\" in *'\"method\":\"tools/list\"'*) ;; *) exit 6 ;; esac\n",
                r#"printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"run_privileged_command"}]}}'"#,
                "\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let msg = verify_mcp_handshake_with_exe(&script, Path::new("/tmp/unused.sock")).unwrap();
        assert!(msg.contains("v1.2.1"));
        assert!(msg.contains("run_privileged_command"));

        // Missing protocolVersion must be rejected before tools/list is sent.
        let bad = dir.join("mock-arr-mcp-bad.sh");
        std::fs::write(
            &bad,
            concat!(
                "#!/bin/sh\n",
                "read -r _line1 || exit 1\n",
                r#"printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"agent-root-runner","version":"1.2.1"}}}'"#,
                "\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(verify_mcp_handshake_with_exe(&bad, Path::new("/tmp/unused.sock")).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registration_args_target_user_global_configs_and_include_custom_socket() {
        let default_sock = Path::new(crate::rpc::DEFAULT_SOCKET);
        let custom_sock = Path::new("/tmp/custom-arr.sock");
        let opencode = KNOWN_AGENTS.iter().find(|a| a.id == "opencode").unwrap();
        assert_eq!(
            agent_registration_args(*opencode, default_sock),
            vec![
                "mcp",
                "add",
                "--global",
                "agent-root-runner",
                "--",
                BIN_PATH,
                "mcp"
            ]
        );
        assert_eq!(
            agent_registration_args(*opencode, custom_sock),
            vec![
                "mcp",
                "add",
                "--global",
                "agent-root-runner",
                "--",
                BIN_PATH,
                "--socket",
                "/tmp/custom-arr.sock",
                "mcp"
            ]
        );
        let claude = KNOWN_AGENTS.iter().find(|a| a.id == "claude").unwrap();
        assert_eq!(
            agent_registration_args(*claude, default_sock),
            vec![
                "mcp",
                "add",
                "--scope",
                "user",
                "agent-root-runner",
                "--",
                BIN_PATH,
                "mcp"
            ]
        );
        let default_json: Value =
            serde_json::from_str(&mcp_json_config_snippet(default_sock)).unwrap();
        assert_eq!(
            default_json["mcpServers"]["agent-root-runner"]["args"],
            serde_json::json!(["mcp"])
        );
        let custom_json: Value =
            serde_json::from_str(&mcp_json_config_snippet(custom_sock)).unwrap();
        assert_eq!(
            custom_json["mcpServers"]["agent-root-runner"]["args"],
            serde_json::json!(["--socket", "/tmp/custom-arr.sock", "mcp"])
        );
    }

    #[test]
    fn augmented_tool_path_includes_mise_shims_and_binary_parent() {
        let dir = std::env::temp_dir().join(format!("arr-path-aug-{}", uuid::Uuid::new_v4()));
        let mise_shims = dir.join(".local/share/mise/shims");
        let bin_dir = dir.join(".bun/bin");
        std::fs::create_dir_all(&mise_shims).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        let fake_bin = bin_dir.join("claude");

        let joined = build_augmented_tool_path(Some(&dir), Some("/usr/bin"), Some(&fake_bin));
        let entries: Vec<PathBuf> = std::env::split_paths(&joined).collect();
        assert!(entries.contains(&bin_dir));
        assert!(entries.contains(&mise_shims));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
