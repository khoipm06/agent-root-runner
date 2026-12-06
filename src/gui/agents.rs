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

pub fn agent_registration_args(spec: AgentSpec) -> Vec<String> {
    let mut args = vec!["mcp".into(), "add".into()];
    for flag in spec.scope_flags {
        args.push((*flag).into());
    }
    args.push("agent-root-runner".into());
    if spec.uses_double_dash {
        args.push("--".into());
    }
    args.push(BIN_PATH.into());
    args.push("mcp".into());
    args
}

pub fn mcp_json_config_snippet() -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "agent-root-runner": {
                "command": BIN_PATH,
                "args": ["mcp"]
            }
        }
    }))
    .unwrap_or_default()
}

pub fn scan_installed_agents() -> Vec<DetectedAgent> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let path_env = std::env::var("PATH").ok();
    let dirs = candidate_search_dirs(home.as_deref(), path_env.as_deref());

    KNOWN_AGENTS
        .iter()
        .map(|&spec| {
            let binary_path = find_executable_in_dirs(spec.id, &dirs);
            let args = agent_registration_args(spec);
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

pub fn verify_mcp_handshake_with_exe(exe: &Path, socket: &Path) -> Result<String, String> {
    let mut cmd = Command::new(exe);
    if socket != Path::new(crate::rpc::DEFAULT_SOCKET) {
        cmd.arg("--socket").arg(socket);
    }
    cmd.arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn '{}' mcp: {e}", exe.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        let requests = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"arr-gui-probe","version":"1.0"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            "\n"
        );
        stdin
            .write_all(requests.as_bytes())
            .map_err(|e| format!("Failed writing MCP request stream: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed reading MCP stdio output: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("MCP server exited non-zero: {stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut server_ver = None;
    let mut found_tool = false;

    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        let v: Value =
            serde_json::from_str(line).map_err(|e| format!("Invalid JSON on MCP stdout: {e}"))?;
        if v["id"].as_i64() == Some(1)
            && v["result"]["serverInfo"]["name"].as_str() == Some("agent-root-runner")
        {
            server_ver = v["result"]["serverInfo"]["version"]
                .as_str()
                .map(str::to_string);
        }
        if v["id"].as_i64() == Some(2)
            && let Some(tools) = v["result"]["tools"].as_array()
        {
            found_tool = tools
                .iter()
                .any(|t| t["name"].as_str() == Some("run_privileged_command"));
        }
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

pub fn render_agents_hub_card(ui: &mut egui::Ui, state: &mut AgentsHubState, socket: &Path) {
    if !state.initialized {
        state.initialized = true;
        state.detected = scan_installed_agents();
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
                    ui.ctx().copy_text(mcp_json_config_snippet());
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
                    state.detected = scan_installed_agents();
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

        let mut cmd = Command::new(&bin);
        cmd.args(&args)
            .env("PATH", augmented_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let outcome: Result<String, String> = match cmd.spawn() {
            Ok(mut child) => {
                let out_h = child.stdout.take().map(|mut p| {
                    std::thread::spawn(move || {
                        let mut b = Vec::new();
                        let _ = p.read_to_end(&mut b);
                        b
                    })
                });
                let err_h = child.stderr.take().map(|mut p| {
                    std::thread::spawn(move || {
                        let mut b = Vec::new();
                        let _ = p.read_to_end(&mut b);
                        b
                    })
                });
                let deadline = Instant::now() + Duration::from_secs(15);
                let mut timed_out = false;
                let status = loop {
                    match child.try_wait() {
                        Ok(Some(st)) => break Ok(st),
                        Ok(None) if Instant::now() >= deadline => {
                            timed_out = true;
                            let _ = child.kill();
                            let _ = child.wait();
                            break Err(format!("{display_name} registration timed out after 15s."));
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                        Err(e) => {
                            break Err(format!("Failed waiting for {}: {e}", bin.display()));
                        }
                    }
                };
                let stdout = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
                let stderr = err_h.and_then(|h| h.join().ok()).unwrap_or_default();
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
        std::fs::write(
            &script,
            concat!(
                "#!/bin/sh\n",
                "cat >/dev/null\n",
                r#"echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"agent-root-runner","version":"1.2.1"}}}'"#,
                "\n",
                r#"echo '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"run_privileged_command"}]}}'"#,
                "\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let msg = verify_mcp_handshake_with_exe(&script, Path::new("/tmp/unused.sock")).unwrap();
        assert!(msg.contains("v1.2.1"));
        assert!(msg.contains("run_privileged_command"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registration_args_target_user_global_configs_independent_of_cwd() {
        let opencode = KNOWN_AGENTS.iter().find(|a| a.id == "opencode").unwrap();
        assert_eq!(
            agent_registration_args(*opencode),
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
        let claude = KNOWN_AGENTS.iter().find(|a| a.id == "claude").unwrap();
        assert_eq!(
            agent_registration_args(*claude),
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
