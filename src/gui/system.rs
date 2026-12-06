use eframe::egui::{
    self, Align, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use super::agents::{AgentsHubState, render_agents_hub_card};
use super::runtime::{AUTH_TIMEOUT, build_systemctl_command, run_root_cli};
use super::theme::{
    BORDER_STRONG, INK_MUTED, INK_PRIMARY, INK_SECONDARY, STATUS_OK, STATUS_WARN, SURFACE_PANEL,
    TYPE_HEADING, TYPE_META, compact_secondary_button, danger_button, primary_button,
    secondary_button, secondary_button_sized, section_frame, section_heading, status_dot_label,
};
use super::{ControlCenterApp, DaemonSnapshot};
use crate::installer::{
    APP_DESKTOP_PATH, AUTOSTART_DESKTOP, AUTOSTART_PATH, BASH_COMPLETION_PATH, BIN_PATH,
    FISH_COMPLETION_PATH, UNIT_PATH, ZSH_COMPLETION_PATH, admin_group, resolve_executable_path,
    systemctl_bin,
};
use crate::tray;

#[derive(Clone, Debug, Default)]
pub struct SystemDiagnostics {
    pub installed_bin_exists: bool,
    pub installed_bin_version: Option<String>,
    pub shadow_user_bin: Option<PathBuf>,
    pub service_unit_exists: bool,
    pub service_active: String,
    pub service_enabled: String,
    pub socket_accessible: bool,
    pub detected_admin_group: Option<String>,
    pub user_in_admin_group: bool,
    pub desktop_launcher_exists: bool,
    pub system_autostart_exists: bool,
    pub completions_installed: usize,
    pub tray_running: bool,
    pub tray_pid: Option<i32>,
    pub tray_autostart_enabled: bool,
}

#[derive(Default)]
pub struct SystemTabState {
    pub initialized: bool,
    pub last_daemon_marker: Option<(bool, Option<u64>)>,
    pub diag: Arc<Mutex<SystemDiagnostics>>,
    pub tray_busy: Arc<AtomicBool>,
    pub agents: AgentsHubState,
    pub show_uninstall_modal: bool,
    pub purge_logs_on_uninstall: bool,
}

pub fn user_autostart_entry_path_with_xdg(
    home: &Path,
    xdg_config_home: Option<&std::ffi::OsStr>,
) -> PathBuf {
    crate::installer::resolve_user_autostart_entry_path(home, xdg_config_home)
}

pub fn is_user_autostart_enabled_with_xdg(
    home: &Path,
    xdg_config_home: Option<&std::ffi::OsStr>,
) -> bool {
    let user_entry = user_autostart_entry_path_with_xdg(home, xdg_config_home);
    if let Ok(txt) = fs::read_to_string(&user_entry) {
        return !txt
            .lines()
            .any(|l| l.trim().eq_ignore_ascii_case("Hidden=true"));
    }
    Path::new(AUTOSTART_PATH).exists()
}

pub fn is_user_autostart_enabled(home: &Path) -> bool {
    let xdg = std::env::var_os("XDG_CONFIG_HOME");
    is_user_autostart_enabled_with_xdg(home, xdg.as_deref())
}

pub fn set_user_autostart_enabled(home: &Path, enabled: bool) -> Result<(), String> {
    let xdg = std::env::var_os("XDG_CONFIG_HOME");
    set_user_autostart_enabled_with_xdg_and_system(
        home,
        xdg.as_deref(),
        enabled,
        Path::new(AUTOSTART_PATH).exists(),
    )
}

fn resolve_nearest_canonical(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut suffix = Vec::new();
    let mut cur = path;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        }
        if let Ok(mut canon) = fs::canonicalize(parent) {
            for comp in suffix.into_iter().rev() {
                canon.push(comp);
            }
            return canon;
        }
        if parent == cur {
            break;
        }
        cur = parent;
    }
    path.to_path_buf()
}

fn paths_alias_system_autostart(entry: &Path) -> bool {
    let sys = Path::new(AUTOSTART_PATH);
    entry == sys || resolve_nearest_canonical(entry) == resolve_nearest_canonical(sys)
}

pub(crate) fn set_user_autostart_enabled_with_xdg_and_system(
    home: &Path,
    xdg_config_home: Option<&std::ffi::OsStr>,
    enabled: bool,
    system_autostart_exists: bool,
) -> Result<(), String> {
    let entry = user_autostart_entry_path_with_xdg(home, xdg_config_home);
    if paths_alias_system_autostart(&entry) {
        return Err(format!(
            "Refusing to modify system autostart entry {} through per-user XDG_CONFIG_HOME.",
            entry.display()
        ));
    }
    if enabled && system_autostart_exists {
        if entry.exists() {
            fs::remove_file(&entry)
                .map_err(|e| format!("Failed to remove override {}: {e}", entry.display()))?;
        }
        return Ok(());
    }
    if let Some(parent) = entry.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create autostart dir: {e}"))?;
    }
    let content = if enabled {
        AUTOSTART_DESKTOP.to_string()
    } else {
        format!("{AUTOSTART_DESKTOP}Hidden=true\n")
    };
    fs::write(&entry, content).map_err(|e| format!("Failed to write {}: {e}", entry.display()))
}

fn query_cmd_trim(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn check_user_in_group(group_name: &str) -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    let Some(groups_out) = query_cmd_trim("id", &["-Gn"]) else {
        return false;
    };
    groups_out.split_whitespace().any(|g| g == group_name)
}

pub fn collect_system_diagnostics(socket: &Path) -> SystemDiagnostics {
    let installed_bin_exists = Path::new(BIN_PATH).exists();
    let installed_bin_version = if installed_bin_exists {
        query_cmd_trim(BIN_PATH, &["--version"]).map(|s| {
            s.strip_prefix("agent-root-runner ")
                .unwrap_or(&s)
                .to_string()
        })
    } else {
        None
    };

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let shadow_user_bin = home.as_ref().and_then(|h| {
        let p = h.join(".local/bin/agent-root-runner");
        fs::symlink_metadata(&p).ok().map(|_| p)
    });

    let service_unit_exists = Path::new(UNIT_PATH).exists();
    let sctl = systemctl_bin();
    let service_active = query_cmd_trim(sctl, &["is-active", "agent-root-runner.service"])
        .unwrap_or_else(|| "inactive".into());
    let service_enabled = query_cmd_trim(sctl, &["is-enabled", "agent-root-runner.service"])
        .unwrap_or_else(|| "disabled".into());

    let socket_accessible = std::os::unix::net::UnixStream::connect(socket).is_ok();
    let detected_admin_group = admin_group();
    let user_in_admin_group = detected_admin_group
        .as_deref()
        .is_some_and(check_user_in_group);

    let desktop_launcher_exists = Path::new(APP_DESKTOP_PATH).exists();
    let system_autostart_exists = Path::new(AUTOSTART_PATH).exists();
    let completions_installed = [
        BASH_COMPLETION_PATH,
        ZSH_COMPLETION_PATH,
        FISH_COMPLETION_PATH,
    ]
    .iter()
    .filter(|p| Path::new(p).exists())
    .count();

    let uid = unsafe { libc::getuid() };
    let tray_running = tray::is_tray_running_for_uid(uid) || tray::has_running_tray_for_uid(uid);
    let tray_pid = tray::tray_running_pid(uid)
        .or_else(|| tray::find_tray_pids_for_uid(uid).into_iter().next());
    let tray_autostart_enabled = home
        .as_deref()
        .map(is_user_autostart_enabled)
        .unwrap_or(system_autostart_exists);

    SystemDiagnostics {
        installed_bin_exists,
        installed_bin_version,
        shadow_user_bin,
        service_unit_exists,
        service_active,
        service_enabled,
        socket_accessible,
        detected_admin_group,
        user_in_admin_group,
        desktop_launcher_exists,
        system_autostart_exists,
        completions_installed,
        tray_running,
        tray_pid,
        tray_autostart_enabled,
    }
}

impl ControlCenterApp {
    pub(crate) fn render_system_tab(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        let marker = (snap.online, snap.daemon_pid);
        if !self.system.initialized || self.system.last_daemon_marker != Some(marker) {
            self.system.initialized = true;
            self.system.last_daemon_marker = Some(marker);
            self.refresh_system_diagnostics(ui.ctx().clone());
        }

        let diag = self
            .system
            .diag
            .lock()
            .map(|d| d.clone())
            .unwrap_or_default();

        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.render_diagnostics_section(ui, snap, &diag);
                ui.add_space(12.0);
                self.render_service_and_tray_section(ui, &diag);
                ui.add_space(12.0);
                self.render_installation_section(ui);
                ui.add_space(12.0);
                render_agents_hub_card(ui, &mut self.system.agents, &self.socket);
            });

        self.render_uninstall_modal(ui.ctx());
    }

    fn render_diagnostics_section(
        &mut self,
        ui: &mut egui::Ui,
        snap: &DaemonSnapshot,
        diag: &SystemDiagnostics,
    ) {
        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                section_heading(ui, "System Diagnostics", None);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if compact_secondary_button(ui, "Refresh", true) {
                        self.refresh_system_diagnostics(ui.ctx().clone());
                    }
                });
            });
            ui.add_space(8.0);

            if let Some(shadow) = &diag.shadow_user_bin {
                ui.horizontal_wrapped(|ui| {
                    status_dot_label(
                        ui,
                        STATUS_WARN,
                        &format!(
                            "Shadow binary at {} may override {BIN_PATH} in PATH.",
                            shadow.display()
                        ),
                        STATUS_WARN,
                    );
                    if secondary_button(ui, "Remove shadow binary", true) {
                        let res = fs::remove_file(shadow);
                        if let Ok(mut fb) = self.feedback.lock() {
                            match res {
                                Ok(()) => {
                                    fb.set_notice(format!("Removed {}", shadow.display()), false)
                                }
                                Err(e) => fb.set_notice(
                                    format!("Could not remove {}: {e}", shadow.display()),
                                    true,
                                ),
                            }
                        }
                        self.refresh_system_diagnostics(ui.ctx().clone());
                    }
                });
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(6.0);
            }

            egui::Grid::new("sys_diag_grid")
                .num_columns(2)
                .spacing([24.0, 7.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Installed binary").color(INK_SECONDARY));
                    if let Some(ver) = &diag.installed_bin_version {
                        let synced = !snap.online || snap.version == *ver;
                        ui.horizontal(|ui| {
                            ui.monospace(RichText::new(BIN_PATH).color(INK_PRIMARY));
                            if snap.online && !synced {
                                ui.label(
                                    RichText::new(format!(
                                        "v{ver} (running daemon is v{}; restart service)",
                                        snap.version
                                    ))
                                    .size(TYPE_META)
                                    .color(STATUS_WARN),
                                );
                            } else {
                                ui.label(
                                    RichText::new(format!("v{ver}"))
                                        .size(TYPE_META)
                                        .color(INK_SECONDARY),
                                );
                            }
                        });
                    } else if diag.installed_bin_exists {
                        ui.label(
                            RichText::new(format!("{BIN_PATH} (present, version unreadable)"))
                                .color(STATUS_WARN),
                        );
                    } else {
                        ui.label(
                            RichText::new(format!("{BIN_PATH} (not installed)")).color(INK_MUTED),
                        );
                    }
                    ui.end_row();

                    ui.label(RichText::new("Systemd unit").color(INK_SECONDARY));
                    let dot = if diag.service_active == "active" {
                        STATUS_OK
                    } else {
                        INK_MUTED
                    };
                    status_dot_label(
                        ui,
                        dot,
                        &format!(
                            "agent-root-runner.service — {} ({}, unit {})",
                            diag.service_active,
                            diag.service_enabled,
                            if diag.service_unit_exists {
                                "present"
                            } else {
                                "missing"
                            }
                        ),
                        INK_PRIMARY,
                    );
                    ui.end_row();

                    ui.label(RichText::new("Socket & group").color(INK_SECONDARY));
                    let grp_name = diag.detected_admin_group.as_deref().unwrap_or("root-only");
                    ui.horizontal(|ui| {
                        ui.monospace(
                            RichText::new(self.socket.display().to_string()).color(INK_PRIMARY),
                        );
                        ui.label(
                            RichText::new(format!(
                                "({}, group '{grp_name}': {})",
                                if diag.socket_accessible {
                                    "reachable"
                                } else {
                                    "unreachable"
                                },
                                if diag.user_in_admin_group {
                                    "member"
                                } else {
                                    "not in group"
                                }
                            ))
                            .size(TYPE_META)
                            .color(if diag.socket_accessible {
                                INK_SECONDARY
                            } else {
                                STATUS_WARN
                            }),
                        );
                    });
                    ui.end_row();

                    ui.label(RichText::new("Desktop & shells").color(INK_SECONDARY));
                    ui.label(
                        RichText::new(format!(
                            "Launcher: {}   ·   Autostart: {}   ·   Completions: {}/3",
                            if diag.desktop_launcher_exists {
                                "installed"
                            } else {
                                "missing"
                            },
                            if diag.system_autostart_exists {
                                "installed"
                            } else {
                                "missing"
                            },
                            diag.completions_installed
                        ))
                        .size(TYPE_META)
                        .color(INK_SECONDARY),
                    );
                    ui.end_row();
                });
        });
    }

    fn render_service_and_tray_section(&mut self, ui: &mut egui::Ui, diag: &SystemDiagnostics) {
        let is_busy = self.is_privileged_busy();
        let tray_busy = self.system.tray_busy.load(Ordering::Relaxed);
        let is_active = diag.service_active == "active";
        let is_enabled = diag.service_enabled == "enabled";

        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_heading(ui, "Daemon & System Tray", None);
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Service:")
                        .size(TYPE_META)
                        .color(INK_SECONDARY),
                );
                if secondary_button_sized(
                    ui,
                    "Start",
                    76.0,
                    !is_busy && diag.service_unit_exists && !is_active,
                ) {
                    self.run_systemctl_verb("start", ui.ctx().clone());
                }
                if secondary_button_sized(ui, "Restart", 76.0, !is_busy && diag.service_unit_exists)
                {
                    self.run_systemctl_verb("restart", ui.ctx().clone());
                }
                if secondary_button_sized(ui, "Stop", 76.0, !is_busy && is_active) {
                    self.run_systemctl_verb("stop", ui.ctx().clone());
                }
                let (boot_label, boot_verb) = if is_enabled {
                    ("Disable at boot", "disable")
                } else {
                    ("Enable at boot", "enable")
                };
                if secondary_button_sized(
                    ui,
                    boot_label,
                    118.0,
                    !is_busy && diag.service_unit_exists,
                ) {
                    self.run_systemctl_verb(boot_verb, ui.ctx().clone());
                }
            });

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);

            ui.horizontal_wrapped(|ui| {
                if diag.tray_running {
                    let txt = match diag.tray_pid {
                        Some(p) => format!("Tray running (PID {p})"),
                        None => "Tray running".into(),
                    };
                    status_dot_label(ui, STATUS_OK, &txt, INK_PRIMARY);
                    if secondary_button(ui, "Stop Tray", !tray_busy) {
                        self.set_tray_running_async(false, ui.ctx().clone());
                    }
                } else {
                    status_dot_label(ui, INK_MUTED, "Tray stopped", INK_SECONDARY);
                    if secondary_button(ui, "Start Tray", !tray_busy) {
                        self.set_tray_running_async(true, ui.ctx().clone());
                    }
                }

                ui.add_space(12.0);
                let mut autostart = diag.tray_autostart_enabled;
                if ui
                    .checkbox(&mut autostart, "Start tray automatically at login")
                    .changed()
                    && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
                {
                    let res = set_user_autostart_enabled(&home, autostart);
                    if let Err(e) = res
                        && let Ok(mut fb) = self.feedback.lock()
                    {
                        fb.set_notice(e, true);
                    }
                    self.refresh_system_diagnostics(ui.ctx().clone());
                }
            });
        });
    }

    fn render_installation_section(&mut self, ui: &mut egui::Ui) {
        let is_busy = self.is_privileged_busy();
        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_heading(
                ui,
                "Installation & Maintenance",
                Some(
                    "Installs binary to /usr/local/bin, systemd unit to /etc/systemd/system, desktop entry to /usr/local/share/applications, and shell completions.",
                ),
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!is_busy, primary_button("Install / Repair System"))
                    .clicked()
                {
                    self.run_install_command(
                        vec!["install".into()],
                        "System installation/repair completed.",
                        ui.ctx().clone(),
                    );
                }
                if secondary_button(ui, "Install Shell Completions", !is_busy) {
                    self.run_install_command(
                        vec!["install".into(), "--completions-only".into()],
                        "Installed shell completions.",
                        ui.ctx().clone(),
                    );
                }
                if secondary_button(ui, "Uninstall...", !is_busy) {
                    self.system.purge_logs_on_uninstall = false;
                    self.system.show_uninstall_modal = true;
                }
            });
        });
    }

    fn render_uninstall_modal(&mut self, ctx: &egui::Context) {
        if !self.system.show_uninstall_modal {
            return;
        }
        let mut cancel = false;
        let mut confirm = false;

        egui::Window::new("Confirm Uninstall")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .fixed_size([430.0, 0.0])
            .frame(
                Frame::NONE
                    .fill(SURFACE_PANEL)
                    .stroke(Stroke::new(1.0_f32, BORDER_STRONG))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Remove Agent Root Runner from system?")
                        .size(TYPE_HEADING)
                        .strong()
                        .color(INK_PRIMARY),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Stops and disables agent-root-runner.service and removes installed files from /usr/local and /etc.",
                    )
                    .color(INK_SECONDARY),
                );
                ui.add_space(8.0);
                ui.checkbox(
                    &mut self.system.purge_logs_on_uninstall,
                    "Also delete audit logs under /var/log/agent-root-runner (--purge)",
                );
                ui.add_space(14.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(danger_button("Uninstall")).clicked() {
                        confirm = true;
                    }
                    if secondary_button(ui, "Cancel", true) {
                        cancel = true;
                    }
                });
            });

        if cancel {
            self.system.show_uninstall_modal = false;
        } else if confirm {
            self.system.show_uninstall_modal = false;
            let mut args = vec!["uninstall".to_string()];
            if self.system.purge_logs_on_uninstall {
                args.push("--purge".into());
            }
            self.run_install_command(args, "Uninstalled agent-root-runner.", ctx.clone());
        }
    }

    pub(crate) fn refresh_system_diagnostics(&self, ctx: egui::Context) {
        let diag_arc = Arc::clone(&self.system.diag);
        let sock = self.socket.clone();
        std::thread::spawn(move || {
            let next = collect_system_diagnostics(&sock);
            if let Ok(mut guard) = diag_arc.lock() {
                *guard = next;
            }
            ctx.request_repaint();
        });
    }

    fn set_tray_running_async(&self, start: bool, ctx: egui::Context) {
        if self.system.tray_busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let tray_busy = Arc::clone(&self.system.tray_busy);
        let diag_arc = Arc::clone(&self.system.diag);
        let fb = Arc::clone(&self.feedback);
        let sock = self.socket.clone();
        std::thread::spawn(move || {
            let uid = unsafe { libc::getuid() };
            let outcome = if start {
                let exe = resolve_executable_path();
                tray::ensure_tray_running_with_exe(&exe);
                for _ in 0..40 {
                    if tray::is_tray_running_for_uid(uid) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                if tray::is_tray_running_for_uid(uid) {
                    Ok("System tray indicator started.".to_string())
                } else {
                    Err(
                        "Tray indicator did not start (verify StatusNotifierItem host)."
                            .to_string(),
                    )
                }
            } else {
                tray::stop_tray().map(|_| "System tray indicator stopped.".to_string())
            };
            let next = collect_system_diagnostics(&sock);
            if let Ok(mut guard) = diag_arc.lock() {
                *guard = next;
            }
            if let Ok(mut guard) = fb.lock() {
                match outcome {
                    Ok(msg) => guard.set_notice(msg, false),
                    Err(err) => guard.set_notice(err, true),
                }
            }
            tray_busy.store(false, Ordering::SeqCst);
            ctx.request_repaint();
        });
    }

    fn run_systemctl_verb(&self, verb: &'static str, ctx: egui::Context) {
        if !self.begin_privileged(format!("Running systemctl {verb}...")) {
            return;
        }
        let fb = Arc::clone(&self.feedback);
        ctx.request_repaint();
        let diag_arc = Arc::clone(&self.system.diag);
        let sock = self.socket.clone();
        let auth = self.auth.clone();

        std::thread::spawn(move || {
            let sctl = systemctl_bin();
            let cmd = build_systemctl_command(sctl, verb);
            let outcome = auth.run_command(cmd, AUTH_TIMEOUT, &format!("systemctl {verb} failed"));

            let next_diag = collect_system_diagnostics(&sock);
            if let Ok(mut d) = diag_arc.lock() {
                *d = next_diag;
            }
            if let Ok(mut guard) = fb.lock() {
                match outcome {
                    Ok(_) => guard.finish_privileged(Some((
                        format!("systemctl {verb} agent-root-runner.service succeeded."),
                        false,
                    ))),
                    Err(e) => guard.finish_privileged(Some((e, true))),
                }
            }
            ctx.request_repaint();
        });
    }

    fn run_install_command(&self, args: Vec<String>, ok_msg: &str, ctx: egui::Context) {
        if !self.begin_privileged("Running privileged system operation...") {
            return;
        }
        let fb = Arc::clone(&self.feedback);
        ctx.request_repaint();
        let sock = self.socket.clone();
        let diag_arc = Arc::clone(&self.system.diag);
        let auth = self.auth.clone();
        let success_text = ok_msg.to_string();

        std::thread::spawn(move || {
            let outcome = run_root_cli(&auth, &sock, &args);
            let next_diag = collect_system_diagnostics(&sock);
            if let Ok(mut d) = diag_arc.lock() {
                *d = next_diag;
            }
            if let Ok(mut guard) = fb.lock() {
                match outcome {
                    Ok(_) => guard.finish_privileged(Some((success_text, false))),
                    Err(e) => guard.finish_privileged(Some((e, true))),
                }
            }
            ctx.request_repaint();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdg_autostart_toggle_writes_and_clears_hidden_flag() {
        let dir = std::env::temp_dir().join(format!("arr-autostart-{}", uuid::Uuid::new_v4()));
        let home = dir.join("home");
        let custom_xdg = dir.join("custom-xdg-config");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&custom_xdg).unwrap();

        // Default path under HOME/.config when XDG_CONFIG_HOME is unset.
        set_user_autostart_enabled_with_xdg_and_system(&home, None, false, false).unwrap();
        assert!(!is_user_autostart_enabled_with_xdg(&home, None));
        let disabled_txt =
            std::fs::read_to_string(user_autostart_entry_path_with_xdg(&home, None)).unwrap();
        assert!(disabled_txt.contains("Hidden=true"));

        set_user_autostart_enabled_with_xdg_and_system(&home, None, true, false).unwrap();
        assert!(is_user_autostart_enabled_with_xdg(&home, None));
        let enabled_txt =
            std::fs::read_to_string(user_autostart_entry_path_with_xdg(&home, None)).unwrap();
        assert!(!enabled_txt.contains("Hidden=true"));

        // When system autostart exists, enabling removes the per-user shadowing copy cleanly.
        set_user_autostart_enabled_with_xdg_and_system(&home, None, true, true).unwrap();
        assert!(!user_autostart_entry_path_with_xdg(&home, None).exists());

        // Non-empty absolute XDG_CONFIG_HOME redirects both enable and disable away from HOME/.config.
        let xdg_os = Some(custom_xdg.as_os_str());
        let expected_xdg_entry = custom_xdg.join("autostart/agent-root-runner-tray.desktop");
        set_user_autostart_enabled_with_xdg_and_system(&home, xdg_os, false, false).unwrap();
        assert!(expected_xdg_entry.exists());
        assert!(!user_autostart_entry_path_with_xdg(&home, None).exists());
        assert!(!is_user_autostart_enabled_with_xdg(&home, xdg_os));

        set_user_autostart_enabled_with_xdg_and_system(&home, xdg_os, true, false).unwrap();
        assert!(is_user_autostart_enabled_with_xdg(&home, xdg_os));
        assert!(
            !std::fs::read_to_string(&expected_xdg_entry)
                .unwrap()
                .contains("Hidden=true")
        );

        // Relative XDG_CONFIG_HOME falls back to HOME/.config per XDG Base Directory spec.
        assert_eq!(
            user_autostart_entry_path_with_xdg(&home, Some(std::ffi::OsStr::new("relative/cfg"))),
            home.join(".config/autostart/agent-root-runner-tray.desktop")
        );

        // XDG_CONFIG_HOME pointing at /etc/xdg (directly or via symlink) must never touch the system entry.
        let err = set_user_autostart_enabled_with_xdg_and_system(
            &home,
            Some(std::ffi::OsStr::new("/etc/xdg")),
            true,
            true,
        )
        .unwrap_err();
        assert!(err.contains("system autostart"));

        let link_to_etc_xdg = dir.join("xdg-alias");
        std::os::unix::fs::symlink("/etc/xdg", &link_to_etc_xdg).unwrap();
        let err2 = set_user_autostart_enabled_with_xdg_and_system(
            &home,
            Some(link_to_etc_xdg.as_os_str()),
            false,
            true,
        )
        .unwrap_err();
        assert!(err2.contains("system autostart"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
