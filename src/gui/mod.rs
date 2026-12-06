pub mod agents;
mod guardrails;
pub mod logs;
pub(crate) mod runtime;
mod session;
pub mod system;
pub mod theme;

use clap::ValueEnum;
use eframe::egui::{self, Align, Frame, Layout, Margin, RichText, Sense, Stroke, Vec2};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use logs::LogsTabState;
pub(crate) use runtime::{
    ArmLimitMode, DaemonSnapshot, PendingRiskyAction, StatusNotice, WorkerFeedback,
};
use runtime::{
    GuiInstanceLock, PrivilegedAuthHandle, build_rpc_arm_params, gui_lock_and_focus_paths,
    poll_daemon_loop, run_root_cli, try_acquire_gui_lock_at,
};
use system::SystemTabState;
use theme::{
    ACCENT, BORDER_HAIRLINE, INK_MUTED, INK_PRIMARY, INK_SECONDARY, STATUS_DANGER, STATUS_OK,
    STATUS_WARN, SURFACE_BG, SURFACE_HOVER, SURFACE_PANEL, TYPE_BODY, TYPE_META, TYPE_TITLE,
    compact_secondary_button, configure_fonts, configure_theme, danger_button, format_seconds,
    secondary_button, status_dot_label,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum GuiTabArg {
    Session,
    Guardrails,
    Logs,
    System,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActiveTab {
    Session,
    Guardrails,
    Logs,
    System,
}

impl ActiveTab {
    pub(crate) fn from_arg(arg: GuiTabArg) -> Self {
        match arg {
            GuiTabArg::Session => Self::Session,
            GuiTabArg::Guardrails => Self::Guardrails,
            GuiTabArg::Logs => Self::Logs,
            GuiTabArg::System => Self::System,
        }
    }

    pub(crate) fn as_token(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Guardrails => "guardrails",
            Self::Logs => "logs",
            Self::System => "system",
        }
    }

    pub(crate) fn from_token(token: &str) -> Option<Self> {
        match token.trim() {
            "session" => Some(Self::Session),
            "guardrails" => Some(Self::Guardrails),
            "logs" => Some(Self::Logs),
            "system" => Some(Self::System),
            _ => None,
        }
    }
}

pub(crate) struct ControlCenterApp {
    pub(crate) egui_ctx: egui::Context,
    pub(crate) socket: PathBuf,
    pub(crate) snapshot: Arc<Mutex<DaemonSnapshot>>,
    pub(crate) feedback: Arc<Mutex<WorkerFeedback>>,
    pub(crate) auth: PrivilegedAuthHandle,
    stop_flag: Arc<AtomicBool>,
    _instance_lock: GuiInstanceLock,

    pub(crate) active_tab: ActiveTab,
    last_synced_socket: PathBuf,
    last_synced_session: Option<String>,
    last_synced_armed: bool,

    pub(crate) arm_limit_mode: ArmLimitMode,
    pub(crate) arm_minutes: u64,
    pub(crate) arm_quota: u64,
    pub(crate) extend_minutes: u64,
    pub(crate) extend_quota: u64,

    pub(crate) staged_danger_mode: bool,
    pub(crate) staged_disabled: BTreeSet<String>,
    pub(crate) staged_policy_generation: Option<u64>,
    pub(crate) guardrail_edits_dirty: bool,
    pub(crate) guardrail_search: String,
    pub(crate) guardrail_bypassed_only: bool,

    pub(crate) pending_risky: Option<PendingRiskyAction>,
    pub(crate) risk_acknowledged_checkbox: bool,

    pub(crate) logs: LogsTabState,
    pub(crate) system: SystemTabState,
}

impl Drop for ControlCenterApp {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        // Release any pending Polkit authorization helper so closing the window
        // never leaves the desktop authentication agent blocked.
        self.auth.cancel();
    }
}

pub fn run_gui(
    socket_override: Option<&Path>,
    initial_tab: Option<GuiTabArg>,
) -> Result<i32, String> {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let start_tab = initial_tab.map(ActiveTab::from_arg);
    let uid = unsafe { libc::getuid() };
    let (lock_path, focus_path) = gui_lock_and_focus_paths(uid)?;
    let Some(instance_lock) = try_acquire_gui_lock_at(&lock_path, &focus_path, start_tab)? else {
        println!("Control Center is already open; signaled existing window to focus.");
        return Ok(0);
    };

    let initial_socket = crate::rpc::resolve_socket(socket_override);
    let override_owned = socket_override.map(Path::to_path_buf);
    let snapshot = Arc::new(Mutex::new(DaemonSnapshot::default()));
    let feedback = Arc::new(Mutex::new(WorkerFeedback::default()));
    let stop_flag = Arc::new(AtomicBool::new(false));

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Agent Root Runner")
            .with_app_id("agent-root-runner")
            .with_inner_size([940.0, 680.0])
            .with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };

    let snap_clone = Arc::clone(&snapshot);
    let fb_clone = Arc::clone(&feedback);
    let stop_clone = Arc::clone(&stop_flag);
    let sock_for_app = initial_socket;

    eframe::run_native(
        "Agent Root Runner",
        options,
        Box::new(move |cc| {
            configure_fonts(&cc.egui_ctx);
            configure_theme(&cc.egui_ctx);

            let poller_ctx = cc.egui_ctx.clone();
            let poller_snap = Arc::clone(&snap_clone);
            let poller_fb = Arc::clone(&fb_clone);
            let poller_stop = Arc::clone(&stop_clone);
            std::thread::spawn(move || {
                poll_daemon_loop(
                    override_owned,
                    focus_path,
                    poller_snap,
                    poller_fb,
                    poller_stop,
                    poller_ctx,
                );
            });

            Ok(Box::new(ControlCenterApp {
                egui_ctx: cc.egui_ctx.clone(),
                last_synced_socket: sock_for_app.clone(),
                socket: sock_for_app,
                snapshot: snap_clone,
                feedback: fb_clone,
                auth: PrivilegedAuthHandle::default(),
                stop_flag: stop_clone,
                _instance_lock: instance_lock,
                active_tab: start_tab.unwrap_or(ActiveTab::Session),
                last_synced_session: None,
                last_synced_armed: false,
                arm_limit_mode: ArmLimitMode::DurationOnly,
                arm_minutes: 15,
                arm_quota: 10,
                extend_minutes: 10,
                extend_quota: 10,
                staged_danger_mode: false,
                staged_disabled: BTreeSet::new(),
                staged_policy_generation: None,
                guardrail_edits_dirty: false,
                guardrail_search: String::new(),
                guardrail_bypassed_only: false,
                pending_risky: None,
                risk_acknowledged_checkbox: false,
                logs: LogsTabState::default(),
                system: SystemTabState::default(),
            }))
        }),
    )
    .map_err(|e| format!("Failed to run desktop GUI: {e}"))?;

    Ok(0)
}

impl eframe::App for ControlCenterApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Ok(mut fb) = self.feedback.lock() {
            if let Some(maybe_tab) = fb.focus_requested.take() {
                if let Some(tab) = maybe_tab {
                    self.active_tab = tab;
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            if fb.clear_guardrail_dirty {
                fb.clear_guardrail_dirty = false;
                self.guardrail_edits_dirty = false;
            }
        }

        let snap = self.snapshot.lock().map(|g| g.clone()).unwrap_or_default();
        if let Some(ref discovered) = snap.socket_path
            && *discovered != self.socket
        {
            self.socket = discovered.clone();
        }

        let cancel_msg: Option<&'static str> = match &self.pending_risky {
            Some(PendingRiskyAction::Arm {
                target_socket,
                expected_session_id,
                ..
            }) if self.socket != *target_socket || snap.session_id != *expected_session_id => {
                Some("Daemon socket or active session changed; cancelled pending ARM confirmation.")
            }
            Some(PendingRiskyAction::UpdateGuardrails {
                target_socket,
                expected_session_id,
                expected_generation,
                ..
            }) if self.socket != *target_socket
                || !snap.armed
                || snap.session_id.as_deref() != Some(expected_session_id.as_str())
                || (snap.policy_known && snap.policy_generation != Some(*expected_generation)) =>
            {
                Some("Active session or guardrail policy changed; cancelled pending confirmation.")
            }
            _ => None,
        };
        if let Some(msg) = cancel_msg {
            self.pending_risky = None;
            self.risk_acknowledged_checkbox = false;
            if let Ok(mut fb) = self.feedback.lock() {
                fb.set_notice(msg, true);
            }
        }

        if snap.armed && ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::D)) {
            self.disarm_immediately();
        }

        if snap.armed != self.last_synced_armed
            || snap.session_id != self.last_synced_session
            || self.socket != self.last_synced_socket
        {
            // Always discard any prior session's draft when arm state, session,
            // or daemon socket changes so stale bypasses can never carry over.
            self.guardrail_edits_dirty = false;
            if snap.armed && snap.policy_known {
                self.staged_danger_mode = snap.danger_mode;
                self.staged_disabled = snap.disabled_categories.clone();
                self.staged_policy_generation = snap.policy_generation;
            } else {
                self.staged_danger_mode = false;
                self.staged_disabled.clear();
                self.staged_policy_generation = None;
            }
            self.last_synced_armed = snap.armed;
            self.last_synced_session = snap.session_id.clone();
            self.last_synced_socket = self.socket.clone();
        } else if snap.armed
            && snap.policy_known
            && (!self.guardrail_edits_dirty || self.staged_policy_generation.is_none())
        {
            self.staged_danger_mode = snap.danger_mode;
            self.staged_disabled = snap.disabled_categories.clone();
            self.staged_policy_generation = snap.policy_generation;
            self.guardrail_edits_dirty = false;
        }

        egui::TopBottomPanel::top("header_panel")
            .frame(
                Frame::NONE
                    .fill(SURFACE_PANEL)
                    .inner_margin(Margin {
                        left: 20,
                        right: 20,
                        top: 12,
                        bottom: 0,
                    })
                    .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE)),
            )
            .show(ctx, |ui| {
                self.render_header(ui, &snap);
                ui.add_space(10.0);
                self.render_tabs_bar(ui, &snap);
            });

        egui::TopBottomPanel::bottom("status_footer")
            .frame(
                Frame::NONE
                    .fill(SURFACE_PANEL)
                    .inner_margin(Margin::symmetric(20, 7))
                    .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE)),
            )
            .show(ctx, |ui| {
                self.render_footer(ui, &snap);
            });

        egui::CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(SURFACE_BG)
                    .inner_margin(Margin::symmetric(20, 16)),
            )
            .show(ctx, |ui| match self.active_tab {
                ActiveTab::Session => self.render_session_tab(ui, &snap),
                ActiveTab::Guardrails => self.render_guardrails_tab(ui, &snap),
                ActiveTab::Logs => self.render_logs_tab(ui, &snap),
                ActiveTab::System => self.render_system_tab(ui, &snap),
            });

        self.render_risk_warning_modal(ctx);
    }
}

impl ControlCenterApp {
    fn render_header(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Agent Root Runner")
                    .size(TYPE_TITLE)
                    .strong()
                    .color(INK_PRIMARY),
            );
            ui.add_space(6.0);
            self.render_status_indicator(ui, snap);

            if snap.armed {
                let is_busy = self.is_privileged_busy();
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(danger_button("Disarm (Ctrl+D)")).clicked() {
                        self.disarm_immediately();
                    }

                    if snap.danger_mode || snap.partial_bypass || !snap.policy_known {
                        ui.add_space(4.0);
                        if secondary_button(ui, "Restore Guardrails", !is_busy) {
                            self.reset_guardrails_now();
                        }
                    }
                });
            }
        });

        ui.add_space(2.0);
        ui.horizontal(|ui| {
            let avail = ui.available_width();
            let right_reserve = if snap.armed { 280.0 } else { 16.0 };
            let sock_budget_px = avail - right_reserve - 215.0;
            let pid_str = snap
                .daemon_pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".into());
            let sub = if sock_budget_px < 144.0 {
                if snap.online {
                    format!("v{}   ·   PID {pid_str}", snap.version)
                } else {
                    "Daemon unreachable".to_string()
                }
            } else {
                let max_chars = (sock_budget_px / 8.0).floor() as usize;
                let sock_str = compact_path_display(&self.socket, max_chars.max(18));
                if snap.online {
                    format!("v{}   ·   PID {pid_str}   ·   {sock_str}", snap.version)
                } else {
                    format!("Daemon unreachable   ·   {sock_str}")
                }
            };
            ui.label(
                RichText::new(sub)
                    .monospace()
                    .size(TYPE_META)
                    .color(INK_MUTED),
            );

            if snap.armed {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let limit_summary = if snap.forever {
                        "Unlimited session".to_string()
                    } else if snap.duration_seconds.is_some() {
                        format!(
                            "Time: {}   ·   Commands: unlimited",
                            format_seconds(snap.remaining_sec_display.unwrap_or(0))
                        )
                    } else if let Some(q) = snap.quota_remaining {
                        format!("Quota: {q} left   ·   Time: unlimited")
                    } else {
                        "Active session".to_string()
                    };
                    ui.label(
                        RichText::new(limit_summary)
                            .monospace()
                            .size(TYPE_META)
                            .color(INK_SECONDARY),
                    );
                });
            }
        });
    }

    fn render_status_indicator(&self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        let (dot, label, text_col) = if !snap.online {
            (STATUS_DANGER, "Offline".to_string(), STATUS_DANGER)
        } else if !snap.armed {
            (INK_MUTED, "Disarmed".to_string(), INK_SECONDARY)
        } else if !snap.policy_known {
            (
                STATUS_WARN,
                "Armed · Policy unknown".to_string(),
                STATUS_WARN,
            )
        } else if snap.danger_mode {
            (
                STATUS_DANGER,
                "Armed · Dangerous Mode".to_string(),
                STATUS_DANGER,
            )
        } else if snap.partial_bypass {
            (
                STATUS_WARN,
                format!("Armed · {} bypassed", snap.disabled_categories.len()),
                STATUS_WARN,
            )
        } else {
            (STATUS_OK, "Armed · Protected".to_string(), INK_PRIMARY)
        };
        status_dot_label(ui, dot, &label, text_col);
    }

    fn render_tabs_bar(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let guardrails_label = if self.staged_danger_mode
                || (snap.armed && snap.danger_mode && !self.guardrail_edits_dirty)
            {
                "Guardrails (All Off)".to_string()
            } else if !self.staged_disabled.is_empty() {
                format!("Guardrails ({} Off)", self.staged_disabled.len())
            } else {
                "Guardrails".to_string()
            };

            self.tab_item(ui, ActiveTab::Session, "Session");
            self.tab_item(ui, ActiveTab::Guardrails, &guardrails_label);
            self.tab_item(ui, ActiveTab::Logs, "Audit Logs");
            self.tab_item(ui, ActiveTab::System, "System & Agents");
        });
    }

    fn tab_item(&mut self, ui: &mut egui::Ui, tab: ActiveTab, title: &str) {
        let selected = self.active_tab == tab;
        let galley = ui.painter().layout_no_wrap(
            title.to_owned(),
            egui::FontId::new(TYPE_BODY, egui::FontFamily::Proportional),
            if selected { INK_PRIMARY } else { INK_SECONDARY },
        );
        let desired = Vec2::new(galley.size().x + 24.0, 32.0);
        let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
        if resp.hovered() && !selected {
            ui.painter()
                .rect_filled(rect, egui::CornerRadius::same(4), SURFACE_HOVER);
        }
        let text_col = if selected || resp.hovered() {
            INK_PRIMARY
        } else {
            INK_SECONDARY
        };
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            title,
            egui::FontId::new(TYPE_BODY, egui::FontFamily::Proportional),
            text_col,
        );
        if selected {
            let line_y = rect.bottom() - 1.0;
            ui.painter().line_segment(
                [
                    egui::pos2(rect.left() + 8.0, line_y),
                    egui::pos2(rect.right() - 8.0, line_y),
                ],
                Stroke::new(2.0_f32, ACCENT),
            );
        }
        if resp.clicked() {
            self.active_tab = tab;
        }
    }

    pub(crate) fn is_privileged_busy(&self) -> bool {
        self.feedback.lock().map(|fb| fb.busy).unwrap_or(false)
    }

    pub(crate) fn begin_privileged(&self, label: impl Into<String>) -> bool {
        if let Ok(mut guard) = self.feedback.lock()
            && guard.try_begin_privileged(label)
        {
            self.auth.reset();
            return true;
        }
        false
    }

    fn render_footer(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        ui.horizontal(|ui| {
            let now = Instant::now();
            let (busy, busy_label, active_notice) = self
                .feedback
                .lock()
                .map(|mut fb| {
                    let active = match fb.status_msg.as_ref() {
                        Some(notice) => match notice.remaining(now) {
                            Some(rem) => Some((notice.text.clone(), notice.is_err, rem)),
                            None => {
                                fb.status_msg = None;
                                None
                            }
                        },
                        None => None,
                    };
                    (fb.busy, fb.busy_label.clone(), active)
                })
                .unwrap_or((false, None, None));

            if busy {
                ui.spinner();
                ui.label(
                    RichText::new(
                        busy_label
                            .as_deref()
                            .unwrap_or("Waiting for administrator authorization..."),
                    )
                    .size(TYPE_META)
                    .color(INK_SECONDARY),
                );
                if compact_secondary_button(ui, "Cancel", true) {
                    self.auth.cancel();
                }
            } else if let Some((text, is_err, remaining)) = active_notice {
                ui.ctx().request_repaint_after(remaining);
                let col = if is_err { STATUS_DANGER } else { INK_PRIMARY };
                let dot = if is_err { STATUS_DANGER } else { STATUS_OK };
                status_dot_label(ui, dot, &text, col);
            } else {
                let exe_display = crate::installer::resolve_executable_path();
                ui.label(
                    RichText::new(format!(
                        "{}   ·   Daemon uptime {}s",
                        exe_display.display(),
                        snap.uptime_sec_display
                    ))
                    .size(TYPE_META)
                    .color(INK_MUTED),
                );
            }
        });
    }

    pub(crate) fn request_arm(&mut self, frame_snap: &DaemonSnapshot, base_args: Vec<String>) {
        let target_socket = frame_snap
            .socket_path
            .clone()
            .unwrap_or_else(|| self.socket.clone());
        let expected_session_id = if frame_snap.armed {
            frame_snap.session_id.clone()
        } else {
            None
        };
        if self.staged_danger_mode || !self.staged_disabled.is_empty() {
            self.risk_acknowledged_checkbox = false;
            self.pending_risky = Some(PendingRiskyAction::Arm {
                target_socket,
                expected_session_id,
                extra_args: base_args,
                danger_mode: self.staged_danger_mode,
                disabled: self.staged_disabled.clone(),
            });
        } else {
            let mut cmd = vec!["arm".to_string()];
            cmd.extend(base_args);
            let mut rpc_params = build_rpc_arm_params(&cmd[1..], false, &BTreeSet::new(), false);
            match expected_session_id {
                Some(sid) => {
                    rpc_params.insert("expected_session_id".into(), json!(sid));
                    cmd.push("--replace-session-id".into());
                    cmd.push(sid);
                }
                None => {
                    rpc_params.insert("expected_session_id".into(), Value::Null);
                    cmd.push("--expect-disarmed".into());
                }
            }
            self.run_management_action_on_socket(
                target_socket,
                Some(("arm", rpc_params)),
                cmd,
                "Waiting for administrator authorization...",
                "Session armed with Full Protection.",
                false,
            );
        }
    }

    pub(crate) fn extend_session(&self, seconds: Option<u64>, quota: Option<u64>) {
        let mut rpc_params = Map::new();
        let mut cli_args = vec!["extend".to_string()];
        if let Some(s) = seconds {
            rpc_params.insert("seconds".into(), json!(s));
            cli_args.push("--seconds".into());
            cli_args.push(s.to_string());
        }
        if let Some(q) = quota {
            rpc_params.insert("quota".into(), json!(q));
            cli_args.push("--quota".into());
            cli_args.push(q.to_string());
        }
        if rpc_params.is_empty() {
            return;
        }
        self.run_management_action(
            Some(("extend", rpc_params)),
            cli_args,
            "Active session extended.",
        );
    }

    pub(crate) fn reset_guardrails_now(&self) {
        let mut p = Map::new();
        p.insert("disable_all".into(), json!(false));
        p.insert("disabled_categories".into(), json!(Vec::<String>::new()));
        p.insert("acknowledge_risk".into(), json!(false));
        self.run_management_action_inner(
            Some(("guardrails", p)),
            vec!["guardrails".into(), "reset".into()],
            "Restoring full guardrail protection...",
            "All guardrails restored.",
            true,
        );
    }

    pub(crate) fn request_guardrails_update(&mut self, frame_snap: &DaemonSnapshot) {
        if !frame_snap.armed || !frame_snap.policy_known {
            if let Ok(mut fb) = self.feedback.lock() {
                fb.set_notice(
                    "Guardrail policy state is unavailable; refresh before updating guardrails.",
                    true,
                );
            }
            return;
        }
        let (Some(expected_sid), Some(expected_gen)) =
            (frame_snap.session_id.clone(), self.staged_policy_generation)
        else {
            if let Ok(mut fb) = self.feedback.lock() {
                fb.set_notice(
                    "Guardrail policy revision is unavailable; refresh before updating guardrails.",
                    true,
                );
            }
            return;
        };
        let target_socket = frame_snap
            .socket_path
            .clone()
            .unwrap_or_else(|| self.socket.clone());
        let latest = self.snapshot.lock().map(|g| g.clone()).unwrap_or_default();
        let latest_socket = latest.socket_path.as_deref().unwrap_or(&self.socket);
        if !latest.armed
            || latest_socket != target_socket.as_path()
            || latest.session_id.as_deref() != Some(expected_sid.as_str())
            || (latest.policy_known && latest.policy_generation != Some(expected_gen))
        {
            if let Ok(mut fb) = self.feedback.lock() {
                fb.set_notice(
                    "Active session or guardrail policy changed; review the updated session before applying.",
                    true,
                );
            }
            return;
        }
        if self.staged_danger_mode || !self.staged_disabled.is_empty() {
            self.risk_acknowledged_checkbox = false;
            self.pending_risky = Some(PendingRiskyAction::UpdateGuardrails {
                target_socket,
                danger_mode: self.staged_danger_mode,
                disabled: self.staged_disabled.clone(),
                expected_session_id: expected_sid,
                expected_generation: expected_gen,
            });
        } else {
            let mut rpc_params = Map::new();
            rpc_params.insert("disable_all".into(), json!(false));
            rpc_params.insert("disabled_categories".into(), json!(Vec::<String>::new()));
            rpc_params.insert("acknowledge_risk".into(), json!(false));
            rpc_params.insert("expected_session_id".into(), json!(&expected_sid));
            rpc_params.insert("expected_generation".into(), json!(expected_gen));
            let cmd = vec![
                "guardrails".into(),
                "set".into(),
                "--session-id".into(),
                expected_sid,
                "--generation".into(),
                expected_gen.to_string(),
            ];
            self.run_management_action_on_socket(
                target_socket,
                Some(("guardrails", rpc_params)),
                cmd,
                "Restoring full guardrail protection...",
                "All guardrails restored.",
                true,
            );
        }
    }

    pub(crate) fn execute_confirmed_risky_action(&mut self, action: PendingRiskyAction) {
        match action {
            PendingRiskyAction::Arm {
                target_socket,
                expected_session_id,
                extra_args,
                danger_mode,
                disabled,
            } => {
                let mut rpc_params =
                    build_rpc_arm_params(&extra_args, danger_mode, &disabled, true);
                let mut cmd = vec!["arm".to_string()];
                cmd.extend(extra_args);
                if danger_mode {
                    cmd.push("--danger-mode".into());
                } else if !disabled.is_empty() {
                    let joined: Vec<&str> = disabled.iter().map(String::as_str).collect();
                    cmd.push("--disable-guardrails".into());
                    cmd.push(joined.join(","));
                }
                match expected_session_id {
                    Some(sid) => {
                        rpc_params.insert("expected_session_id".into(), json!(sid));
                        cmd.push("--replace-session-id".into());
                        cmd.push(sid);
                    }
                    None => {
                        rpc_params.insert("expected_session_id".into(), Value::Null);
                        cmd.push("--expect-disarmed".into());
                    }
                }
                cmd.push("--accept-risk".into());
                self.run_management_action_on_socket(
                    target_socket,
                    Some(("arm", rpc_params)),
                    cmd,
                    "Authorizing armed session...",
                    "Session armed with configured guardrail policy.",
                    true,
                );
            }
            PendingRiskyAction::UpdateGuardrails {
                target_socket,
                danger_mode,
                disabled,
                expected_session_id,
                expected_generation,
            } => {
                let list: Vec<String> = disabled.iter().cloned().collect();
                let mut rpc_params = Map::new();
                rpc_params.insert("disable_all".into(), json!(danger_mode));
                rpc_params.insert("disabled_categories".into(), json!(list));
                rpc_params.insert("acknowledge_risk".into(), json!(true));
                rpc_params.insert("expected_session_id".into(), json!(&expected_session_id));
                rpc_params.insert("expected_generation".into(), json!(expected_generation));

                let mut cmd = vec!["guardrails".into(), "set".into()];
                if danger_mode {
                    cmd.push("--danger-mode".into());
                } else if !disabled.is_empty() {
                    let joined: Vec<&str> = disabled.iter().map(String::as_str).collect();
                    cmd.push("--disabled".into());
                    cmd.push(joined.join(","));
                }
                cmd.push("--session-id".into());
                cmd.push(expected_session_id);
                cmd.push("--generation".into());
                cmd.push(expected_generation.to_string());
                cmd.push("--accept-risk".into());
                self.run_management_action_on_socket(
                    target_socket,
                    Some(("guardrails", rpc_params)),
                    cmd,
                    "Applying guardrail policy...",
                    "Updated active session guardrail policy.",
                    true,
                );
            }
        }
    }

    pub(crate) fn disarm_immediately(&mut self) {
        let sock = self.socket.clone();
        let fb = Arc::clone(&self.feedback);
        let ctx_snap = Arc::clone(&self.snapshot);
        let ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            let res = crate::rpc::rpc(&sock, "disarm", Map::new(), Duration::from_secs(5));
            if let Ok(mut guard) = fb.lock() {
                match res {
                    Ok(resp) if resp.get("error").is_none() => {
                        guard.set_notice("Session disarmed.", false);
                        if let Ok(mut s) = ctx_snap.lock() {
                            s.armed = false;
                            s.forever = false;
                            s.session_id = None;
                            s.remaining_sec_display = None;
                            s.duration_seconds = None;
                            s.quota_limit = None;
                            s.quota_remaining = None;
                            s.danger_mode = false;
                            s.partial_bypass = false;
                            s.disabled_categories.clear();
                        }
                    }
                    Ok(resp) => {
                        let msg = resp["error"]["message"]
                            .as_str()
                            .unwrap_or("Daemon disarm error");
                        guard.set_notice(format!("Disarm error: {msg}"), true);
                    }
                    Err(e) => {
                        guard.set_notice(format!("Disarm failed: {e}"), true);
                    }
                }
            }
            ctx.request_repaint();
        });
    }

    pub(crate) fn run_management_action(
        &self,
        direct_rpc: Option<(&'static str, Map<String, Value>)>,
        cli_subcmd_args: Vec<String>,
        success_msg: &str,
    ) {
        self.run_management_action_inner(
            direct_rpc,
            cli_subcmd_args,
            "Waiting for administrator authorization...",
            success_msg,
            false,
        );
    }

    fn run_management_action_inner(
        &self,
        direct_rpc: Option<(&'static str, Map<String, Value>)>,
        cli_subcmd_args: Vec<String>,
        busy_label: &str,
        success_msg: &str,
        clear_guardrail_dirty_on_ok: bool,
    ) {
        self.run_management_action_on_socket(
            self.socket.clone(),
            direct_rpc,
            cli_subcmd_args,
            busy_label,
            success_msg,
            clear_guardrail_dirty_on_ok,
        );
    }

    fn run_management_action_on_socket(
        &self,
        socket: PathBuf,
        direct_rpc: Option<(&'static str, Map<String, Value>)>,
        cli_subcmd_args: Vec<String>,
        busy_label: &str,
        success_msg: &str,
        clear_guardrail_dirty_on_ok: bool,
    ) {
        if !self.begin_privileged(busy_label) {
            return;
        }
        let fb = Arc::clone(&self.feedback);
        self.egui_ctx.request_repaint();
        let ctx = self.egui_ctx.clone();
        let auth = self.auth.clone();
        let ok_text = success_msg.to_string();
        std::thread::spawn(move || {
            let outcome = if let Some((method, params)) = direct_rpc {
                match crate::rpc::rpc(&socket, method, params, Duration::from_secs(10)) {
                    Ok(resp) if resp.get("error").is_none() => Ok(String::new()),
                    Ok(resp) if resp["error"]["code"].as_i64() == Some(-32003) => {
                        if auth.is_cancelled() {
                            Err("Authorization cancelled.".to_string())
                        } else {
                            run_root_cli(&auth, &socket, &cli_subcmd_args)
                        }
                    }
                    Ok(resp) => Err(resp["error"]["message"]
                        .as_str()
                        .unwrap_or("Daemon RPC error")
                        .to_string()),
                    Err(e)
                        if e.starts_with("Cannot connect to daemon")
                            && e.contains("Permission denied") =>
                    {
                        if auth.is_cancelled() {
                            Err("Authorization cancelled.".to_string())
                        } else {
                            run_root_cli(&auth, &socket, &cli_subcmd_args)
                        }
                    }
                    Err(e) => Err(format!(
                        "Uncertain daemon response during '{method}' ({e}); verify current session status before retrying."
                    )),
                }
            } else {
                run_root_cli(&auth, &socket, &cli_subcmd_args)
            };

            if let Ok(mut guard) = fb.lock() {
                match outcome {
                    Ok(_) => {
                        if clear_guardrail_dirty_on_ok {
                            guard.clear_guardrail_dirty = true;
                        }
                        guard.finish_privileged(Some((ok_text, false)));
                    }
                    Err(e) => guard.finish_privileged(Some((e, true))),
                }
            }
            ctx.request_repaint();
        });
    }
}

fn compact_path_display(path: &Path, max_chars: usize) -> String {
    let raw = path.display().to_string();
    let count = raw.chars().count();
    if count <= max_chars || max_chars < 12 {
        return raw;
    }
    let keep_head = 16;
    let keep_tail = max_chars.saturating_sub(keep_head + 1);
    let head: String = raw.chars().take(keep_head).collect();
    let tail: String = raw.chars().skip(count.saturating_sub(keep_tail)).collect();
    format!("{head}…{tail}")
}

#[cfg(test)]
mod tests;
