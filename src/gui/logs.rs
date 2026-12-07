use eframe::egui::{
    self, Align, Color32, CornerRadius, FontFamily, FontId, Frame, Layout, Margin, RichText,
    ScrollArea, Sense, Shape, Stroke, StrokeKind, TextEdit, TextStyle, Ui, Vec2,
};
use serde_json::{Map, Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use super::runtime::run_root_cli;
use super::theme::*;
use super::{ActiveTab, ControlCenterApp, DaemonSnapshot, StatusNotice};
use crate::audit_view::{AuditEntry, Severity, parse_entries};

pub const LOG_LIMIT_PRESETS: [usize; 4] = [50, 200, 500, 1000];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFilterMode {
    All,
    Allowed,
    BlockedOrError,
    DangerOrBypass,
    SessionOrPolicy,
}

impl LogFilterMode {
    pub const ALL: [Self; 5] = [
        Self::All,
        Self::Allowed,
        Self::BlockedOrError,
        Self::DangerOrBypass,
        Self::SessionOrPolicy,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Allowed => "Allowed",
            Self::BlockedOrError => "Blocked / Errors",
            Self::DangerOrBypass => "Danger / Bypass",
            Self::SessionOrPolicy => "Session / Policy",
        }
    }
}

#[derive(Clone, Debug)]
struct LogsQueryResult {
    lines: Vec<String>,
    audit_log_path: Option<PathBuf>,
}

#[derive(Clone, Default)]
pub struct LogsAsyncData {
    pub source_socket: Option<PathBuf>,
    pub request_gen: u64,
    pub audit_log_path: Option<PathBuf>,
    pub loading: bool,
    pub loaded_once: bool,
    pub requires_auth: bool,
    pub entries: Vec<AuditEntry>,
    pub error: Option<String>,
}

impl LogsAsyncData {
    fn switch_socket(&mut self, socket: &Path) {
        if self.source_socket.as_deref() != Some(socket) {
            self.source_socket = Some(socket.to_path_buf());
            self.request_gen = self.request_gen.wrapping_add(1);
            self.audit_log_path = None;
            self.loading = false;
            self.loaded_once = false;
            self.requires_auth = false;
            self.entries.clear();
            self.error = None;
        }
    }

    fn begin_request(&mut self, socket: &Path) -> Option<u64> {
        self.switch_socket(socket);
        if self.loading {
            return None;
        }
        self.request_gen = self.request_gen.wrapping_add(1);
        self.loading = true;
        self.error = None;
        Some(self.request_gen)
    }

    fn finish_for_socket(
        &mut self,
        req_socket: &Path,
        req_gen: u64,
        res: Result<Option<LogsQueryResult>, String>,
    ) -> bool {
        if self.source_socket.as_deref() != Some(req_socket) || self.request_gen != req_gen {
            return false;
        }
        self.loading = false;
        match res {
            Ok(Some(qr)) => {
                self.entries = parse_entries(qr.lines);
                self.audit_log_path = qr.audit_log_path;
                self.loaded_once = true;
                self.requires_auth = false;
                self.error = None;
            }
            // Never auto-spawn pkexec on tab switch; wait for explicit user action.
            Ok(None) => self.requires_auth = true,
            Err(e) => self.error = Some(e),
        }
        true
    }
}

pub struct LogsTabState {
    pub data: Arc<Mutex<LogsAsyncData>>,
    pub initialized: bool,
    pub last_socket: Option<PathBuf>,
    pub limit: usize,
    pub filter_mode: LogFilterMode,
    pub session_filter: String,
    pub search_query: String,
    pub selected_key: Option<String>,
    pub export_open: bool,
    pub export_path: String,
    pub export_feedback: Option<StatusNotice>,
    scroll_to_selected: bool,
}

impl Default for LogsTabState {
    fn default() -> Self {
        let p = std::env::temp_dir().join("agent-root-runner-audit-export.jsonl");
        Self {
            data: Arc::new(Mutex::new(LogsAsyncData::default())),
            initialized: false,
            last_socket: None,
            limit: 200,
            filter_mode: LogFilterMode::All,
            session_filter: String::new(),
            search_query: String::new(),
            selected_key: None,
            export_open: false,
            export_path: p.display().to_string(),
            export_feedback: None,
            scroll_to_selected: false,
        }
    }
}

impl LogsTabState {
    fn reset_filters(&mut self) {
        self.filter_mode = LogFilterMode::All;
        self.session_filter.clear();
        self.search_query.clear();
    }
}

pub fn entry_matches_mode(e: &AuditEntry, mode: LogFilterMode) -> bool {
    const POLICY: &str = "ARM|ARM_EXTEND|DISARM|TIMEOUT_LOCK|QUOTA_LOCK|QUOTA_REFUND|GUARDRAILS_UPDATED|DAEMON_START|DAEMON_STOP";
    use LogFilterMode::*;
    match mode {
        All => true,
        Allowed => e.severity == Severity::Success,
        BlockedOrError => e.severity == Severity::Danger,
        DangerOrBypass => {
            e.event_type == "GUARDRAILS_UPDATED"
                || e.parsed.as_ref().is_some_and(|v| {
                    v["danger_mode"].as_bool() == Some(true)
                        || v["disabled_categories"]
                            .as_array()
                            .is_some_and(|a| !a.is_empty())
                })
        }
        SessionOrPolicy => POLICY.split('|').any(|k| k == e.event_type),
    }
}

pub fn entry_matches_filter(e: &AuditEntry, mode: LogFilterMode, sess: &str, query: &str) -> bool {
    let s = sess.trim();
    let q = query.trim().to_ascii_lowercase();
    entry_matches_mode(e, mode)
        && (s.is_empty() || json_str(e, "session_id").unwrap_or("").contains(s))
        && (q.is_empty() || e.raw.to_ascii_lowercase().contains(&q))
}

pub fn compute_category_counts(entries: &[AuditEntry], sess: &str, query: &str) -> [usize; 5] {
    let mut c = [0usize; 5];
    for e in entries {
        if entry_matches_filter(e, LogFilterMode::All, sess, query) {
            for m in LogFilterMode::ALL {
                c[m as usize] += usize::from(entry_matches_mode(e, m));
            }
        }
    }
    c
}

pub fn step_selection(filtered: &[&AuditEntry], cur: Option<&str>, delta: isize) -> Option<String> {
    if filtered.is_empty() {
        return None;
    }
    let last = (filtered.len() - 1) as isize;
    let idx = match cur.and_then(|key| filtered.iter().position(|e| e.record_key == key)) {
        Some(i) => (i as isize + delta).clamp(0, last) as usize,
        None if delta < 0 => last as usize,
        None => 0,
    };
    Some(filtered[idx].record_key.clone())
}

#[cfg(test)]
pub fn export_filtered_jsonl(entries: &[&AuditEntry], dest: &Path) -> Result<usize, String> {
    export_filtered_jsonl_excluding(entries, dest, None)
}

pub fn export_filtered_jsonl_excluding(
    entries: &[&AuditEntry],
    dest: &Path,
    active_audit_log: Option<&Path>,
) -> Result<usize, String> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    if let Some(p) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(p).map_err(|e| format!("Cannot create directory: {e}"))?;
    }
    let mut out = String::new();
    for e in entries {
        out.push_str(&e.raw);
        if !e.raw.ends_with('\n') {
            out.push('\n');
        }
    }
    let fail = |e: std::io::Error| format!("Failed to write {}: {e}", dest.display());
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(dest)
        .map_err(fail)?;
    let meta = file.metadata().map_err(fail)?;
    let euid = unsafe { libc::geteuid() };
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(format!(
            "Failed to write {}: destination must be a regular file owned by uid {euid}",
            dest.display()
        ));
    }
    let default_user_audit = crate::audit::default_user_audit_path();
    let env_audit = std::env::var_os("AGENT_ROOT_RUNNER_AUDIT_LOG").map(PathBuf::from);
    let protected_candidates: [Option<&Path>; 4] = [
        Some(Path::new(crate::audit::PROD_AUDIT_PATH)),
        Some(default_user_audit.as_path()),
        env_audit.as_deref(),
        active_audit_log,
    ];
    for candidate in protected_candidates.into_iter().flatten() {
        if let Ok(live_meta) = fs::metadata(candidate)
            && live_meta.dev() == meta.dev()
            && live_meta.ino() == meta.ino()
        {
            return Err(format!(
                "Refusing to overwrite the live audit log ({}); choose a separate export path.",
                candidate.display()
            ));
        }
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(fail)?;
    file.set_len(0).map_err(fail)?;
    file.write_all(out.as_bytes()).map_err(fail)?;
    Ok(entries.len())
}

/// Returns `Ok(Some(res))` on success, `Ok(None)` when `-32003` requires admin auth.
fn query_logs_rpc(
    sock: &Path,
    limit: usize,
    t: Duration,
) -> Result<Option<LogsQueryResult>, String> {
    let p = Map::from_iter([("limit".into(), json!(limit))]);
    match crate::rpc::rpc(sock, "logs", p, t) {
        Ok(r) if r.get("error").is_none() => {
            let arr = r["result"]["lines"].as_array().into_iter().flatten();
            let lines = arr.filter_map(|v| v.as_str().map(str::to_string)).collect();
            let audit_log_path = r["result"]["audit_log_path"].as_str().map(PathBuf::from);
            Ok(Some(LogsQueryResult {
                lines,
                audit_log_path,
            }))
        }
        Ok(r) if r["error"]["code"].as_i64() == Some(-32003) => Ok(None),
        Ok(r) => Err(r["error"]["message"]
            .as_str()
            .unwrap_or("Failed to query logs")
            .into()),
        Err(e) => Err(format!("Cannot reach daemon for logs: {e}")),
    }
}

impl ControlCenterApp {
    pub(crate) fn render_logs_tab(&mut self, ui: &mut Ui, snap: &DaemonSnapshot) {
        if self.logs.last_socket.as_deref() != Some(self.socket.as_path()) {
            self.logs.last_socket = Some(self.socket.clone());
            self.logs.initialized = false;
            self.logs.selected_key = None;
            if let Ok(mut g) = self.logs.data.lock() {
                g.switch_socket(&self.socket);
            }
        }
        if snap.online && !self.logs.initialized {
            self.logs.initialized = true;
            self.probe_logs_unprivileged(ui.ctx().clone());
        }
        let view = self.logs.data.lock().map(|d| d.clone()).unwrap_or_default();
        let l = &self.logs;
        let filtered: Vec<_> = view
            .entries
            .iter()
            .filter(|e| entry_matches_filter(e, l.filter_mode, &l.session_filter, &l.search_query))
            .collect();
        if filtered.is_empty() {
            self.logs.export_open = false;
        }

        self.bar(ui, snap, &view, &filtered);
        ui.add_space(10.0);
        if view.entries.is_empty() {
            self.render_empty(ui, snap, &view);
            return;
        }

        let pick = |key: Option<&str>| {
            key.and_then(|k| filtered.iter().copied().find(|e| e.record_key == k))
                .or_else(|| filtered.first().copied())
        };
        let mut sel = pick(self.logs.selected_key.as_deref());
        if !filtered.is_empty() && !ui.ctx().wants_keyboard_input() {
            let d = ui.input_mut(|i| {
                isize::from(i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown))
                    - isize::from(i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp))
            });
            if d != 0
                && let Some(next) = step_selection(&filtered, sel.map(|e| e.record_key.as_str()), d)
            {
                (self.logs.selected_key, self.logs.scroll_to_selected) = (Some(next), true);
                sel = pick(self.logs.selected_key.as_deref());
            }
        }

        let (avail, gap, lay) = (ui.available_size(), 10.0, Layout::top_down(Align::Min));
        let tw = avail.x.max(400.0);
        let lw = ((tw - gap) * 0.42).floor().max(240.0);
        let (rw, h) = ((tw - gap - lw).max(280.0), avail.y.max(200.0));
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            let (n, key, sz) = (view.entries.len(), sel.map(|e| e.record_key.clone()), |w| {
                Vec2::new(w, h)
            });
            ui.allocate_ui_with_layout(sz(lw), lay, |ui| {
                self.list(ui, &filtered, n, key.as_deref())
            });
            ui.allocate_ui_with_layout(sz(rw), lay, |ui| self.inspector(ui, sel));
        });
    }

    fn bar(&mut self, ui: &mut Ui, s: &DaemonSnapshot, v: &LogsAsyncData, f: &[&AuditEntry]) {
        let is_busy = self.is_privileged_busy();
        let (sf, sq) = (&self.logs.session_filter, &self.logs.search_query);
        let counts = compute_category_counts(&v.entries, sf, sq);
        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            // Row 1: Search, Clear, Limit selector, Refresh/Load, Export toggle
            ui.horizontal(|ui| {
                let has_q = !self.logs.search_query.is_empty();
                let base_rw = [306.0, 290.0][v.loaded_once as usize];
                let rw = [base_rw, 316.0][v.loading as usize];
                let sw = (ui.available_width() - rw - [0.0, 66.0][has_q as usize]).max(150.0);
                let hint = "Search commands, rules, session IDs, UIDs...";
                ui.add(line_edit(&mut self.logs.search_query, sw, CONTROL_HEIGHT).hint_text(hint));
                if has_q && secondary_button(ui, "Clear", true) {
                    self.logs.search_query.clear();
                }
                let lim = &mut self.logs.limit;
                egui::ComboBox::from_id_salt("audit_limit_combo")
                    .width(108.0)
                    .selected_text(format!("{lim} records"))
                    .show_ui(ui, |ui| {
                        for &p in &LOG_LIMIT_PRESETS {
                            ui.selectable_value(lim, p, format!("{p} records"));
                        }
                    });
                if v.loading {
                    ui.spinner();
                    if secondary_button(ui, "Cancel", true) {
                        self.auth.cancel();
                    }
                } else {
                    let lbl = ["Load Logs", "Refresh"][v.loaded_once as usize];
                    if secondary_button(ui, lbl, s.online && !is_busy) {
                        self.refresh_logs(ui.ctx().clone());
                    }
                }
                let (open, can_exp) = (self.logs.export_open, !f.is_empty());
                if chip_btn(ui, "Export...", open, can_exp, false).clicked() {
                    self.logs.export_open = !open;
                }
            });

            // Row 2: Category chips, session filter chip, Reset filters
            ui.add_space(8.0);
            let show_n = v.loaded_once || !v.entries.is_empty();
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for m in LogFilterMode::ALL {
                    let (n, base) = (counts[m as usize], m.label());
                    let fmt = show_n.then(|| format!("{base} ({n})"));
                    let lbl = fmt.as_deref().unwrap_or(base);
                    if chip_btn(ui, lbl, self.logs.filter_mode == m, true, true).clicked() {
                        self.logs.filter_mode = m;
                    }
                }
                let active_sid = s.session_id.as_deref();
                let sf = self.logs.session_filter.trim().to_string();
                let is_active = active_sid.is_some_and(|sid| sid == sf);
                if let Some(sid) = active_sid {
                    let lbl = ["Active session", "Active session  ×"][is_active as usize];
                    let r = chip_btn(ui, lbl, is_active, true, true).on_hover_text(sid);
                    if r.clicked() {
                        self.logs.session_filter = if is_active { "".into() } else { sid.into() };
                    }
                }
                if !sf.is_empty() && !is_active {
                    let lbl = format!("Session: {}  ×", compact_id(&sf, 18));
                    let r = chip_btn(ui, &lbl, true, true, true).on_hover_text(&sf);
                    if r.clicked() {
                        self.logs.session_filter.clear();
                    }
                }
                let dirty = self.logs.filter_mode != LogFilterMode::All
                    || !sf.is_empty()
                    || !self.logs.search_query.trim().is_empty();
                if dirty && compact_secondary_button(ui, "Reset filters", true) {
                    self.logs.reset_filters();
                }
            });

            // Collapsible export bar
            if self.logs.export_open {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.label(meta("Destination:", INK_SECONDARY));
                    let pw = (ui.available_width() - 220.0).clamp(180.0, 420.0);
                    let edit = line_edit(&mut self.logs.export_path, pw, CONTROL_HEIGHT_COMPACT);
                    ui.add(edit.font(TextStyle::Monospace));
                    let can_save = !f.is_empty() && !self.logs.export_path.trim().is_empty();
                    let save = ui.add_enabled(can_save, compact_primary_button("Save JSONL"));
                    if save.clicked() {
                        let dest = Path::new(self.logs.export_path.trim());
                        let (msg, err) = match export_filtered_jsonl_excluding(
                            f,
                            dest,
                            v.audit_log_path.as_deref(),
                        ) {
                            Ok(n) => (format!("Saved {n} records to {}", dest.display()), false),
                            Err(e) => (e, true),
                        };
                        self.logs.export_feedback = Some(StatusNotice::new(msg, err));
                    }
                    if let Some(n) = self.logs.export_feedback.as_ref() {
                        if let Some(rem) = n.remaining(Instant::now()) {
                            ui.ctx().request_repaint_after(rem);
                            ui.label(meta(&n.text, [STATUS_OK, STATUS_DANGER][n.is_err as usize]));
                        } else {
                            self.logs.export_feedback = None;
                        }
                    }
                });
            }
            if !v.entries.is_empty()
                && let Some(msg) = v.error.as_deref()
            {
                ui.add_space(4.0);
                status_dot_label(ui, STATUS_DANGER, msg, STATUS_DANGER);
            }
        });
    }

    fn render_empty(&mut self, ui: &mut Ui, snap: &DaemonSnapshot, v: &LogsAsyncData) {
        let is_busy = self.is_privileged_busy();
        let can_load = snap.online && !v.loading && !is_busy;
        let mut load = false;
        pane_frame(ui, |ui, h| {
            ui.vertical_centered(|ui| {
                ui.add_space((h * 0.24).clamp(24.0, 96.0));
                ui.set_max_width(480.0);
                let head = |ui: &mut Ui, t: &str| {
                    ui.label(RichText::new(t).size(TYPE_HEADING).strong().color(INK_PRIMARY));
                    ui.add_space(6.0);
                };
                let sub = |ui: &mut Ui, t: &str| {
                    ui.label(body(t, INK_SECONDARY));
                    ui.add_space(14.0);
                };
                if !snap.online {
                    status_dot_label(ui, STATUS_DANGER, "Daemon unreachable", STATUS_DANGER);
                    ui.add_space(6.0);
                    sub(ui, "Start the daemon in System & Agents to inspect audit logs.");
                    if secondary_button(ui, "Open System & Agents", true) {
                        self.active_tab = ActiveTab::System;
                    }
                } else if v.loading && !v.requires_auth && !v.loaded_once {
                    ui.spinner();
                    ui.add_space(8.0);
                    sub(ui, "Checking audit log access...");
                } else if v.requires_auth && !v.loaded_once {
                    head(ui, "Audit Logs Require Administrator Authorization");
                    let msg = "Audit records are root-protected and are never loaded automatically on tab switch. Authenticate to fetch recent records.";
                    sub(ui, msg);
                    if v.loading {
                        ui.spinner();
                        ui.add_space(6.0);
                        sub(ui, "Waiting for administrator authorization...");
                        if secondary_button(ui, "Cancel", true) {
                            self.auth.cancel();
                        }
                    } else {
                        let btn = primary_button("Authenticate & Load Audit Logs");
                        load = ui.add_enabled(snap.online && !is_busy, btn).clicked();
                    }
                    if let Some(msg) = v.error.as_deref() {
                        ui.add_space(10.0);
                        ui.label(meta(msg, STATUS_DANGER));
                    }
                } else if v.loaded_once {
                    head(ui, "No audit events recorded yet.");
                    let msg = "Sessions, guardrail updates, and privileged executions will appear here.";
                    sub(ui, msg);
                    load = secondary_button(ui, "Refresh", can_load);
                } else {
                    head(ui, "Unable to load audit logs");
                    let err = v.error.as_deref().unwrap_or("Failed to query audit logs.");
                    ui.label(meta(err, STATUS_DANGER));
                    ui.add_space(14.0);
                    load = ui.add_enabled(can_load, primary_button("Load Audit Logs")).clicked();
                }
            });
        });
        if load {
            self.refresh_logs(ui.ctx().clone());
        }
    }

    fn list(&mut self, ui: &mut Ui, f: &[&AuditEntry], n: usize, sel: Option<&str>) {
        pane_frame(ui, |ui, _| {
            ui.horizontal(|ui| {
                let h = RichText::new("Events").size(TYPE_HEADING);
                ui.label(h.strong().color(INK_PRIMARY));
                ui.label(meta(format!("({} / {n})", f.len()), INK_MUTED));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(meta("↑/↓", INK_MUTED));
                });
            });
            ui.separator();
            let scroll_h = (ui.available_height() - 2.0).max(100.0);
            if f.is_empty() {
                ui.vertical_centered(|ui| {
                    ui.add_space((scroll_h * 0.25).clamp(16.0, 64.0));
                    ui.label(body("No events match the current filters.", INK_SECONDARY));
                    ui.add_space(10.0);
                    if compact_secondary_button(ui, "Reset filters", true) {
                        self.logs.reset_filters();
                    }
                });
                self.logs.scroll_to_selected = false;
                return;
            }
            let last = f.len().saturating_sub(1);
            vscroll("audit_entries_scroll", scroll_h).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 2.0;
                for (idx, entry) in f.iter().enumerate() {
                    let is_sel = sel == Some(entry.record_key.as_str());
                    let resp = render_event_row(ui, entry, is_sel, idx < last);
                    if is_sel && self.logs.scroll_to_selected {
                        resp.scroll_to_me(None);
                        self.logs.scroll_to_selected = false;
                    }
                    if resp.clicked() {
                        self.logs.selected_key = Some(entry.record_key.clone());
                    }
                }
            });
            self.logs.scroll_to_selected = false;
        });
    }

    fn inspector(&mut self, ui: &mut Ui, entry: Option<&AuditEntry>) {
        pane_frame(ui, |ui, h| {
            let Some(entry) = entry else {
                ui.vertical_centered(|ui| {
                    ui.add_space((h * 0.3).clamp(20.0, 72.0));
                    ui.label(body(
                        "Select an audit event to inspect its details.",
                        INK_MUTED,
                    ));
                });
                return;
            };
            let (dot_col, badge_col) = severity_colors(entry.severity);
            ui.horizontal(|ui| {
                paint_dot(ui, dot_col, 4.0);
                let t = RichText::new(&entry.event_type).size(TYPE_HEADING);
                ui.label(t.strong().color(INK_PRIMARY));
                if entry.status_badge != "-" {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(mono(&entry.status_badge, badge_col).strong());
                    });
                }
            });
            ui.label(mono(
                json_str(entry, "timestamp").unwrap_or(&entry.time_short),
                INK_MUTED,
            ));
            ui.add_space(6.0);

            let mut notice = None;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if let Some(sid) = json_str(entry, "session_id") {
                    let same = self.logs.session_filter.trim() == sid;
                    let lbl = ["Filter session", "Clear session filter"][same as usize];
                    if compact_secondary_button(ui, lbl, true) {
                        self.logs.session_filter = if same { String::new() } else { sid.into() };
                    }
                }
                if !entry.command.is_empty() && compact_secondary_button(ui, "Copy command", true) {
                    ui.ctx().copy_text(entry.command.clone());
                    notice = Some("Copied command to clipboard.");
                }
                if compact_secondary_button(ui, "Copy JSON", true) {
                    ui.ctx().copy_text(pretty_json(entry));
                    notice = Some("Copied audit record JSON to clipboard.");
                }
            });
            if let (Some(msg), Ok(mut fb)) = (notice, self.feedback.lock()) {
                fb.set_notice(msg, false);
            }
            ui.separator();
            render_detail_body(ui, entry, (ui.available_height() - 2.0).max(100.0));
        });
    }

    pub(crate) fn probe_logs_unprivileged(&mut self, ctx: egui::Context) {
        let data = Arc::clone(&self.logs.data);
        let (socket, limit) = (self.socket.clone(), self.logs.limit);
        let Some(req_gen) = data.lock().ok().and_then(|mut g| g.begin_request(&socket)) else {
            return;
        };
        std::thread::spawn(move || {
            let res = query_logs_rpc(&socket, limit, Duration::from_secs(5));
            if let Ok(mut g) = data.lock() {
                g.finish_for_socket(&socket, req_gen, res);
            }
            ctx.request_repaint();
        });
    }

    pub(crate) fn refresh_logs(&mut self, ctx: egui::Context) {
        let (data, fb) = (Arc::clone(&self.logs.data), Arc::clone(&self.feedback));
        let (socket, auth, limit) = (self.socket.clone(), self.auth.clone(), self.logs.limit);
        if data
            .lock()
            .is_ok_and(|g| g.source_socket.as_deref() == Some(socket.as_path()) && g.loading)
        {
            return;
        }
        let msg = "Loading audit logs (administrator authorization)...";
        if !self.begin_privileged(msg) {
            return;
        }
        let Some(req_gen) = data.lock().ok().and_then(|mut g| g.begin_request(&socket)) else {
            if let Ok(mut g) = fb.lock() {
                g.finish_privileged(None);
            }
            return;
        };
        ctx.request_repaint();

        std::thread::spawn(move || {
            let lim = limit.to_string();
            let args = ["log", "--json", "--limit", &lim].map(String::from);
            let res = match query_logs_rpc(&socket, limit, Duration::from_secs(8)) {
                Ok(Some(qr)) => Ok(qr),
                Ok(None) if auth.is_cancelled() => Err("Authorization cancelled.".to_string()),
                Ok(None) => run_root_cli(&auth, &socket, &args).map(|o| LogsQueryResult {
                    lines: o
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(Into::into)
                        .collect(),
                    audit_log_path: None,
                }),
                Err(e) => Err(e),
            };
            let notice = match &res {
                Ok(qr) => Some((format!("Loaded {} audit records.", qr.lines.len()), false)),
                Err(e) => Some((e.clone(), true)),
            };
            let applied = data
                .lock()
                .map(|mut g| g.finish_for_socket(&socket, req_gen, res.map(Some)))
                .unwrap_or(false);
            if let Ok(mut g) = fb.lock() {
                g.finish_privileged(if applied { notice } else { None });
            }
            ctx.request_repaint();
        });
    }
}

fn vscroll(id: impl std::hash::Hash, max_h: f32) -> ScrollArea {
    ScrollArea::vertical()
        .id_salt(id)
        .max_height(max_h)
        .auto_shrink([false, false])
}

fn pane_frame(ui: &mut Ui, body: impl FnOnce(&mut Ui, f32)) {
    let a = ui.available_size();
    section_frame().show(ui, |ui| {
        let (w, h) = ((a.x - 32.0).max(180.0), (a.y - 28.0).max(160.0));
        ui.set_min_size(Vec2::new(w, h));
        ui.set_max_width(w);
        body(ui, h);
    });
}

fn line_edit(s: &mut String, w: f32, h: f32) -> TextEdit<'_> {
    TextEdit::singleline(s)
        .desired_width(w)
        .min_size(Vec2::new(w, h))
        .vertical_align(Align::Center)
}

fn chip_btn(ui: &mut Ui, lbl: &str, on: bool, en: bool, compact: bool) -> egui::Response {
    let (fill, stroke, col) = if on {
        (ACCENT_SELECTION_BG, ACCENT, INK_ON_SELECTION)
    } else {
        (SURFACE_SUBTLE, BORDER_HAIRLINE, INK_PRIMARY)
    };
    let (sz, h) = [
        (TYPE_BODY, CONTROL_HEIGHT),
        (TYPE_META, CONTROL_HEIGHT_COMPACT),
    ][compact as usize];
    let rt = RichText::new(lbl).size(sz).color(col);
    let btn = egui::Button::new(if on { rt.strong() } else { rt })
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, stroke))
        .corner_radius(CornerRadius::same(4))
        .min_size(Vec2::new(0.0, h));
    ui.add_enabled(en, btn)
}

fn render_event_row(ui: &mut Ui, e: &AuditEntry, sel: bool, divider: bool) -> egui::Response {
    let bg_idx = ui.painter().add(Shape::Noop);
    let frame = Frame::NONE.inner_margin(Margin::symmetric(8, 6));
    let inner = frame.show(ui, |ui| {
        let rw = ui.available_width();
        ui.set_width(rw);
        ui.style_mut().interaction.selectable_labels = false;
        let (dot_c, sev_b) = severity_colors(e.severity);
        let (tc, bc, ttl_c) = if sel {
            (INK_ON_SELECTION, INK_ON_SELECTION, INK_ON_ACCENT)
        } else {
            (INK_MUTED, sev_b, INK_PRIMARY)
        };
        let font = FontId::new(TYPE_META, FontFamily::Monospace);
        let badge = (e.status_badge != "-").then(|| {
            ui.painter()
                .layout_no_wrap(e.status_badge.clone(), font, bc)
        });
        let bw = badge.as_ref().map_or(0.0, |g| g.size().x + 8.0);
        let line = ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.set_max_width((rw - bw).max(96.0));
            ui.label(mono(short_clock_time(e), tc));
            paint_dot(ui, dot_c, 3.0);
            let lbl = egui::Label::new(meta(&e.event_type, ttl_c).strong());
            ui.add(lbl.truncate().selectable(false));
        });
        if let Some(g) = badge {
            let (r, gs) = (line.response.rect, g.size());
            let pos = egui::pos2(r.left() + rw - gs.x, r.center().y - gs.y * 0.5);
            ui.painter().galley(pos, g, bc);
        }
        if let Some(prev) = entry_preview_line(e) {
            let base_p = [INK_MUTED, INK_SECONDARY][!e.command.is_empty() as usize];
            let lbl = egui::Label::new(mono(prev, [base_p, INK_ON_SELECTION][sel as usize]));
            ui.add(lbl.truncate().selectable(false));
        }
    });
    let r = inner.response.rect;
    let resp = ui
        .interact(r, ui.id().with(("log_row", e.seq)), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let (p, rad) = (ui.painter(), CornerRadius::same(4));
    if sel {
        p.set(bg_idx, Shape::rect_filled(r, rad, ACCENT_SELECTION_BG));
        p.rect_stroke(r, rad, Stroke::new(1.0_f32, ACCENT), StrokeKind::Inside);
    } else if resp.hovered() {
        p.set(bg_idx, Shape::rect_filled(r, rad, SURFACE_HOVER));
    } else if divider {
        p.hline(
            r.left() + 8.0..=r.right() - 8.0,
            r.bottom(),
            Stroke::new(1.0_f32, BORDER_HAIRLINE),
        );
    }
    resp
}

fn render_detail_body(ui: &mut Ui, entry: &AuditEntry, max_h: f32) {
    vscroll("audit_detail_scroll", max_h).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let Some(val) = &entry.parsed else {
            ui.label(meta("Raw record", INK_SECONDARY).strong());
            ui.add_space(4.0);
            return code_box(ui, &entry.raw, 6);
        };
        let grid = egui::Grid::new("audit_kv_grid").num_columns(2);
        grid.min_col_width(110.0)
            .spacing([16.0, 6.0])
            .show(ui, |ui| {
                let kv = |ui: &mut Ui, l: &str, v: &str, m: bool, c: Color32| {
                    ui.label(meta(l, INK_MUTED));
                    ui.add(egui::Label::new(if m { mono(v, c) } else { meta(v, c) }).wrap());
                    ui.end_row();
                };
                for (l, k, m) in [
                    ("Session ID", "session_id", true),
                    ("Decision", "decision", false),
                    ("Rule", "rule", true),
                    ("Category", "category", true),
                    ("Reason", "reason", false),
                    ("Workdir", "workdir", true),
                ] {
                    if let Some(s) = json_str(entry, k) {
                        let c = match (k, s) {
                            ("decision", "BLOCKED" | "DENIED") => STATUS_DANGER,
                            ("decision", "ALLOWED") => STATUS_OK,
                            _ => INK_PRIMARY,
                        };
                        kv(ui, l, s, m, c);
                    }
                }
                let mut caller = entry.uid_pid.clone();
                if let Some(c) = json_str(entry, "comm").filter(|c| *c != "[unknown]") {
                    caller.push_str(&format!(" ({c})"));
                }
                kv(ui, "Caller UID / PID", &caller, true, INK_PRIMARY);
                if let Some(c) = val["exit_code"].as_i64() {
                    let col = [STATUS_DANGER, STATUS_OK][(c == 0) as usize];
                    kv(ui, "Exit code", &c.to_string(), true, col);
                }
                if let Some(ms) = val["duration_ms"].as_f64() {
                    let d = format!("{ms:.*} ms", if ms.fract().abs() < 0.005 { 0 } else { 2 });
                    kv(ui, "Duration", &d, true, INK_PRIMARY);
                }
                let raw_cats = val["disabled_categories"].as_array().into_iter().flatten();
                let cats: Vec<_> = raw_cats.filter_map(Value::as_str).collect();
                let has_explicit_policy =
                    val.get("danger_mode").is_some() || val.get("disabled_categories").is_some();
                if val["danger_mode"].as_bool() == Some(true) {
                    let msg = "Dangerous Mode (all guardrails skipped)";
                    kv(ui, "Guardrail policy", msg, false, STATUS_DANGER);
                } else if !cats.is_empty() {
                    kv(ui, "Bypassed", &cats.join(", "), true, STATUS_WARN);
                } else if entry.event_type == "ARM"
                    && val["reason"].as_str() == Some("QUOTA_REFUND")
                    && !has_explicit_policy
                {
                    kv(
                        ui,
                        "Guardrail policy",
                        "Policy unspecified",
                        false,
                        INK_MUTED,
                    );
                } else if matches!(entry.event_type.as_str(), "ARM" | "GUARDRAILS_UPDATED") {
                    kv(ui, "Guardrail policy", "Full Protection", false, STATUS_OK);
                }
            });
        if !entry.command.is_empty() {
            ui.add_space(12.0);
            ui.label(meta("Command", INK_SECONDARY).strong());
            ui.add_space(4.0);
            let a = ScrollArea::vertical().id_salt(("audit_cmd_scroll", entry.seq));
            a.max_height(130.0)
                .show(ui, |ui| code_box(ui, &entry.command, 2));
        }
        ui.add_space(10.0);
        let hdr = egui::CollapsingHeader::new(meta("Raw JSON", INK_SECONDARY));
        hdr.id_salt("audit_raw_json_collapse")
            .show(ui, |ui| code_box(ui, &pretty_json(entry), 8));
    });
}

fn code_box(ui: &mut Ui, mut s: &str, rows: usize) {
    let e = TextEdit::multiline(&mut s)
        .desired_rows(rows)
        .desired_width(f32::INFINITY);
    ui.add(e.font(TextStyle::Monospace));
}
fn pretty_json(e: &AuditEntry) -> String {
    e.parsed
        .as_ref()
        .and_then(|v| serde_json::to_string_pretty(v).ok())
        .unwrap_or_else(|| e.raw.clone())
}
fn body(t: &str, c: Color32) -> RichText {
    RichText::new(t).size(TYPE_BODY).color(c)
}
fn meta(t: impl Into<String>, c: Color32) -> RichText {
    RichText::new(t).size(TYPE_META).color(c)
}
fn mono(t: impl Into<String>, c: Color32) -> RichText {
    meta(t, c).monospace()
}
fn paint_dot(ui: &mut Ui, color: Color32, r: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(r * 2.0 + 2.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), r, color);
}
fn severity_colors(sev: Severity) -> (Color32, Color32) {
    match sev {
        Severity::Danger => (STATUS_DANGER, STATUS_DANGER),
        Severity::Warning => (STATUS_WARN, STATUS_WARN),
        Severity::Success => (STATUS_OK, STATUS_OK),
        Severity::Info => (ACCENT, INK_SECONDARY),
        Severity::Neutral => (INK_MUTED, INK_SECONDARY),
    }
}
fn json_str<'a>(e: &'a AuditEntry, k: &str) -> Option<&'a str> {
    e.parsed.as_ref()?[k].as_str().filter(|s| !s.is_empty())
}
fn short_clock_time(e: &AuditEntry) -> &str {
    let t = e.time_short.split_once(' ').map(|(_, c)| c);
    t.filter(|c| !c.is_empty()).unwrap_or(&e.time_short)
}
fn entry_preview_line(e: &AuditEntry) -> Option<String> {
    let cmd = e.command.split_whitespace().collect::<Vec<_>>().join(" ");
    if !cmd.is_empty() {
        return Some(cmd);
    }
    json_str(e, "reason")
        .map(str::to_string)
        .or_else(|| json_str(e, "rule").map(|r| format!("rule: {r}")))
        .or_else(|| json_str(e, "session_id").map(|sid| format!("session {sid}")))
}
fn compact_id(raw: &str, max: usize) -> String {
    if raw.chars().count() <= max || max < 8 {
        return raw.to_string();
    }
    format!("{}…", raw.chars().take(max - 1).collect::<String>())
}

#[cfg(test)]
#[path = "logs_tests.rs"]
mod tests;
