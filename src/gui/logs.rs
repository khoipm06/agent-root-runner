use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, ScrollArea, TextEdit};
use serde_json::{Map, json};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::runtime::run_root_cli;
use super::theme::{
    ACCENT_SELECTION_BG, INK_MUTED, INK_ON_SELECTION, INK_PRIMARY, INK_SECONDARY, STATUS_DANGER,
    STATUS_WARN, SURFACE_HOVER, TYPE_META, secondary_button, section_frame, section_heading,
};
use super::{ControlCenterApp, DaemonSnapshot, StatusNotice};
use crate::audit_view::{AuditEntry, Severity, parse_entries};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFilterMode {
    All,
    Allowed,
    BlockedOrError,
    DangerOrBypass,
    SessionOrPolicy,
}

impl LogFilterMode {
    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Allowed => "Allowed",
            Self::BlockedOrError => "Blocked / Errors",
            Self::DangerOrBypass => "Danger / Bypass",
            Self::SessionOrPolicy => "Session / Policy",
        }
    }
}

#[derive(Default)]
pub struct LogsAsyncData {
    pub loading: bool,
    pub loaded_once: bool,
    pub requires_auth: bool,
    pub entries: Vec<AuditEntry>,
    pub error: Option<String>,
}

pub struct LogsTabState {
    pub data: Arc<Mutex<LogsAsyncData>>,
    pub initialized: bool,
    pub limit: usize,
    pub filter_mode: LogFilterMode,
    pub session_filter: String,
    pub search_query: String,
    pub selected_seq: Option<usize>,
    pub export_path: String,
    pub export_feedback: Option<StatusNotice>,
}

impl Default for LogsTabState {
    fn default() -> Self {
        let default_export = std::env::temp_dir()
            .join("agent-root-runner-audit-export.jsonl")
            .display()
            .to_string();
        Self {
            data: Arc::new(Mutex::new(LogsAsyncData::default())),
            initialized: false,
            limit: 200,
            filter_mode: LogFilterMode::All,
            session_filter: String::new(),
            search_query: String::new(),
            selected_seq: None,
            export_path: default_export,
            export_feedback: None,
        }
    }
}

pub fn entry_matches_filter(
    entry: &AuditEntry,
    mode: LogFilterMode,
    session_filter: &str,
    search_query: &str,
) -> bool {
    let mode_ok = match mode {
        LogFilterMode::All => true,
        LogFilterMode::Allowed => entry.severity == Severity::Success,
        LogFilterMode::BlockedOrError => entry.severity == Severity::Danger,
        LogFilterMode::DangerOrBypass => {
            if let Some(v) = &entry.parsed {
                v["danger_mode"].as_bool() == Some(true)
                    || v["disabled_categories"]
                        .as_array()
                        .is_some_and(|a| !a.is_empty())
                    || entry.event_type == "GUARDRAILS_UPDATED"
            } else {
                false
            }
        }
        LogFilterMode::SessionOrPolicy => matches!(
            entry.event_type.as_str(),
            "ARM"
                | "ARM_EXTEND"
                | "DISARM"
                | "TIMEOUT_LOCK"
                | "QUOTA_LOCK"
                | "QUOTA_REFUND"
                | "GUARDRAILS_UPDATED"
                | "DAEMON_START"
                | "DAEMON_STOP"
        ),
    };
    if !mode_ok {
        return false;
    }

    let sess = session_filter.trim();
    if !sess.is_empty() {
        let entry_sess = entry
            .parsed
            .as_ref()
            .and_then(|v| v["session_id"].as_str())
            .unwrap_or("");
        if !entry_sess.contains(sess) {
            return false;
        }
    }

    let q = search_query.trim().to_ascii_lowercase();
    if !q.is_empty() {
        let hay = entry.raw.to_ascii_lowercase();
        if !hay.contains(&q) {
            return false;
        }
    }
    true
}

pub fn export_filtered_jsonl(entries: &[&AuditEntry], dest: &Path) -> Result<usize, String> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("Cannot create directory: {e}"))?;
    }
    let mut payload = String::new();
    for entry in entries {
        payload.push_str(&entry.raw);
        if !entry.raw.ends_with('\n') {
            payload.push('\n');
        }
    }
    fs::write(dest, payload).map_err(|e| format!("Failed to write {}: {e}", dest.display()))?;
    Ok(entries.len())
}

impl ControlCenterApp {
    pub(crate) fn render_logs_tab(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        if !self.logs.initialized {
            self.logs.initialized = true;
            self.probe_logs_unprivileged(ui.ctx().clone());
        }

        let is_busy = self.is_privileged_busy();
        let (loading, requires_auth, entries, err) = self
            .logs
            .data
            .lock()
            .map(|d| {
                (
                    d.loading,
                    d.requires_auth,
                    d.entries.clone(),
                    d.error.clone(),
                )
            })
            .unwrap_or((false, false, Vec::new(), None));

        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                section_heading(ui, "Audit Log Inspector", None);
                ui.add_space(12.0);
                ui.label(RichText::new("Tail:").size(TYPE_META).color(INK_SECONDARY));
                ui.add(
                    egui::DragValue::new(&mut self.logs.limit)
                        .range(20..=2000)
                        .speed(10.0),
                );
                let load_label = if requires_auth && entries.is_empty() {
                    "Authenticate & Load"
                } else {
                    "Refresh"
                };
                if secondary_button(ui, load_label, snap.online && !loading && !is_busy) {
                    self.refresh_logs(ui.ctx().clone());
                }
                if loading {
                    ui.spinner();
                    if secondary_button(ui, "Cancel", true) {
                        self.auth.cancel();
                    }
                }

                if let Some(active_sid) = &snap.session_id {
                    let filtering_active = self.logs.session_filter == *active_sid;
                    let btn_label = if filtering_active {
                        "Clear session filter"
                    } else {
                        "Filter active session"
                    };
                    if secondary_button(ui, btn_label, true) {
                        if filtering_active {
                            self.logs.session_filter.clear();
                        } else {
                            self.logs.session_filter = active_sid.clone();
                        }
                    }
                }
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                for mode in [
                    LogFilterMode::All,
                    LogFilterMode::Allowed,
                    LogFilterMode::BlockedOrError,
                    LogFilterMode::DangerOrBypass,
                    LogFilterMode::SessionOrPolicy,
                ] {
                    let selected = self.logs.filter_mode == mode;
                    if ui.selectable_label(selected, mode.label()).clicked() {
                        self.logs.filter_mode = mode;
                    }
                }
            });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Session:")
                        .size(TYPE_META)
                        .color(INK_SECONDARY),
                );
                ui.add(
                    TextEdit::singleline(&mut self.logs.session_filter)
                        .desired_width(150.0)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("session id prefix"),
                );
                ui.add_space(10.0);
                ui.label(
                    RichText::new("Search:")
                        .size(TYPE_META)
                        .color(INK_SECONDARY),
                );
                ui.add(
                    TextEdit::singleline(&mut self.logs.search_query)
                        .desired_width(260.0)
                        .hint_text("command, rule, uid..."),
                );
            });

            if let Some(e) = err {
                ui.add_space(6.0);
                ui.label(RichText::new(e).color(STATUS_DANGER));
            }
        });

        ui.add_space(8.0);

        let filtered: Vec<&AuditEntry> = entries
            .iter()
            .filter(|e| {
                entry_matches_filter(
                    e,
                    self.logs.filter_mode,
                    &self.logs.session_filter,
                    &self.logs.search_query,
                )
            })
            .collect();

        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("{} of {} entries", filtered.len(), entries.len()))
                    .size(TYPE_META)
                    .color(INK_MUTED),
            );
            ui.separator();
            ui.label(
                RichText::new("Export:")
                    .size(TYPE_META)
                    .color(INK_SECONDARY),
            );
            let export_w = (ui.available_width() - 135.0).clamp(160.0, 380.0);
            ui.add(
                TextEdit::singleline(&mut self.logs.export_path)
                    .desired_width(export_w)
                    .font(egui::TextStyle::Monospace),
            );
            if secondary_button(ui, "Export JSONL", !filtered.is_empty()) {
                let dest = Path::new(self.logs.export_path.trim());
                match export_filtered_jsonl(&filtered, dest) {
                    Ok(n) => {
                        self.logs.export_feedback = Some(StatusNotice::new(
                            format!("Wrote {n} records to {}", dest.display()),
                            false,
                        ));
                    }
                    Err(e) => {
                        self.logs.export_feedback = Some(StatusNotice::new(e, true));
                    }
                }
            }
            let now = Instant::now();
            if let Some(notice) = self.logs.export_feedback.as_ref() {
                if let Some(rem) = notice.remaining(now) {
                    ui.ctx().request_repaint_after(rem);
                    ui.label(
                        RichText::new(&notice.text)
                            .size(TYPE_META)
                            .color(if notice.is_err {
                                STATUS_DANGER
                            } else {
                                INK_SECONDARY
                            }),
                    );
                } else {
                    self.logs.export_feedback = None;
                }
            }
        });

        ui.add_space(8.0);

        let selected_entry = self
            .logs
            .selected_seq
            .and_then(|seq| filtered.iter().copied().find(|e| e.seq == seq))
            .or_else(|| filtered.first().copied());
        let pane_scroll_h = (ui.available_height() - 42.0).max(150.0);

        ui.columns(2, |cols| {
            section_frame().show(&mut cols[0], |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Events").strong().color(INK_PRIMARY));
                ui.add_space(6.0);
                ScrollArea::vertical()
                    .id_salt("audit_entries_scroll")
                    .max_height(pane_scroll_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if filtered.is_empty() {
                            ui.label(
                                RichText::new("No entries match the current filter.")
                                    .color(INK_MUTED),
                            );
                        }
                        for (idx, entry) in filtered.iter().enumerate() {
                            if idx > 0 {
                                ui.separator();
                            }
                            let is_sel = selected_entry.is_some_and(|s| s.seq == entry.seq);
                            let sev_col = if is_sel
                                && matches!(entry.severity, Severity::Info | Severity::Neutral)
                            {
                                INK_ON_SELECTION
                            } else {
                                severity_ink(entry.severity)
                            };
                            let meta_col = if is_sel { INK_ON_SELECTION } else { INK_MUTED };
                            let badge_col = if is_sel {
                                INK_ON_SELECTION
                            } else {
                                INK_SECONDARY
                            };
                            let row_fill = if is_sel {
                                ACCENT_SELECTION_BG
                            } else {
                                egui::Color32::TRANSPARENT
                            };
                            let resp = Frame::NONE
                                .fill(row_fill)
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(8, 5))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&entry.time_short)
                                                .monospace()
                                                .size(TYPE_META)
                                                .color(meta_col),
                                        );
                                        ui.label(
                                            RichText::new(&entry.event_type)
                                                .size(TYPE_META)
                                                .strong()
                                                .color(sev_col),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                ui.label(
                                                    RichText::new(&entry.status_badge)
                                                        .monospace()
                                                        .size(TYPE_META)
                                                        .color(badge_col),
                                                );
                                            },
                                        );
                                    });
                                    if !entry.command.is_empty() {
                                        let preview: String =
                                            entry.command.chars().take(72).collect();
                                        ui.label(
                                            RichText::new(preview)
                                                .monospace()
                                                .size(TYPE_META)
                                                .color(INK_PRIMARY),
                                        );
                                    }
                                })
                                .response
                                .interact(egui::Sense::click());
                            if resp.hovered() && !is_sel {
                                ui.painter().rect_stroke(
                                    resp.rect,
                                    CornerRadius::same(4),
                                    egui::Stroke::new(1.0_f32, SURFACE_HOVER),
                                    egui::StrokeKind::Inside,
                                );
                            }
                            if resp.clicked() {
                                self.logs.selected_seq = Some(entry.seq);
                            }
                        }
                    });
            });

            section_frame().show(&mut cols[1], |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Selected Record").strong().color(INK_PRIMARY));
                ui.add_space(6.0);
                if let Some(entry) = selected_entry {
                    render_entry_detail(ui, entry, pane_scroll_h);
                } else {
                    ui.label(RichText::new("Select an audit event to inspect.").color(INK_MUTED));
                }
            });
        });
    }

    pub(crate) fn probe_logs_unprivileged(&mut self, ctx: egui::Context) {
        let data = Arc::clone(&self.logs.data);
        if let Ok(mut guard) = data.lock() {
            if guard.loading {
                return;
            }
            guard.loading = true;
            guard.error = None;
        }
        let socket = self.socket.clone();
        let limit = self.logs.limit;
        std::thread::spawn(move || {
            let mut params = Map::new();
            params.insert("limit".into(), json!(limit));
            let res = crate::rpc::rpc(&socket, "logs", params, Duration::from_secs(5));
            if let Ok(mut guard) = data.lock() {
                guard.loading = false;
                match res {
                    Ok(resp) if resp.get("error").is_none() => {
                        let lines: Vec<String> = resp["result"]["lines"]
                            .as_array()
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default();
                        guard.entries = parse_entries(lines);
                        guard.loaded_once = true;
                        guard.requires_auth = false;
                    }
                    Ok(resp) if resp["error"]["code"].as_i64() == Some(-32003) => {
                        // Do not auto-spawn pkexec on tab switch; wait for explicit user click.
                        guard.requires_auth = true;
                    }
                    Ok(resp) => {
                        guard.error = Some(
                            resp["error"]["message"]
                                .as_str()
                                .unwrap_or("Failed to query logs")
                                .to_string(),
                        );
                    }
                    Err(e) => {
                        guard.error = Some(format!("Cannot reach daemon for logs: {e}"));
                    }
                }
            }
            ctx.request_repaint();
        });
    }

    pub(crate) fn refresh_logs(&mut self, ctx: egui::Context) {
        let data = Arc::clone(&self.logs.data);
        let fb = Arc::clone(&self.feedback);
        if let Ok(guard) = data.lock()
            && guard.loading
        {
            return;
        }
        if let Ok(mut guard) = fb.lock()
            && !guard.try_begin_privileged("Loading audit logs (administrator authorization)...")
        {
            return;
        }
        if let Ok(mut guard) = data.lock() {
            guard.loading = true;
            guard.error = None;
        }
        ctx.request_repaint();

        let socket = self.socket.clone();
        let auth = self.auth.clone();
        let limit = self.logs.limit;

        std::thread::spawn(move || {
            let mut params = Map::new();
            params.insert("limit".into(), json!(limit));
            let lines_res: Result<Vec<String>, String> =
                match crate::rpc::rpc(&socket, "logs", params, Duration::from_secs(8)) {
                    Ok(resp) if resp.get("error").is_none() => {
                        let vec = resp["result"]["lines"]
                            .as_array()
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default();
                        Ok(vec)
                    }
                    Ok(resp) if resp["error"]["code"].as_i64() == Some(-32003) => run_root_cli(
                        &auth,
                        &socket,
                        &[
                            "log".into(),
                            "--json".into(),
                            "--limit".into(),
                            limit.to_string(),
                        ],
                    )
                    .map(|out| {
                        out.lines()
                            .map(str::trim)
                            .filter(|l| !l.is_empty())
                            .map(str::to_string)
                            .collect()
                    }),
                    Ok(resp) => Err(resp["error"]["message"]
                        .as_str()
                        .unwrap_or("Failed to query logs")
                        .to_string()),
                    Err(e) => Err(format!("Cannot reach daemon for logs: {e}")),
                };

            let status_notice = match &lines_res {
                Ok(lines) => Some((format!("Loaded {} audit records.", lines.len()), false)),
                Err(e) => Some((e.clone(), true)),
            };
            if let Ok(mut guard) = data.lock() {
                guard.loading = false;
                match lines_res {
                    Ok(lines) => {
                        guard.entries = parse_entries(lines);
                        guard.loaded_once = true;
                        guard.requires_auth = false;
                    }
                    Err(e) => {
                        guard.error = Some(e);
                    }
                }
            }
            if let Ok(mut guard) = fb.lock() {
                guard.finish_privileged(status_notice);
            }
            ctx.request_repaint();
        });
    }
}

fn severity_ink(sev: Severity) -> egui::Color32 {
    match sev {
        Severity::Danger => STATUS_DANGER,
        Severity::Warning => STATUS_WARN,
        Severity::Success => INK_PRIMARY,
        Severity::Info | Severity::Neutral => INK_SECONDARY,
    }
}

fn render_entry_detail(ui: &mut egui::Ui, entry: &AuditEntry, max_h: f32) {
    ScrollArea::vertical()
        .id_salt("audit_detail_scroll")
        .max_height(max_h)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if let Some(val) = &entry.parsed {
                egui::Grid::new("audit_kv_grid")
                    .num_columns(2)
                    .spacing([14.0, 4.0])
                    .show(ui, |ui| {
                        for (label, key, is_mono) in [
                            ("Timestamp", "timestamp", true),
                            ("Event", "event_type", true),
                            ("Session ID", "session_id", true),
                            ("Decision", "decision", false),
                            ("Rule", "rule", true),
                            ("Category", "category", true),
                            ("Reason", "reason", false),
                            ("Workdir", "workdir", true),
                        ] {
                            if let Some(s) = val[key].as_str().filter(|s| !s.is_empty()) {
                                ui.label(RichText::new(label).size(TYPE_META).color(INK_MUTED));
                                let txt = RichText::new(s).size(TYPE_META).color(INK_PRIMARY);
                                if is_mono {
                                    ui.label(txt.monospace());
                                } else {
                                    ui.label(txt);
                                }
                                ui.end_row();
                            }
                        }
                        ui.label(RichText::new("Caller").size(TYPE_META).color(INK_MUTED));
                        ui.label(
                            RichText::new(&entry.uid_pid)
                                .monospace()
                                .size(TYPE_META)
                                .color(INK_PRIMARY),
                        );
                        ui.end_row();

                        if let Some(code) = val["exit_code"].as_i64() {
                            ui.label(RichText::new("Exit code").size(TYPE_META).color(INK_MUTED));
                            ui.label(
                                RichText::new(code.to_string())
                                    .monospace()
                                    .size(TYPE_META)
                                    .color(if code == 0 {
                                        INK_PRIMARY
                                    } else {
                                        STATUS_DANGER
                                    }),
                            );
                            ui.end_row();
                        }
                        if let Some(ms) = val["duration_ms"].as_f64() {
                            let dur_txt = if ms.fract().abs() < 0.005 {
                                format!("{ms:.0} ms")
                            } else {
                                format!("{ms:.2} ms")
                            };
                            ui.label(RichText::new("Duration").size(TYPE_META).color(INK_MUTED));
                            ui.label(
                                RichText::new(dur_txt)
                                    .monospace()
                                    .size(TYPE_META)
                                    .color(INK_PRIMARY),
                            );
                            ui.end_row();
                        }
                        if val["danger_mode"].as_bool() == Some(true) {
                            ui.label(RichText::new("Policy").size(TYPE_META).color(INK_MUTED));
                            ui.label(
                                RichText::new("Dangerous Mode")
                                    .size(TYPE_META)
                                    .color(STATUS_DANGER),
                            );
                            ui.end_row();
                        } else if let Some(arr) = val["disabled_categories"]
                            .as_array()
                            .filter(|a| !a.is_empty())
                        {
                            let cats: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
                            ui.label(RichText::new("Bypassed").size(TYPE_META).color(INK_MUTED));
                            ui.label(
                                RichText::new(cats.join(", "))
                                    .monospace()
                                    .size(TYPE_META)
                                    .color(STATUS_WARN),
                            );
                            ui.end_row();
                        }
                    });

                if !entry.command.is_empty() {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Command")
                                .size(TYPE_META)
                                .color(INK_SECONDARY),
                        );
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(entry.command.clone());
                        }
                    });
                    let mut cmd_ref = entry.command.as_str();
                    ui.add(
                        TextEdit::multiline(&mut cmd_ref)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                }

                ui.add_space(6.0);
                ui.collapsing("Raw JSON", |ui| {
                    let pretty =
                        serde_json::to_string_pretty(val).unwrap_or_else(|_| entry.raw.clone());
                    let mut raw_ref = pretty.as_str();
                    ui.add(
                        TextEdit::multiline(&mut raw_ref)
                            .desired_rows(8)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                });
            } else {
                let mut raw_ref = entry.raw.as_str();
                ui.add(
                    TextEdit::multiline(&mut raw_ref)
                        .desired_rows(6)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_view::parse_single_entry;

    #[test]
    fn log_filters_match_severity_danger_and_session_id_and_export_jsonl() {
        let e1 = parse_single_entry(
            r#"{"timestamp":"2026-12-01T10:00:00Z","event_type":"GUARDRAIL_BLOCKED","session_id":"sess-alpha","decision":"BLOCKED","command":"rm -rf /"}"#
                .to_string(),
        );
        let e2 = parse_single_entry(
            r#"{"timestamp":"2026-12-01T10:01:00Z","event_type":"EXEC_RESULT","session_id":"sess-beta","exit_code":0,"danger_mode":true,"command":"id"}"#
                .to_string(),
        );
        assert!(entry_matches_filter(
            &e1,
            LogFilterMode::BlockedOrError,
            "alpha",
            "rm -rf"
        ));
        assert!(!entry_matches_filter(
            &e1,
            LogFilterMode::BlockedOrError,
            "beta",
            ""
        ));
        assert!(entry_matches_filter(
            &e2,
            LogFilterMode::DangerOrBypass,
            "",
            ""
        ));

        let e3 = parse_single_entry(
            r#"{"timestamp":"2026-12-01T10:02:00Z","event_type":"TIMEOUT_LOCK","session_id":"sess-beta","reason":"TIMEOUT_EXPIRED"}"#
                .to_string(),
        );
        assert!(entry_matches_filter(
            &e3,
            LogFilterMode::SessionOrPolicy,
            "beta",
            ""
        ));

        let tmp =
            std::env::temp_dir().join(format!("arr-log-export-{}.jsonl", uuid::Uuid::new_v4()));
        let refs = vec![&e1, &e2];
        let count = export_filtered_jsonl(&refs, &tmp).unwrap();
        assert_eq!(count, 2);
        let written = std::fs::read_to_string(&tmp).unwrap();
        assert_eq!(written.lines().count(), 2);
        let _ = std::fs::remove_file(&tmp);
    }
}
