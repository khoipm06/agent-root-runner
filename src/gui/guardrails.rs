use eframe::egui::{
    self, Align, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
};

use super::theme::{
    BORDER_STRONG, INK_MUTED, INK_PRIMARY, INK_SECONDARY, STATUS_DANGER, STATUS_WARN,
    SURFACE_PANEL, TYPE_BODY, TYPE_HEADING, TYPE_META, compact_secondary_button, danger_button,
    primary_button, secondary_button, section_frame, section_heading, status_dot_label,
};
use super::{ControlCenterApp, DaemonSnapshot, PendingRiskyAction};
use crate::guardrails::{CategoryInfo, GUARDRAIL_CATEGORIES};

pub(crate) fn category_matches_filter(
    cat: &CategoryInfo,
    query: &str,
    bypassed_only: bool,
    is_bypassed: bool,
) -> bool {
    if bypassed_only && !is_bypassed {
        return false;
    }
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    cat.id.to_lowercase().contains(&q)
        || cat.title.to_lowercase().contains(&q)
        || cat.description.to_lowercase().contains(&q)
}

impl ControlCenterApp {
    pub(super) fn render_guardrails_tab(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        let can_edit_policy =
            !snap.armed || (snap.policy_known && self.staged_policy_generation.is_some());
        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_heading(
                ui,
                "Protection Policy & Dangerous Mode",
                Some(
                    "Dangerous Mode skips all 13 AST categories, environment variable filters (PATH, LD_LIBRARY_PATH, PYTHONPATH, ...), \
                     and child resource caps (RLIMIT_FSIZE, RLIMIT_CPU, RLIMIT_NOFILE, RLIMIT_NPROC). Resets automatically on disarm, expiry, or restart.",
                ),
            );

            if snap.armed && !can_edit_policy {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Guardrail policy for the active session is unavailable; waiting for daemon refresh before enabling edits.",
                    )
                    .size(TYPE_META)
                    .color(STATUS_WARN),
                );
            }

            ui.add_space(10.0);
            ui.add_enabled_ui(can_edit_policy, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let mut danger_toggle = self.staged_danger_mode;
                    let danger_color = if danger_toggle {
                        STATUS_DANGER
                    } else {
                        INK_PRIMARY
                    };
                    if ui
                        .checkbox(
                            &mut danger_toggle,
                            RichText::new("Dangerous Mode — skip all guardrails")
                                .strong()
                                .color(danger_color),
                        )
                        .changed()
                    {
                        self.staged_danger_mode = danger_toggle;
                        if danger_toggle {
                            self.staged_disabled.clear();
                        }
                        self.recompute_dirty(snap);
                    }

                    ui.add_space(8.0);
                    if secondary_button(
                        ui,
                        "Restore Full Protection",
                        self.staged_danger_mode || !self.staged_disabled.is_empty(),
                    ) {
                        self.staged_danger_mode = false;
                        self.staged_disabled.clear();
                        self.recompute_dirty(snap);
                    }

                    if secondary_button(ui, "Preset: Scripts & Systemd Units", true) {
                        self.staged_danger_mode = false;
                        self.staged_disabled.clear();
                        self.staged_disabled.insert("evasion".into());
                        self.staged_disabled.insert("persistence_tamper".into());
                        self.recompute_dirty(snap);
                    }
                });
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Filter:").size(TYPE_META).color(INK_SECONDARY));
                let search_w = (ui.available_width() - 230.0).clamp(160.0, 280.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.guardrail_search)
                        .hint_text("Search category id, title, or rule scope...")
                        .desired_width(search_w),
                );
                ui.checkbox(&mut self.guardrail_bypassed_only, "Bypassed only");
                if (!self.guardrail_search.is_empty() || self.guardrail_bypassed_only)
                    && compact_secondary_button(ui, "Reset filter", true)
                {
                    self.guardrail_search.clear();
                    self.guardrail_bypassed_only = false;
                }
            });

            let is_busy = self.is_privileged_busy();
            if snap.armed && can_edit_policy && self.guardrail_edits_dirty {
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    status_dot_label(
                        ui,
                        STATUS_WARN,
                        "Unapplied policy changes for active session",
                        INK_PRIMARY,
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(snap.online && !is_busy, primary_button("Apply Policy"))
                            .clicked()
                        {
                            self.request_guardrails_update(snap);
                        }
                        if secondary_button(ui, "Discard", !is_busy) {
                            self.staged_danger_mode = snap.danger_mode;
                            self.staged_disabled = snap.disabled_categories.clone();
                            self.staged_policy_generation = snap.policy_generation;
                            self.guardrail_edits_dirty = false;
                        }
                    });
                });
            } else if !snap.armed && (self.staged_danger_mode || !self.staged_disabled.is_empty()) {
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let btn = if self.staged_danger_mode {
                        danger_button("Arm Session with Dangerous Mode...")
                    } else {
                        primary_button("Arm Session with Selected Policy...")
                    };
                    if ui.add_enabled(snap.online && !is_busy, btn).clicked() {
                        let args = self.build_custom_arm_base_args();
                        self.request_arm(snap, args);
                    }
                    ui.label(
                        RichText::new("Uses bounds from Session tab.")
                            .size(TYPE_META)
                            .color(INK_MUTED),
                    );
                });
            }
        });

        ui.add_space(12.0);

        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical()
                .id_salt("guardrails_categories_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let mut first = true;
                    for cat in GUARDRAIL_CATEGORIES {
                        let policy_unknown = snap.armed && !can_edit_policy;
                        let is_bypassed = !policy_unknown
                            && (self.staged_danger_mode || self.staged_disabled.contains(cat.id));
                        if !category_matches_filter(
                            cat,
                            &self.guardrail_search,
                            self.guardrail_bypassed_only && !policy_unknown,
                            is_bypassed,
                        ) {
                            continue;
                        }
                        if !first {
                            ui.add_space(4.0);
                            ui.separator();
                            ui.add_space(4.0);
                        }
                        first = false;

                        ui.horizontal(|ui| {
                            if policy_unknown {
                                ui.label(
                                    RichText::new(cat.title)
                                        .size(TYPE_BODY)
                                        .strong()
                                        .color(INK_SECONDARY),
                                );
                            } else {
                                let mut protected = !is_bypassed;
                                let changed = ui
                                    .checkbox(
                                        &mut protected,
                                        RichText::new(cat.title)
                                            .size(TYPE_BODY)
                                            .strong()
                                            .color(INK_PRIMARY),
                                    )
                                    .changed();
                                if changed {
                                    if protected {
                                        if self.staged_danger_mode {
                                            self.staged_danger_mode = false;
                                            self.staged_disabled = GUARDRAIL_CATEGORIES
                                                .iter()
                                                .filter(|c| c.id != cat.id)
                                                .map(|c| c.id.to_string())
                                                .collect();
                                        } else {
                                            self.staged_disabled.remove(cat.id);
                                        }
                                    } else {
                                        self.staged_disabled.insert(cat.id.to_string());
                                        if self.staged_disabled.len() == GUARDRAIL_CATEGORIES.len()
                                        {
                                            self.staged_danger_mode = true;
                                            self.staged_disabled.clear();
                                        }
                                    }
                                    self.recompute_dirty(snap);
                                }
                            }

                            ui.monospace(RichText::new(cat.id).size(TYPE_META).color(INK_MUTED));

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if policy_unknown {
                                    ui.label(
                                        RichText::new("Unknown")
                                            .size(TYPE_META)
                                            .strong()
                                            .color(STATUS_WARN),
                                    );
                                } else if is_bypassed {
                                    let col = if self.staged_danger_mode {
                                        STATUS_DANGER
                                    } else {
                                        STATUS_WARN
                                    };
                                    ui.label(
                                        RichText::new("Bypassed")
                                            .size(TYPE_META)
                                            .strong()
                                            .color(col),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new("Active").size(TYPE_META).color(INK_MUTED),
                                    );
                                }
                            });
                        });
                        ui.label(
                            RichText::new(cat.description)
                                .size(TYPE_META)
                                .color(INK_SECONDARY),
                        );
                    }
                    if first {
                        ui.label(
                            RichText::new("No guardrail categories match the current filter.")
                                .color(INK_MUTED),
                        );
                    }
                });
        });
    }
}

pub(crate) fn policy_non_ast_warnings(
    policy: &crate::guardrails::GuardrailPolicy,
) -> Vec<&'static str> {
    let mut normalized = policy.clone();
    normalized.normalize();
    let mut warnings = Vec::new();
    if normalized.disable_all {
        warnings.push(
            "All 13 AST categories, environment variable filters, and child resource limits will be skipped.",
        );
        warnings.push("Command timeouts can run up to 24 hours instead of 1 hour.");
        return warnings;
    }
    if normalized.bypasses_rlimits() {
        warnings.push(
            "Disabling 'resource' also removes child resource limits (RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NOFILE, RLIMIT_NPROC).",
        );
    }
    if normalized.bypasses_env_blacklist() {
        warnings.push(
            "Disabling both 'evasion' and 'linker' also bypasses the environment variable blacklist (except PATH, BASH_ENV, and ENV).",
        );
    }
    warnings
}

impl ControlCenterApp {
    pub(super) fn render_risk_warning_modal(&mut self, ctx: &egui::Context) {
        let Some(action) = self.pending_risky.clone() else {
            return;
        };

        let (raw_danger_mode, raw_disabled) = match &action {
            PendingRiskyAction::Arm {
                danger_mode,
                disabled,
                ..
            } => (*danger_mode, disabled.clone()),
            PendingRiskyAction::UpdateGuardrails {
                danger_mode,
                disabled,
                ..
            } => (*danger_mode, disabled.clone()),
        };
        let mut effective = crate::guardrails::GuardrailPolicy {
            disable_all: raw_danger_mode,
            disabled_categories: raw_disabled,
        };
        effective.normalize();
        let danger_mode = effective.disable_all;
        let warnings = policy_non_ast_warnings(&effective);

        egui::Window::new("Confirm Guardrail Override")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .fixed_size([460.0, 0.0])
            .frame(
                Frame::NONE
                    .fill(SURFACE_PANEL)
                    .stroke(Stroke::new(1.0_f32, BORDER_STRONG))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                if danger_mode {
                    ui.label(
                        RichText::new("Enable Dangerous Mode for this session?")
                            .size(TYPE_HEADING)
                            .strong()
                            .color(INK_PRIMARY),
                    );
                } else {
                    let list: Vec<&str> = effective
                        .disabled_categories
                        .iter()
                        .map(String::as_str)
                        .collect();
                    ui.label(
                        RichText::new(format!(
                            "Bypass {} category(ies): {}",
                            list.len(),
                            list.join(", ")
                        ))
                        .size(TYPE_HEADING)
                        .strong()
                        .color(INK_PRIMARY),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "Selected safety categories will not block root commands during this session.",
                        )
                        .color(INK_SECONDARY),
                    );
                }
                for warn in &warnings {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(*warn).color(if danger_mode {
                            INK_SECONDARY
                        } else {
                            STATUS_WARN
                        }),
                    );
                }

                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Protection resets automatically on disarm, session expiry, or daemon restart.",
                    )
                    .size(TYPE_META)
                    .color(INK_MUTED),
                );

                ui.add_space(12.0);
                ui.checkbox(
                    &mut self.risk_acknowledged_checkbox,
                    RichText::new(
                        "I accept responsibility for commands executed during this session.",
                    )
                    .color(INK_PRIMARY),
                );

                ui.add_space(14.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let confirm_btn = if danger_mode {
                        danger_button("Confirm & Apply")
                    } else {
                        primary_button("Confirm & Apply")
                    };
                    let can_confirm =
                        self.risk_acknowledged_checkbox && !self.is_privileged_busy();
                    if ui.add_enabled(can_confirm, confirm_btn).clicked() {
                        self.pending_risky = None;
                        self.risk_acknowledged_checkbox = false;
                        self.execute_confirmed_risky_action(action);
                    }
                    if secondary_button(ui, "Cancel", true) {
                        self.pending_risky = None;
                        self.risk_acknowledged_checkbox = false;
                    }
                });
            });
    }

    pub(crate) fn recompute_dirty(&mut self, snap: &DaemonSnapshot) {
        if snap.armed {
            self.guardrail_edits_dirty = self.staged_danger_mode != snap.danger_mode
                || self.staged_disabled != snap.disabled_categories;
        }
    }
}
