use eframe::egui::{self, RichText, ScrollArea};

use super::theme::{
    INK_MUTED, INK_PRIMARY, INK_SECONDARY, STATUS_DANGER, STATUS_WARN, TYPE_META, danger_button,
    format_seconds, primary_button, secondary_button, section_frame, section_heading,
};
use super::{ActiveTab, ArmLimitMode, ControlCenterApp, DaemonSnapshot, ExtendMode};

impl ControlCenterApp {
    pub(super) fn render_session_tab(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        ScrollArea::vertical()
            .id_salt("session_tab_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if snap.armed {
                    self.render_armed_session_view(ui, snap);
                } else {
                    self.render_disarmed_session_view(ui, snap);
                }
            });
    }

    fn render_disarmed_session_view(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        let has_staged_bypass = self.staged_danger_mode || !self.staged_disabled.is_empty();

        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_heading(
                ui,
                "Quick Presets",
                Some(if has_staged_bypass {
                    "Presets below apply your staged Guardrail / Dangerous Mode override after confirmation."
                } else {
                    "Start a bounded root execution window with all 13 OS safety guardrails active."
                }),
            );
            ui.add_space(12.0);

            ui.label(RichText::new("By duration (unlimited commands)").size(TYPE_META).color(INK_SECONDARY));
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                for (label, secs) in [
                    ("5 min", 300u64),
                    ("15 min", 900),
                    ("30 min", 1800),
                    ("1 hour", 3600),
                ] {
                    if secondary_button(ui, label, snap.online) {
                        self.request_arm(vec!["--duration".into(), secs.to_string()]);
                    }
                }
            });

            ui.add_space(10.0);
            ui.label(RichText::new("By command quota (no time expiration)").size(TYPE_META).color(INK_SECONDARY));
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                for (label, q) in [
                    ("5 commands", 5u64),
                    ("10 commands", 10),
                    ("25 commands", 25),
                    ("Unlimited (Forever)", 0),
                ] {
                    if secondary_button(ui, label, snap.online) {
                        if q == 0 {
                            self.request_arm(vec!["--forever".into()]);
                        } else {
                            self.request_arm(vec![
                                "--forever".into(),
                                "--quota".into(),
                                q.to_string(),
                            ]);
                        }
                    }
                }
            });
        });

        ui.add_space(14.0);

        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_heading(
                ui,
                "Custom Session",
                Some(
                    "Combine duration and command quota limits with an initial protection policy.",
                ),
            );
            ui.add_space(12.0);

            egui::Grid::new("custom_session_form")
                .num_columns(2)
                .spacing([20.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Limit mode").color(INK_SECONDARY));
                    ui.horizontal_wrapped(|ui| {
                        ui.selectable_value(
                            &mut self.arm_limit_mode,
                            ArmLimitMode::DurationOnly,
                            "Duration",
                        );
                        ui.selectable_value(
                            &mut self.arm_limit_mode,
                            ArmLimitMode::QuotaOnly,
                            "Quota",
                        );
                        ui.selectable_value(
                            &mut self.arm_limit_mode,
                            ArmLimitMode::DurationAndQuota,
                            "Duration + Quota",
                        );
                        ui.selectable_value(
                            &mut self.arm_limit_mode,
                            ArmLimitMode::Forever,
                            "Forever",
                        );
                    });
                    ui.end_row();

                    ui.label(RichText::new("Bounds").color(INK_SECONDARY));
                    match self.arm_limit_mode {
                        ArmLimitMode::DurationOnly => {
                            ui.horizontal(|ui| {
                                ui.add(egui::DragValue::new(&mut self.arm_minutes).range(1..=1440));
                                ui.label(RichText::new("minutes").color(INK_SECONDARY));
                            });
                        }
                        ArmLimitMode::QuotaOnly => {
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::DragValue::new(&mut self.arm_quota).range(1..=100_000),
                                );
                                ui.label(
                                    RichText::new("commands (no time limit)").color(INK_SECONDARY),
                                );
                            });
                        }
                        ArmLimitMode::DurationAndQuota => {
                            ui.horizontal(|ui| {
                                ui.add(egui::DragValue::new(&mut self.arm_minutes).range(1..=1440));
                                ui.label(RichText::new("minutes,").color(INK_SECONDARY));
                                ui.add_space(6.0);
                                ui.add(
                                    egui::DragValue::new(&mut self.arm_quota).range(1..=100_000),
                                );
                                ui.label(RichText::new("commands").color(INK_SECONDARY));
                            });
                        }
                        ArmLimitMode::Forever => {
                            ui.label(
                                RichText::new(
                                    "Remains armed until manually disarmed or daemon restarts.",
                                )
                                .color(INK_MUTED),
                            );
                        }
                    }
                    ui.end_row();

                    ui.label(RichText::new("Protection").color(INK_SECONDARY));
                    ui.horizontal_wrapped(|ui| {
                        let is_safe = !self.staged_danger_mode && self.staged_disabled.is_empty();
                        if ui.selectable_label(is_safe, "Full Protection").clicked() {
                            self.staged_danger_mode = false;
                            self.staged_disabled.clear();
                        }
                        let is_partial =
                            !self.staged_danger_mode && !self.staged_disabled.is_empty();
                        if ui
                            .selectable_label(
                                is_partial,
                                format!("Custom Bypass ({} off)", self.staged_disabled.len()),
                            )
                            .clicked()
                        {
                            self.staged_danger_mode = false;
                            self.active_tab = ActiveTab::Guardrails;
                        }
                        if ui
                            .selectable_label(self.staged_danger_mode, "Dangerous Mode")
                            .clicked()
                        {
                            self.staged_danger_mode = true;
                        }
                        ui.add_space(6.0);
                        if ui.link("Edit categories").clicked() {
                            self.active_tab = ActiveTab::Guardrails;
                        }
                    });
                    ui.end_row();
                });

            ui.add_space(14.0);
            let btn = if self.staged_danger_mode {
                danger_button("Arm Session (Dangerous Mode)...")
            } else if !self.staged_disabled.is_empty() {
                primary_button("Arm Session (Custom Bypass)...")
            } else {
                primary_button("Arm Session")
            };

            if ui.add_enabled(snap.online, btn).clicked() {
                let args = self.build_custom_arm_base_args();
                self.request_arm(args);
            }
        });
    }

    fn render_armed_session_view(&mut self, ui: &mut egui::Ui, snap: &DaemonSnapshot) {
        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_heading(ui, "Active Session", None);
            ui.add_space(10.0);

            egui::Grid::new("active_session_grid")
                .num_columns(2)
                .spacing([24.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Session ID").color(INK_SECONDARY));
                    ui.monospace(snap.session_id.as_deref().unwrap_or("-"));
                    ui.end_row();

                    ui.label(RichText::new("Time remaining").color(INK_SECONDARY));
                    if snap.forever {
                        ui.label(RichText::new("Unlimited (forever)").color(INK_PRIMARY));
                    } else {
                        let rem = snap.remaining_sec_display.unwrap_or(0);
                        let total = snap.duration_seconds.unwrap_or(1).max(1);
                        let frac = (rem as f32 / total as f32).clamp(0.0, 1.0);
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .desired_width(240.0)
                                .text(format!("{} / {}", format_seconds(rem), format_seconds(total))),
                        );
                    }
                    ui.end_row();

                    ui.label(RichText::new("Command quota").color(INK_SECONDARY));
                    match (snap.quota_remaining, snap.quota_limit) {
                        (Some(left), Some(limit)) => {
                            let frac = (left as f32 / limit.max(1) as f32).clamp(0.0, 1.0);
                            ui.add(
                                egui::ProgressBar::new(frac)
                                    .desired_width(240.0)
                                    .text(format!("{left} / {limit} remaining")),
                            );
                        }
                        _ => {
                            ui.label(RichText::new("Unlimited").color(INK_PRIMARY));
                        }
                    }
                    ui.end_row();

                    ui.label(RichText::new("Commands run").color(INK_SECONDARY));
                    ui.label(
                        RichText::new(format!(
                            "{} this session   ·   {} lifetime",
                            snap.commands_executed, snap.lifetime_commands
                        ))
                        .color(INK_PRIMARY),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Protection").color(INK_SECONDARY));
                    ui.horizontal(|ui| {
                        if snap.danger_mode {
                            ui.label(
                                RichText::new("Dangerous Mode — all guardrails, env filters, and child rlimits skipped")
                                    .color(STATUS_DANGER),
                            );
                        } else if snap.partial_bypass {
                            ui.label(
                                RichText::new(format!(
                                    "Partial bypass — {} of 13 categories disabled",
                                    snap.disabled_categories.len()
                                ))
                                .color(STATUS_WARN),
                            );
                        } else {
                            ui.label(
                                RichText::new("Full Protection — all 13 guardrail categories active")
                                    .color(INK_PRIMARY),
                            );
                        }
                        ui.add_space(6.0);
                        if ui.link("Configure").clicked() {
                            self.active_tab = ActiveTab::Guardrails;
                        }
                    });
                    ui.end_row();
                });
        });

        ui.add_space(14.0);

        section_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_heading(
                ui,
                "Extend Session",
                Some("Add duration and/or command quota without interrupting running tasks."),
            );
            ui.add_space(10.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Time").size(TYPE_META).color(INK_SECONDARY));
                for (label, secs) in [("+5m", 300u64), ("+15m", 900), ("+30m", 1800)] {
                    if secondary_button(ui, label, !snap.forever) {
                        self.extend_session(Some(secs), None);
                    }
                }
                ui.add_space(12.0);
                ui.label(RichText::new("Quota").size(TYPE_META).color(INK_SECONDARY));
                for (label, q) in [("+5 cmds", 5u64), ("+10 cmds", 10), ("+25 cmds", 25)] {
                    if secondary_button(ui, label, true) {
                        self.extend_session(None, Some(q));
                    }
                }
            });

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.extend_mode, ExtendMode::Duration, "Time");
                ui.selectable_value(&mut self.extend_mode, ExtendMode::Quota, "Quota");
                ui.selectable_value(&mut self.extend_mode, ExtendMode::Both, "Time + Quota");

                if matches!(self.extend_mode, ExtendMode::Duration | ExtendMode::Both) {
                    ui.label(RichText::new("Minutes:").color(INK_SECONDARY));
                    ui.add_enabled(
                        !snap.forever,
                        egui::DragValue::new(&mut self.extend_minutes).range(1..=1440),
                    );
                }
                if matches!(self.extend_mode, ExtendMode::Quota | ExtendMode::Both) {
                    ui.label(RichText::new("Commands:").color(INK_SECONDARY));
                    ui.add(egui::DragValue::new(&mut self.extend_quota).range(1..=100_000));
                }

                let can_apply = match self.extend_mode {
                    ExtendMode::Duration | ExtendMode::Both => !snap.forever,
                    ExtendMode::Quota => true,
                };
                if ui
                    .add_enabled(can_apply, primary_button("Apply Extension"))
                    .clicked()
                {
                    let (secs, quota) = self.build_custom_extend_values(snap.forever);
                    self.extend_session(secs, quota);
                }
            });
        });
    }

    pub(crate) fn build_custom_arm_base_args(&self) -> Vec<String> {
        match self.arm_limit_mode {
            ArmLimitMode::DurationOnly => vec![
                "--duration".into(),
                self.arm_minutes.saturating_mul(60).max(60).to_string(),
            ],
            ArmLimitMode::QuotaOnly => vec![
                "--forever".into(),
                "--quota".into(),
                self.arm_quota.max(1).to_string(),
            ],
            ArmLimitMode::DurationAndQuota => vec![
                "--duration".into(),
                self.arm_minutes.saturating_mul(60).max(60).to_string(),
                "--quota".into(),
                self.arm_quota.max(1).to_string(),
            ],
            ArmLimitMode::Forever => vec!["--forever".into()],
        }
    }

    pub(crate) fn build_custom_extend_values(&self, forever: bool) -> (Option<u64>, Option<u64>) {
        match self.extend_mode {
            ExtendMode::Duration => (
                (!forever).then_some(self.extend_minutes.saturating_mul(60).max(60)),
                None,
            ),
            ExtendMode::Quota => (None, Some(self.extend_quota.max(1))),
            ExtendMode::Both => (
                (!forever).then_some(self.extend_minutes.saturating_mul(60).max(60)),
                Some(self.extend_quota.max(1)),
            ),
        }
    }
}
