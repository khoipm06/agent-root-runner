use eframe::egui::{self, RichText, ScrollArea};

use super::theme::{
    INK_MUTED, INK_PRIMARY, INK_SECONDARY, STATUS_DANGER, STATUS_WARN, TYPE_META, danger_button,
    format_seconds, primary_button, secondary_button_sized, section_frame, section_heading,
};
use super::{ActiveTab, ArmLimitMode, ControlCenterApp, DaemonSnapshot};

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
        let can_arm = snap.online && !self.is_privileged_busy();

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

            ui.label(
                RichText::new("By duration (unlimited commands)")
                    .size(TYPE_META)
                    .color(INK_SECONDARY),
            );
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                for (label, secs) in [
                    ("5 min", 300u64),
                    ("15 min", 900),
                    ("30 min", 1800),
                    ("1 hour", 3600),
                ] {
                    if secondary_button_sized(ui, label, 84.0, can_arm) {
                        self.request_arm(snap, vec!["--duration".into(), secs.to_string()]);
                    }
                }
            });

            ui.add_space(10.0);
            ui.label(
                RichText::new("By command quota (unlimited time)")
                    .size(TYPE_META)
                    .color(INK_SECONDARY),
            );
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                for (label, q) in [("5 commands", 5u64), ("10 commands", 10), ("25 commands", 25)] {
                    if secondary_button_sized(ui, label, 108.0, can_arm) {
                        self.request_arm(snap, vec!["--quota".into(), q.to_string()]);
                    }
                }
            });

            ui.add_space(10.0);
            ui.label(
                RichText::new("Unlimited (no time or command limit)")
                    .size(TYPE_META)
                    .color(INK_SECONDARY),
            );
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                if secondary_button_sized(ui, "Unlimited (Forever)", 168.0, can_arm) {
                    self.request_arm(snap, vec!["--forever".into()]);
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
                    "Choose one mutually exclusive bound (duration, command quota, or unlimited) and an initial protection policy.",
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
                            ArmLimitMode::Forever,
                            "Unlimited",
                        );
                    });
                    ui.end_row();

                    ui.label(RichText::new("Bounds").color(INK_SECONDARY));
                    match self.arm_limit_mode {
                        ArmLimitMode::DurationOnly => {
                            ui.horizontal(|ui| {
                                ui.add(egui::DragValue::new(&mut self.arm_minutes).range(1..=1440));
                                ui.label(
                                    RichText::new("minutes (unlimited commands)")
                                        .color(INK_SECONDARY),
                                );
                            });
                        }
                        ArmLimitMode::QuotaOnly => {
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::DragValue::new(&mut self.arm_quota).range(1..=100_000),
                                );
                                ui.label(
                                    RichText::new("commands (unlimited time)").color(INK_SECONDARY),
                                );
                            });
                        }
                        ArmLimitMode::Forever => {
                            ui.label(
                                RichText::new(
                                    "No time or command limit; remains armed until manually disarmed or daemon restarts.",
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

            if ui.add_enabled(can_arm, btn).clicked() {
                let args = self.build_custom_arm_base_args();
                self.request_arm(snap, args);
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
                    if let Some(total) = snap.duration_seconds {
                        let rem = snap.remaining_sec_display.unwrap_or(0);
                        let frac = (rem as f32 / total.max(1) as f32).clamp(0.0, 1.0);
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .desired_width(240.0)
                                .text(format!("{} / {}", format_seconds(rem), format_seconds(total))),
                        );
                    } else {
                        ui.label(RichText::new("Unlimited").color(INK_PRIMARY));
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

        let can_extend = snap.online && !self.is_privileged_busy();
        if snap.duration_seconds.is_some() {
            ui.add_space(14.0);
            section_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                section_heading(
                    ui,
                    "Extend Time",
                    Some("Add duration to this time-limited session without interrupting running tasks."),
                );
                ui.add_space(10.0);

                ui.horizontal_wrapped(|ui| {
                    for (label, secs) in [("+5 min", 300u64), ("+15 min", 900), ("+30 min", 1800)] {
                        if secondary_button_sized(ui, label, 84.0, can_extend) {
                            self.extend_session(Some(secs), None);
                        }
                    }
                });

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(8.0);

                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Minutes:").color(INK_SECONDARY));
                    ui.add(egui::DragValue::new(&mut self.extend_minutes).range(1..=1440));
                    if ui
                        .add_enabled(can_extend, primary_button("Extend Time"))
                        .clicked()
                    {
                        let secs = self.extend_minutes.saturating_mul(60).max(60);
                        self.extend_session(Some(secs), None);
                    }
                });
            });
        } else if snap.quota_limit.is_some() {
            ui.add_space(14.0);
            section_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                section_heading(
                    ui,
                    "Extend Quota",
                    Some("Add command quota to this quota-limited session without interrupting running tasks."),
                );
                ui.add_space(10.0);

                ui.horizontal_wrapped(|ui| {
                    for (label, q) in [("+5 commands", 5u64), ("+10 commands", 10), ("+25 commands", 25)] {
                        if secondary_button_sized(ui, label, 108.0, can_extend) {
                            self.extend_session(None, Some(q));
                        }
                    }
                });

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(8.0);

                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Commands:").color(INK_SECONDARY));
                    ui.add(egui::DragValue::new(&mut self.extend_quota).range(1..=100_000));
                    if ui
                        .add_enabled(can_extend, primary_button("Extend Quota"))
                        .clicked()
                    {
                        self.extend_session(None, Some(self.extend_quota.max(1)));
                    }
                });
            });
        }
    }

    pub(crate) fn build_custom_arm_base_args(&self) -> Vec<String> {
        match self.arm_limit_mode {
            ArmLimitMode::DurationOnly => vec![
                "--duration".into(),
                self.arm_minutes.saturating_mul(60).max(60).to_string(),
            ],
            ArmLimitMode::QuotaOnly => vec!["--quota".into(), self.arm_quota.max(1).to_string()],
            ArmLimitMode::Forever => vec!["--forever".into()],
        }
    }
}
