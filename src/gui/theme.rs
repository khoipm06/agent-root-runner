use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Frame, Margin, RichText,
    Sense, Stroke, TextStyle, Vec2,
};
use std::fs;

// Neutral surface ramp (cool graphite-slate, composed dark elevation)
pub const SURFACE_BG: Color32 = Color32::from_rgb(22, 24, 28);
pub const SURFACE_PANEL: Color32 = Color32::from_rgb(29, 32, 38);
pub const SURFACE_SUBTLE: Color32 = Color32::from_rgb(36, 40, 48);
pub const SURFACE_INPUT: Color32 = Color32::from_rgb(18, 20, 24);
pub const SURFACE_HOVER: Color32 = Color32::from_rgb(44, 49, 59);

// Neutral borders (hairline separation; never saturated halos)
pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(46, 51, 61);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(67, 74, 88);

// Typographic ink tiers (WCAG AA >= 4.5:1 across all surface tiers, no #FFFFFF glare)
pub const INK_PRIMARY: Color32 = Color32::from_rgb(232, 235, 241);
pub const INK_SECONDARY: Color32 = Color32::from_rgb(176, 184, 198);
pub const INK_MUTED: Color32 = Color32::from_rgb(140, 149, 165);
pub const INK_ON_ACCENT: Color32 = Color32::from_rgb(246, 248, 252);
pub const INK_ON_SELECTION: Color32 = Color32::from_rgb(206, 220, 245);

// Single restrained primary accent (separate text/indicator vs button fill for >= 4.5:1 contrast)
pub const ACCENT: Color32 = Color32::from_rgb(106, 152, 238);
pub const ACCENT_FILL: Color32 = Color32::from_rgb(50, 96, 184);
pub const ACCENT_SELECTION_BG: Color32 = Color32::from_rgb(40, 62, 104);

// Restrained semantic state indicators (dots & semantic text >= 4.5:1; dedicated danger button fill)
pub const STATUS_OK: Color32 = Color32::from_rgb(96, 178, 134);
pub const STATUS_WARN: Color32 = Color32::from_rgb(210, 158, 78);
pub const STATUS_DANGER: Color32 = Color32::from_rgb(228, 114, 114);
pub const DANGER_FILL: Color32 = Color32::from_rgb(168, 56, 56);

// Fixed Operate typographic scale (~1.14x ratio)
pub const TYPE_TITLE: f32 = 16.0;
pub const TYPE_HEADING: f32 = 14.0;
pub const TYPE_BODY: f32 = 13.0;
pub const TYPE_MONO: f32 = 12.0;
pub const TYPE_META: f32 = 11.5;

// Standardized interactive control heights
pub const CONTROL_HEIGHT: f32 = 28.0;
pub const CONTROL_HEIGHT_COMPACT: f32 = 24.0;

pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let sans_candidates = [
        "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/cantarell/Cantarell-VF.otf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
        "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf",
    ];
    for path in sans_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts
                .font_data
                .insert("system_sans".to_owned(), FontData::from_owned(bytes).into());
            if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
                family.insert(0, "system_sans".to_owned());
            }
            break;
        }
    }

    let mono_candidates = [
        "/usr/share/fonts/google-noto/NotoSansMono-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
    ];
    for path in mono_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts
                .font_data
                .insert("system_mono".to_owned(), FontData::from_owned(bytes).into());
            if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
                family.insert(0, "system_mono".to_owned());
            }
            break;
        }
    }

    ctx.set_fonts(fonts);
}

pub fn configure_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(12.0, 5.0);
    style.spacing.interact_size.y = CONTROL_HEIGHT;
    style.spacing.window_margin = Margin::same(16);

    style.text_styles.insert(
        TextStyle::Heading,
        egui::FontId::new(TYPE_HEADING, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Body,
        egui::FontId::new(TYPE_BODY, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Button,
        egui::FontId::new(TYPE_BODY, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Small,
        egui::FontId::new(TYPE_META, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        egui::FontId::new(TYPE_MONO, FontFamily::Monospace),
    );

    let mut vis = egui::Visuals::dark();
    vis.panel_fill = SURFACE_BG;
    vis.window_fill = SURFACE_PANEL;
    vis.extreme_bg_color = SURFACE_INPUT;
    vis.faint_bg_color = SURFACE_SUBTLE;
    vis.code_bg_color = SURFACE_INPUT;
    vis.override_text_color = None;
    vis.hyperlink_color = ACCENT;
    vis.warn_fg_color = STATUS_WARN;
    vis.error_fg_color = STATUS_DANGER;

    vis.selection.bg_fill = ACCENT_SELECTION_BG;
    vis.selection.stroke = Stroke::new(1.0_f32, INK_PRIMARY);
    vis.text_cursor.stroke = Stroke::new(1.5_f32, ACCENT);

    vis.window_corner_radius = CornerRadius::same(8);
    vis.window_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    vis.window_shadow = egui::epaint::Shadow {
        offset: [0, 8],
        blur: 20,
        spread: 0,
        color: Color32::from_black_alpha(96),
    };
    vis.popup_shadow = vis.window_shadow;

    let ctrl_radius = CornerRadius::same(4);
    vis.widgets.noninteractive.bg_fill = SURFACE_PANEL;
    vis.widgets.noninteractive.weak_bg_fill = SURFACE_PANEL;
    vis.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_HAIRLINE);
    vis.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, INK_PRIMARY);
    vis.widgets.noninteractive.corner_radius = ctrl_radius;

    vis.widgets.inactive.bg_fill = SURFACE_SUBTLE;
    vis.widgets.inactive.weak_bg_fill = SURFACE_SUBTLE;
    vis.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_HAIRLINE);
    vis.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, INK_PRIMARY);
    vis.widgets.inactive.corner_radius = ctrl_radius;

    vis.widgets.hovered.bg_fill = SURFACE_HOVER;
    vis.widgets.hovered.weak_bg_fill = SURFACE_HOVER;
    vis.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    vis.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, INK_PRIMARY);
    vis.widgets.hovered.corner_radius = ctrl_radius;

    vis.widgets.active.bg_fill = ACCENT_SELECTION_BG;
    vis.widgets.active.weak_bg_fill = ACCENT_SELECTION_BG;
    vis.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    vis.widgets.active.fg_stroke = Stroke::new(1.0_f32, INK_ON_ACCENT);
    vis.widgets.active.corner_radius = ctrl_radius;

    vis.widgets.open = vis.widgets.hovered;

    style.visuals = vis;
    ctx.set_style(style);
}

pub fn section_frame() -> Frame {
    Frame::NONE
        .fill(SURFACE_PANEL)
        .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(16, 14))
}

pub fn section_heading(ui: &mut egui::Ui, title: &str, description: Option<&str>) {
    ui.label(
        RichText::new(title)
            .size(TYPE_HEADING)
            .strong()
            .color(INK_PRIMARY),
    );
    if let Some(desc) = description {
        ui.add_space(2.0);
        ui.label(RichText::new(desc).size(TYPE_META).color(INK_SECONDARY));
    }
}

pub fn status_dot_label(ui: &mut egui::Ui, dot_color: Color32, text: &str, text_color: Color32) {
    let galley = ui.painter().layout_no_wrap(
        text.to_owned(),
        egui::FontId::new(TYPE_BODY, FontFamily::Proportional),
        text_color,
    );
    let dot_w = 8.0;
    let gap = 6.0;
    let desired = Vec2::new(dot_w + gap + galley.size().x, galley.size().y.max(16.0));
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let dot_center = egui::pos2(rect.left() + 3.5, rect.center().y);
    ui.painter().circle_filled(dot_center, 3.5, dot_color);
    let text_pos = egui::pos2(
        rect.left() + dot_w + gap,
        rect.center().y - galley.size().y * 0.5,
    );
    ui.painter().galley(text_pos, galley, text_color);
}

pub fn primary_button(label: &str) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(label)
            .size(TYPE_BODY)
            .strong()
            .color(INK_ON_ACCENT),
    )
    .fill(ACCENT_FILL)
    .stroke(Stroke::new(1.0_f32, ACCENT_FILL))
    .corner_radius(CornerRadius::same(4))
    .min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

pub fn danger_button(label: &str) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(label)
            .size(TYPE_BODY)
            .strong()
            .color(INK_ON_ACCENT),
    )
    .fill(DANGER_FILL)
    .stroke(Stroke::new(1.0_f32, DANGER_FILL))
    .corner_radius(CornerRadius::same(4))
    .min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

pub fn secondary_button(ui: &mut egui::Ui, label: &str, enabled: bool) -> bool {
    secondary_button_sized(ui, label, 0.0, enabled)
}

pub fn secondary_button_sized(
    ui: &mut egui::Ui,
    label: &str,
    min_width: f32,
    enabled: bool,
) -> bool {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(label).size(TYPE_BODY).color(INK_PRIMARY))
            .fill(SURFACE_SUBTLE)
            .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
            .corner_radius(CornerRadius::same(4))
            .min_size(Vec2::new(min_width, CONTROL_HEIGHT)),
    )
    .clicked()
}

pub fn compact_primary_button(label: &str) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(label)
            .size(TYPE_META)
            .strong()
            .color(INK_ON_ACCENT),
    )
    .fill(ACCENT_FILL)
    .stroke(Stroke::new(1.0_f32, ACCENT_FILL))
    .corner_radius(CornerRadius::same(4))
    .min_size(Vec2::new(0.0, CONTROL_HEIGHT_COMPACT))
}

pub fn compact_secondary_button(ui: &mut egui::Ui, label: &str, enabled: bool) -> bool {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(label).size(TYPE_META).color(INK_PRIMARY))
            .fill(SURFACE_SUBTLE)
            .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
            .corner_radius(CornerRadius::same(4))
            .min_size(Vec2::new(0.0, CONTROL_HEIGHT_COMPACT)),
    )
    .clicked()
}

pub fn format_seconds(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}
