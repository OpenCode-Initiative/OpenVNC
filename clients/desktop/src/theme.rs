//! Brand look shared by the client (desktop and Android) and OpenVNC Config:
//! colors of the OpenVNC brand guidelines, logo header and main buttons.

use eframe::egui::{self, Color32, CornerRadius, Stroke};

/// Signal Blue: primary actions.
pub const BLUE: Color32 = Color32::from_rgb(0x1E, 0x6B, 0xFF);
/// Accent on dark backgrounds.
const BLUE_LIGHT: Color32 = Color32::from_rgb(0x4D, 0x8D, 0xFF);
/// Wordmark and headings on light backgrounds.
const NAVY: Color32 = Color32::from_rgb(0x0B, 0x1B, 0x3A);
/// Dark background.
const INK: Color32 = Color32::from_rgb(0x0B, 0x12, 0x20);
/// Light surface.
const MIST: Color32 = Color32::from_rgb(0xEE, 0xF3, 0xFB);

/// Applies the brand colors to both themes.
pub fn apply(ctx: &egui::Context) {
    ctx.style_mut_of(egui::Theme::Dark, |s| {
        let v = &mut s.visuals;
        v.panel_fill = INK;
        v.window_fill = Color32::from_rgb(0x10, 0x1A, 0x2F);
        v.extreme_bg_color = Color32::from_rgb(0x14, 0x20, 0x38);
        v.faint_bg_color = Color32::from_rgb(0x12, 0x1C, 0x31);
        v.hyperlink_color = BLUE_LIGHT;
        widgets(
            v,
            [
                Color32::from_rgb(0x1A, 0x29, 0x48),
                Color32::from_rgb(0x24, 0x38, 0x61),
                Color32::from_rgb(0x2B, 0x3A, 0x5C),
            ],
            Color32::from_rgb(0xE6, 0xEC, 0xF7),
        );
    });
    ctx.style_mut_of(egui::Theme::Light, |s| {
        let v = &mut s.visuals;
        v.panel_fill = Color32::WHITE;
        v.window_fill = Color32::WHITE;
        v.extreme_bg_color = MIST;
        v.faint_bg_color = MIST;
        v.hyperlink_color = BLUE;
        widgets(
            v,
            [
                Color32::from_rgb(0xE2, 0xEA, 0xF7),
                Color32::from_rgb(0xD3, 0xDF, 0xF3),
                Color32::from_rgb(0xC5, 0xD0, 0xE4),
            ],
            NAVY,
        );
    });
}

/// `colors`: resting surface, hovered surface and border.
fn widgets(v: &mut egui::Visuals, colors: [Color32; 3], text: Color32) {
    let [rest, hover, border] = colors;
    v.selection.bg_fill = BLUE;
    v.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
    let w = &mut v.widgets;
    w.noninteractive.fg_stroke.color = text;
    w.noninteractive.bg_stroke.color = border;
    for (state, fill, edge) in [
        (&mut w.inactive, rest, border),
        (&mut w.hovered, hover, BLUE),
        (&mut w.active, hover, BLUE),
        (&mut w.open, hover, border),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.bg_stroke = Stroke::new(1.0_f32, edge);
        state.fg_stroke.color = text;
        state.corner_radius = CornerRadius::same(10);
    }
}

/// Smaller text and controls, for menus with many items.
pub fn compact(ui: &mut egui::Ui) {
    let style = ui.style_mut();
    for (text, size) in [
        (egui::TextStyle::Heading, 19.0),
        (egui::TextStyle::Body, 14.0),
        (egui::TextStyle::Button, 14.0),
        (egui::TextStyle::Small, 12.0),
    ] {
        style
            .text_styles
            .insert(text, egui::FontId::proportional(size));
    }
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 6.0);
    style.spacing.interact_size.y = 32.0;
    style.spacing.icon_width = 18.0;
}

/// Main action of a screen: full brand blue, large enough for a finger.
pub fn primary(text: impl Into<String>, width: f32) -> egui::Button<'static> {
    let text = egui::RichText::new(text.into())
        .strong()
        .color(Color32::WHITE);
    egui::Button::new(text)
        .fill(BLUE)
        .corner_radius(10.0)
        .min_size(egui::vec2(width, 44.0))
}

/// Two-option switch; returns true when the choice changed.
pub fn switch(ui: &mut egui::Ui, second: &mut bool, labels: [&str; 2]) -> bool {
    let before = *second;
    ui.columns(2, |columns| {
        for (i, ui) in columns.iter_mut().enumerate() {
            let chosen = *second == (i == 1);
            let width = ui.available_width();
            let button = if chosen {
                primary(labels[i], width)
            } else {
                egui::Button::new(labels[i]).min_size(egui::vec2(width, 44.0))
            };
            if ui.add(button).clicked() {
                *second = i == 1;
            }
        }
    });
    before != *second
}

/// The icon, loaded once per window.
fn icon(ctx: &egui::Context) -> egui::TextureHandle {
    let id = egui::Id::new("brand_icon");
    if let Some(t) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return t;
    }
    let png = include_bytes!("../../../assets/brand/openvnc-256.png");
    let image = eframe::icon_data::from_png_bytes(png).unwrap_or_default();
    let size = [image.width as usize, image.height as usize];
    let pixels = egui::ColorImage::from_rgba_unmultiplied(size, &image.rgba);
    let options = egui::TextureOptions {
        mipmap_mode: Some(egui::TextureFilter::Linear),
        ..egui::TextureOptions::LINEAR
    };
    let texture = ctx.load_texture("brand_icon", pixels, options);
    ctx.data_mut(|d| d.insert_temp(id, texture.clone()));
    texture
}

/// Icon and two-color wordmark, centered.
pub fn header(ui: &mut egui::Ui, icon_size: f32, text_size: f32) {
    let texture = icon(ui.ctx());
    let dark = ui.visuals().dark_mode;
    let (open, vnc) = if dark {
        (Color32::WHITE, BLUE_LIGHT)
    } else {
        (NAVY, BLUE)
    };
    let mut word = egui::text::LayoutJob::default();
    for (part, color) in [("Open", open), ("VNC", vnc)] {
        let format = egui::TextFormat::simple(egui::FontId::proportional(text_size), color);
        word.append(part, 0.0, format);
    }
    ui.vertical_centered(|ui| {
        ui.add(egui::Image::new((
            texture.id(),
            egui::vec2(icon_size, icon_size),
        )));
        ui.label(word);
    });
}

/// Green of a healthy state (connected, encrypted).
pub const GREEN: Color32 = Color32::from_rgb(0x3F, 0xB9, 0x50);
/// Amber of a warning (connecting, not encrypted).
pub const AMBER: Color32 = Color32::from_rgb(0xE0, 0xA0, 0x00);
/// Red of a destructive action (disconnect, delete).
pub const RED: Color32 = Color32::from_rgb(0xD9, 0x3F, 0x3F);

/// Close button: a drawn X (the Android font has no cross glyph) with a
/// round highlight on hover. Returns true when clicked.
pub fn close_button(ui: &mut egui::Ui, hint: &str) -> bool {
    let side = 28.0;
    let (rect, r) = ui.allocate_exact_size(egui::vec2(side, side), egui::Sense::click());
    let visuals = ui.style().interact(&r);
    if r.hovered() {
        ui.painter()
            .circle_filled(rect.center(), side / 2.0, visuals.bg_fill);
    }
    let x = rect.shrink(side * 0.32);
    let stroke = Stroke::new(2.0_f32, visuals.fg_stroke.color);
    ui.painter()
        .line_segment([x.left_top(), x.right_bottom()], stroke);
    ui.painter()
        .line_segment([x.right_top(), x.left_bottom()], stroke);
    r.on_hover_text(hint).clicked()
}

/// Small rounded label with a colored dot, for states (TLS, connecting).
pub fn pill(ui: &mut egui::Ui, text: &str, color: Color32) -> egui::Response {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.18))
        .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.6)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let (dot, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter().circle_filled(dot.center(), 4.0, color);
                ui.label(egui::RichText::new(text).small().strong().color(color));
            });
        })
        .response
}

/// Button for a destructive action, outlined in red.
pub fn danger(text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(text.into()).color(RED))
        .stroke(Stroke::new(1.0_f32, RED.gamma_multiply(0.7)))
}

/// Title of a group of items in a side menu: small, bold and dim.
pub fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(8.0);
    ui.label(
        egui::RichText::new(title.to_uppercase())
            .small()
            .strong()
            .weak(),
    );
    ui.add_space(2.0);
}
