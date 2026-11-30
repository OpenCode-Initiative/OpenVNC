//! RDP-style phone controls: the remote image fills the whole screen and
//! only a floating button remains, which the user can drag anywhere.
//! Tapping it opens the menu with keyboard, mouse, files, tabs and
//! everything else.

use eframe::egui;

use super::theme;
use super::transfer;

/// Tab and app fields that the menu changes.
pub struct Hud<'a> {
    pub disconnect: &'a mut bool,
    pub fit: &'a mut bool,
    pub touchpad: &'a mut bool,
    pub osk: &'a mut bool,
    /// Extra key bar (Ctrl, Alt, Win, Tab, arrows, F1 to F12).
    pub keybar: &'a mut bool,
    /// Ultra fast mode (256 colors) for the current connection.
    pub fast: &'a mut bool,
    /// Sound of the remote computer, only when the host shares it.
    pub sound: Option<&'a mut bool>,
    /// Game mode, only when the host offers it.
    pub game: Option<&'a mut bool>,
    /// The host has game mode but it is off there: shown disabled.
    pub game_off_at_host: bool,
    pub show_files: &'a mut bool,
    pub show_explorer: &'a mut bool,
    pub files: Option<&'a transfer::FileLink>,
    pub title: &'a str,
    pub status: &'a str,
    pub encrypted: bool,
    /// Labels of the open tabs and whether each one is connected.
    pub tabs: Vec<(String, bool)>,
    pub active: usize,
    /// Tab chosen in the menu (switches connection).
    pub switch_to: &'a mut Option<usize>,
    /// Open the new connection screen.
    pub new_conn: &'a mut bool,
    /// Request to switch the remote monitor, if the server has more than one.
    pub next_screen: Option<&'a mut bool>,
}

/// Draws the floating button and, if open, the menu.
pub fn show(ctx: &egui::Context, h: Hud<'_>) {
    let id = egui::Id::new("openvnc_fab");
    let mut open: bool = ctx.data(|d| d.get_temp(id.with("open"))).unwrap_or(false);
    // inside the system bars, so the menu never goes under the status bar
    let screen = ctx.available_rect();
    // Movable area: drag moves, tap opens. The position lives in egui memory
    let fab = egui::Area::new(id)
        .movable(true)
        .constrain(true)
        .default_pos(egui::pos2(screen.right() - 64.0, screen.center().y))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            let dot = if h.encrypted {
                egui::Color32::from_rgb(80, 180, 80)
            } else {
                egui::Color32::from_rgb(220, 160, 0)
            };
            let b = egui::Button::new(egui::RichText::new("\u{2630}").size(22.0).color(dot))
                .fill(egui::Color32::from_black_alpha(150))
                .corner_radius(24.0)
                .min_size(egui::vec2(48.0, 48.0));
            ui.add(b).on_hover_text("Menu (drag to move)")
        });
    if fab.inner.clicked() {
        open = !open;
    }
    if open {
        let anchor = fab.response.rect;
        // opens toward the side with more space
        let left = anchor.center().x > screen.center().x;
        let up = anchor.center().y > screen.center().y;
        let pivot = match (left, up) {
            (true, true) => egui::Align2::RIGHT_BOTTOM,
            (true, false) => egui::Align2::RIGHT_TOP,
            (false, true) => egui::Align2::LEFT_BOTTOM,
            (false, false) => egui::Align2::LEFT_TOP,
        };
        let at = egui::pos2(
            if left {
                anchor.left() - 6.0
            } else {
                anchor.right() + 6.0
            },
            if up { anchor.bottom() } else { anchor.top() },
        );
        let menu = egui::Area::new(id.with("menu"))
            .order(egui::Order::Foreground)
            .pivot(pivot)
            .fixed_pos(at)
            .constrain_to(screen)
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    theme::compact(ui);
                    ui.set_width(250.0);
                    // a phone in landscape is short: the menu scrolls
                    egui::ScrollArea::vertical()
                        .max_height((screen.height() - 24.0).max(120.0))
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new(h.title).strong());
                            ui.label(egui::RichText::new(h.status).small().weak());
                            ui.separator();
                            let mut close = false;
                            if ui.toggle_value(h.osk, "Keyboard").clicked() {
                                close = true;
                            }
                            if ui
                                .toggle_value(h.keybar, "Keys (Ctrl, Alt, Win, F1...)")
                                .clicked()
                            {
                                close = true;
                            }
                            ui.toggle_value(h.touchpad, "Virtual mouse");
                            ui.checkbox(h.fit, "Fit to screen");
                            ui.checkbox(h.fast, "Ultra fast mode (256 colors)");
                            if let Some(sound) = h.sound {
                                ui.checkbox(sound, "Sound");
                            } else {
                                let mut off = false;
                                ui.add_enabled(false, egui::Checkbox::new(&mut off, "Sound"));
                                ui.label(
                                    egui::RichText::new(
                                        "Not shared by the computer. Turn it on there: OpenVNC Config, \"Share this computer's sound\".",
                                    )
                                    .small()
                                    .weak(),
                                );
                            }
                            if let Some(game) = h.game {
                                if ui.checkbox(game, "Game mode (beta)").clicked() {
                                    close = true;
                                }
                            } else if h.game_off_at_host {
                                let mut off = false;
                                ui.add_enabled(
                                    false,
                                    egui::Checkbox::new(&mut off, "Game mode (beta)"),
                                );
                                ui.label(
                                    egui::RichText::new(
                                        "Off on the computer. Turn it on there: OpenVNC Config, \"Game mode (beta)\".",
                                    )
                                    .small()
                                    .weak(),
                                );
                            }
                            if let Some(ns) = h.next_screen {
                                if ui.button("Switch monitor").clicked() {
                                    *ns = true;
                                    close = true;
                                }
                            }
                            if h.files.is_some() {
                                if ui.toggle_value(h.show_explorer, "Files").clicked() {
                                    close = true;
                                }
                                ui.checkbox(h.show_files, "Quick file transfer");
                            }
                            // files, monitors and input lock share a second
                            // connection: say why when it is not working
                            if let Some(status) = h.files.and_then(|f| f.problem()) {
                                ui.label(egui::RichText::new(status).small().weak());
                            }
                            if let Some(link) = h.files {
                                crate::explorer::lock_toggle(ui, link, false);
                            }
                            ui.separator();
                            if h.tabs.len() > 1 {
                                ui.label(egui::RichText::new("Connections").small().weak());
                                for (i, (label, up)) in h.tabs.iter().enumerate() {
                                    let mark = if *up { "\u{25CF} " } else { "\u{25CB} " };
                                    if ui
                                        .selectable_label(i == h.active, format!("{mark}{label}"))
                                        .clicked()
                                    {
                                        *h.switch_to = Some(i);
                                        close = true;
                                    }
                                }
                            }
                            if ui.button("New connection").clicked() {
                                *h.new_conn = true;
                                close = true;
                            }
                            if ui.button("Disconnect").clicked() {
                                *h.disconnect = true;
                                close = true;
                            }
                            if close {
                                open = false;
                            }
                        });
                });
            });
        // a tap outside the menu and the button closes it
        let outside = ctx.input(|i| i.pointer.any_pressed())
            && !menu.response.contains_pointer()
            && !fab.response.contains_pointer()
            && !ctx.memory(|m| m.any_popup_open());
        if outside {
            open = false;
        }
    }
    ctx.data_mut(|d| d.insert_temp(id.with("open"), open));
}
