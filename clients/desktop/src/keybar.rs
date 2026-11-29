//! RDP-style extra key bar (phone and touch screen): the system keyboard
//! has no Ctrl, Alt, Win, Tab, arrows or F1 to F12.
//! Modifiers stay latched until the next key (from the bar or the phone
//! keyboard), as in RDP; a second tap releases them.

use eframe::egui;
use openvnc_core::input::keysym::*;
use openvnc_core::KeyEvent;

/// AltGr (ISO_Level3_Shift).
const ALT_GR: u32 = 0xfe03;
const PRINT: u32 = 0xff61;

const MODS: [(&str, u32); 5] = [
    ("Ctrl", CONTROL_L),
    ("Alt", ALT_L),
    ("Shift", SHIFT_L),
    ("Win", SUPER_L),
    ("AltGr", ALT_GR),
];

const KEYS: [(&str, u32); 13] = [
    ("Esc", ESCAPE),
    ("Tab", TAB),
    ("Del", DELETE),
    ("\u{2190}", LEFT),
    ("\u{2191}", UP),
    ("\u{2193}", DOWN),
    ("\u{2192}", RIGHT),
    ("Home", HOME),
    ("End", END),
    ("PgUp", PAGE_UP),
    ("PgDn", PAGE_DOWN),
    ("Ins", INSERT),
    ("PrtSc", PRINT),
];

fn ev(down: bool, keysym: u32) -> KeyEvent {
    KeyEvent { down, keysym }
}

/// Releases latched modifiers (after a regular key).
pub fn release(latch: &mut Vec<u32>) -> Vec<KeyEvent> {
    latch.drain(..).rev().map(|k| ev(false, k)).collect()
}

/// Button with a painted triangle pointing to the key's direction.
fn arrow(ui: &mut egui::Ui, ks: u32, size: egui::Vec2) -> bool {
    let r = ui.add(egui::Button::new("").min_size(size));
    let dir = match ks {
        LEFT => egui::vec2(-1.0, 0.0),
        RIGHT => egui::vec2(1.0, 0.0),
        UP => egui::vec2(0.0, -1.0),
        _ => egui::vec2(0.0, 1.0),
    };
    let side = egui::vec2(-dir.y, dir.x);
    let c = r.rect.center();
    let points = vec![
        c + dir * 7.0,
        c - dir * 4.0 + side * 7.0,
        c - dir * 4.0 - side * 7.0,
    ];
    ui.painter().add(egui::Shape::convex_polygon(
        points,
        ui.visuals().text_color(),
        egui::Stroke::NONE,
    ));
    r.clicked()
}

/// Draws the bar at the top; returns the keys to send to the server.
pub fn show(ctx: &egui::Context, latch: &mut Vec<u32>) -> Vec<KeyEvent> {
    let mut out = Vec::new();
    egui::TopBottomPanel::top("openvnc_keybar")
        .show_separator_line(false)
        .frame(
            egui::Frame::default()
                .fill(ctx.style().visuals.panel_fill)
                .inner_margin(egui::Margin::symmetric(4, 3)),
        )
        .show(ctx, |ui| {
            egui::ScrollArea::horizontal().show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    let size = egui::vec2(40.0, 32.0);
                    for (name, ks) in MODS {
                        let on = latch.contains(&ks);
                        let b = egui::Button::new(name).selected(on).min_size(size);
                        if ui.add(b).clicked() {
                            if on {
                                latch.retain(|k| *k != ks);
                                out.push(ev(false, ks));
                            } else {
                                latch.push(ks);
                                out.push(ev(true, ks));
                            }
                        }
                    }
                    ui.separator();
                    let fkeys: Vec<(String, u32)> = (0..12u32)
                        .map(|i| (format!("F{}", i + 1), F1 + i))
                        .collect();
                    let keys = KEYS
                        .iter()
                        .map(|(n, k)| ((*n).to_string(), *k))
                        .chain(fkeys);
                    for (name, ks) in keys {
                        let clicked = if matches!(ks, LEFT | UP | DOWN | RIGHT) {
                            arrow(ui, ks, size)
                        } else {
                            ui.add(egui::Button::new(name).min_size(size)).clicked()
                        };
                        if clicked {
                            out.push(ev(true, ks));
                            out.push(ev(false, ks));
                            out.extend(release(latch));
                        }
                    }
                });
            });
        });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_in_reverse_order() {
        let mut l = vec![CONTROL_L, ALT_L];
        let r = release(&mut l);
        assert!(l.is_empty());
        assert_eq!(r, vec![ev(false, ALT_L), ev(false, CONTROL_L)]);
    }
}
