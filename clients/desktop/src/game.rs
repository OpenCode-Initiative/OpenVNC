//! Game mode (beta): the mouse moves relatively, keys stay held as long as they are
//! held here, and a touch screen gets the controls of the chosen button
//! profile (see `pads`), which can be edited, moved and locked.

use std::collections::{HashMap, HashSet};

use eframe::egui;
use openvnc_client::Command;
use openvnc_core::KeyEvent;

use super::input;
use super::pads::{self, Action, Kind, Pads, LEFT, MIDDLE, RIGHT};

/// Distance from where the stick was touched that counts as a direction.
const STICK_DEAD: f32 = 18.0;
/// A stick starts this far around its circle (times its radius).
const STICK_REACH: f32 = 1.6;

/// What a finger is doing.
#[derive(Debug, Clone, Copy)]
enum Finger {
    Stick {
        control: usize,
        keys: [u32; 4],
        from: egui::Pos2,
        at: egui::Pos2,
    },
    Look {
        last: egui::Pos2,
    },
    Button {
        control: usize,
        action: Action,
    },
    /// Started on a menu or window: not part of the game.
    Ignored,
}

/// Editing the controls of the profile in use.
#[derive(Debug, Default)]
struct Editing {
    selected: Option<usize>,
    /// Control being dragged and its offset from the finger.
    drag: Option<(usize, egui::Vec2)>,
}

/// Game mode of one connection.
#[derive(Debug, Default)]
pub struct Game {
    /// Game mode is turned on at the host.
    pub supported: bool,
    /// The host has game mode, even if it is off there.
    pub host_has: bool,
    /// The host sees a full screen game.
    pub detected: bool,
    /// Wanted by the user.
    pub on: bool,
    /// "Not now" was chosen for the current game.
    dismissed: bool,
    /// What the host was last told.
    applied: bool,
    keys: HashSet<u32>,
    buttons: u8,
    /// Movement not yet sent (fractions of a unit).
    moved: egui::Vec2,
    fingers: HashMap<u64, Finger>,
    mods: input::KeyState,
    /// Some while the controls are being edited (nothing reaches the host).
    editing: Option<Editing>,
}

/// Keysym of a key for holding it down (not for typing text).
fn keysym(key: egui::Key) -> Option<u32> {
    let mut chars = key.name().chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_alphanumeric() => Some(u32::from(c.to_ascii_lowercase())),
        _ if key == egui::Key::Space => Some(0x20),
        _ => input::named(key).or_else(|| input::plain(key)),
    }
}

/// Keys (up, left, down, right) held by a stick pushed by `push`.
fn stick_keys(push: egui::Vec2, keys: [u32; 4]) -> Vec<u32> {
    if push.length() < STICK_DEAD {
        return Vec::new();
    }
    let n = push.normalized();
    // sin(22.5 degrees): eight directions
    let mut held = Vec::new();
    for (on, ks) in [
        (n.y < -0.38, keys[0]),
        (n.x < -0.38, keys[1]),
        (n.y > 0.38, keys[2]),
        (n.x > 0.38, keys[3]),
    ] {
        if on {
            held.push(ks);
        }
    }
    held
}

/// The finger a touch at `pos` starts: a button, a stick or looking around.
fn finger_at(pad: &pads::Pad, screen: egui::Rect, pos: egui::Pos2) -> Finger {
    let near = |c: &pads::Control, reach: f32| c.center(screen).distance(pos) <= c.size * reach;
    // the last control drawn is on top
    for (i, c) in pad.controls.iter().enumerate().rev() {
        if let Kind::Button { action, .. } = c.kind {
            if near(c, 1.0) {
                return Finger::Button { control: i, action };
            }
        }
    }
    for (i, c) in pad.controls.iter().enumerate().rev() {
        if let Kind::Stick(k) = c.kind {
            if near(c, STICK_REACH) {
                return Finger::Stick {
                    control: i,
                    keys: k.keys(),
                    from: pos,
                    at: pos,
                };
            }
        }
    }
    Finger::Look { last: pos }
}

/// The control under `pos` while editing.
fn control_at(pad: &pads::Pad, screen: egui::Rect, pos: egui::Pos2) -> Option<usize> {
    pad.controls
        .iter()
        .enumerate()
        .rev()
        .find(|(_, c)| c.center(screen).distance(pos) <= c.size.max(24.0))
        .map(|(i, _)| i)
}

impl Game {
    /// The host told whether a game is running and whether game mode is on.
    pub fn hint(&mut self, detected: bool, enabled: bool) {
        self.supported = enabled;
        self.host_has = true;
        if !detected {
            self.dismissed = false;
        }
        self.detected = detected;
    }

    /// The connection was lost: the host forgets the mode.
    pub fn disconnected(&mut self) {
        self.supported = false;
        self.host_has = false;
        self.detected = false;
        self.applied = false;
        self.keys.clear();
        self.buttons = 0;
        self.fingers.clear();
        self.editing = None;
    }

    fn key(&mut self, ks: u32, down: bool, out: &mut Vec<Command>) {
        let changed = if down {
            self.keys.insert(ks)
        } else {
            self.keys.remove(&ks)
        };
        if changed {
            out.push(Command::Key(KeyEvent { keysym: ks, down }));
        }
    }

    fn release(&mut self, out: &mut Vec<Command>) {
        for ks in std::mem::take(&mut self.keys) {
            out.push(Command::Key(KeyEvent {
                keysym: ks,
                down: false,
            }));
        }
        for k in self.mods.release_all() {
            out.push(Command::Key(k));
        }
        if self.buttons != 0 {
            self.buttons = 0;
            out.push(Command::Motion {
                dx: 0,
                dy: 0,
                buttons: 0,
            });
        }
        self.fingers.clear();
        self.moved = egui::Vec2::ZERO;
    }

    /// Runs once per frame; returns what to send.
    pub fn update(&mut self, ctx: &egui::Context, touch: bool, pads: &mut Pads) -> Vec<Command> {
        let mut out = Vec::new();
        let want = self.on && self.supported;
        if want != self.applied {
            if !want {
                self.release(&mut out);
            }
            out.push(Command::GameMode(want));
            self.applied = want;
            if !touch {
                ctx.send_viewport_cmd(egui::ViewportCommand::CursorGrab(if want {
                    egui::CursorGrab::Confined
                } else {
                    egui::CursorGrab::None
                }));
                ctx.send_viewport_cmd(egui::ViewportCommand::CursorVisible(!want));
            }
        }
        if !want {
            if self.editing.take().is_some() {
                pads.save();
            }
            return out;
        }
        if touch {
            self.bar(ctx, pads, &mut out);
            if self.editing.is_some() {
                self.edit(ctx, pads);
            } else {
                self.touches(ctx, pads.pad(), &mut out);
            }
            self.draw(ctx, pads.pad());
        } else {
            self.desktop(ctx, &mut out);
        }
        // movement goes out once per frame
        let (dx, dy) = (self.moved.x.trunc(), self.moved.y.trunc());
        if dx != 0.0 || dy != 0.0 {
            self.moved -= egui::vec2(dx, dy);
            out.push(Command::Motion {
                dx: dx.clamp(-32000.0, 32000.0) as i16,
                dy: dy.clamp(-32000.0, 32000.0) as i16,
                buttons: self.buttons,
            });
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(16));
        out
    }

    fn desktop(&mut self, ctx: &egui::Context, out: &mut Vec<Command>) {
        let (events, mods, focused) =
            ctx.input(|i| (i.events.clone(), i.modifiers, i.viewport().focused));
        // Ctrl+Alt+G leaves; so does switching to another window
        let leave = mods.ctrl && mods.alt && ctx.input(|i| i.key_pressed(egui::Key::G));
        if leave || focused == Some(false) {
            self.on = false;
            return;
        }
        // Shift, Ctrl and Alt held on their own
        for k in self.mods.translate(&[], mods) {
            out.push(Command::Key(k));
        }
        for ev in events {
            match ev {
                egui::Event::Key {
                    key,
                    pressed,
                    repeat: false,
                    ..
                } => {
                    if let Some(ks) = keysym(key) {
                        self.key(ks, pressed, out);
                    }
                }
                egui::Event::MouseMoved(delta) => self.moved += delta,
                egui::Event::PointerButton {
                    button, pressed, ..
                } => {
                    let bit = match button {
                        egui::PointerButton::Primary => LEFT,
                        egui::PointerButton::Middle => MIDDLE,
                        egui::PointerButton::Secondary => RIGHT,
                        _ => 0,
                    };
                    self.set_buttons(bit, pressed, out);
                }
                egui::Event::MouseWheel { delta, .. } if delta.y != 0.0 => {
                    let bit = if delta.y > 0.0 { 8 } else { 16 };
                    for buttons in [self.buttons | bit, self.buttons] {
                        out.push(Command::Motion {
                            dx: 0,
                            dy: 0,
                            buttons,
                        });
                    }
                }
                _ => {}
            }
        }
        // the local cursor never reaches the edge of the window
        let center = ctx.screen_rect().center();
        ctx.send_viewport_cmd(egui::ViewportCommand::CursorPosition(center));
    }

    fn set_buttons(&mut self, bit: u8, down: bool, out: &mut Vec<Command>) {
        let new = if down {
            self.buttons | bit
        } else {
            self.buttons & !bit
        };
        if new != self.buttons {
            self.buttons = new;
            out.push(Command::Motion {
                dx: 0,
                dy: 0,
                buttons: new,
            });
        }
    }

    fn touches(&mut self, ctx: &egui::Context, pad: &pads::Pad, out: &mut Vec<Command>) {
        let screen = ctx.screen_rect();
        let events = ctx.input(|i| i.events.clone());
        for ev in events {
            let egui::Event::Touch { id, phase, pos, .. } = ev else {
                continue;
            };
            let id = id.0;
            match phase {
                egui::TouchPhase::Start => {
                    let menu = ctx
                        .layer_id_at(pos)
                        .is_some_and(|l| l.order != egui::Order::Background);
                    let finger = if menu {
                        Finger::Ignored
                    } else {
                        finger_at(pad, screen, pos)
                    };
                    match finger {
                        Finger::Button {
                            action: Action::Key(ks),
                            ..
                        } => self.key(ks, true, out),
                        Finger::Button {
                            action: Action::Mouse(b),
                            ..
                        } => self.set_buttons(b, true, out),
                        _ => {}
                    }
                    self.fingers.insert(id, finger);
                }
                egui::TouchPhase::Move => match self.fingers.get_mut(&id) {
                    Some(Finger::Look { last }) => {
                        self.moved += (pos - *last) * pad.look;
                        *last = pos;
                    }
                    Some(Finger::Stick { at, .. }) => *at = pos,
                    _ => {}
                },
                egui::TouchPhase::End | egui::TouchPhase::Cancel => {
                    match self.fingers.remove(&id) {
                        Some(Finger::Button {
                            action: Action::Key(ks),
                            ..
                        }) => {
                            // another finger may still hold the same key
                            let still = self.fingers.values().any(|f| {
                                matches!(f, Finger::Button { action: Action::Key(k), .. } if *k == ks)
                            });
                            if !still {
                                self.key(ks, false, out);
                            }
                        }
                        Some(Finger::Button {
                            action: Action::Mouse(b),
                            ..
                        }) => self.set_buttons(b, false, out),
                        _ => {}
                    }
                }
            }
        }
        // the sticks hold the keys of their direction (a button holding the
        // same key keeps it down)
        let mut want: Vec<u32> = Vec::new();
        let mut stick_keys_all: Vec<u32> = Vec::new();
        for c in &pad.controls {
            if let Kind::Stick(k) = c.kind {
                stick_keys_all.extend(k.keys());
            }
        }
        for f in self.fingers.values() {
            match f {
                Finger::Stick { from, at, keys, .. } => {
                    stick_keys_all.extend(keys);
                    want.extend(stick_keys(*at - *from, *keys));
                }
                Finger::Button {
                    action: Action::Key(k),
                    ..
                } => want.push(*k),
                _ => {}
            }
        }
        stick_keys_all.sort_unstable();
        stick_keys_all.dedup();
        for ks in stick_keys_all {
            self.key(ks, want.contains(&ks), out);
        }
    }

    /// Top bar: leave, choose the profile, edit and lock.
    fn bar(&mut self, ctx: &egui::Context, pads: &mut Pads, out: &mut Vec<Command>) {
        let mut pick = None;
        let mut edit = false;
        let mut lock = None;
        egui::Area::new(egui::Id::new("openvnc_game_bar"))
            .anchor(egui::Align2::CENTER_TOP, [0.0, 6.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if ui.button("Leave game").clicked() {
                            self.on = false;
                        }
                        let editing = self.editing.is_some();
                        ui.add_enabled_ui(!editing, |ui| {
                            egui::ComboBox::from_id_salt("openvnc_game_pad")
                                .selected_text(pads.pad().name.clone())
                                .show_ui(ui, |ui| {
                                    for (i, p) in pads.list.iter().enumerate() {
                                        if ui.selectable_label(i == pads.active(), &p.name).clicked() {
                                            pick = Some(i);
                                        }
                                    }
                                });
                        });
                        let locked = pads.pad().locked;
                        if !editing && !locked && ui.button("Edit").clicked() {
                            edit = true;
                        }
                        if !editing {
                            let (text, hint) = if locked {
                                ("Locked", "The controls cannot be edited or moved. Tap to unlock.")
                            } else {
                                ("Lock", "Locks the controls so they cannot be edited or moved by accident.")
                            };
                            if ui.selectable_label(locked, text).on_hover_text(hint).clicked() {
                                lock = Some(!locked);
                            }
                        }
                    });
                });
            });
        if let Some(i) = pick {
            self.release(out);
            pads.select(i);
        }
        if let Some(l) = lock {
            pads.pad_mut().locked = l;
            pads.save();
        }
        if edit {
            self.release(out);
            self.editing = Some(Editing::default());
        }
    }

    /// Moves and changes the controls; nothing goes to the host.
    fn edit(&mut self, ctx: &egui::Context, pads: &mut Pads) {
        let Some(ed) = self.editing.as_mut() else {
            return;
        };
        let screen = ctx.screen_rect();
        let (pressed, down, pos) = ctx.input(|i| {
            (
                i.pointer.primary_pressed(),
                i.pointer.primary_down(),
                i.pointer.interact_pos(),
            )
        });
        if let Some(pos) = pos {
            let menu = ctx
                .layer_id_at(pos)
                .is_some_and(|l| l.order != egui::Order::Background);
            if pressed && !menu {
                let pad = pads.pad();
                ed.selected = control_at(pad, screen, pos);
                ed.drag = ed
                    .selected
                    .map(|i| (i, pad.controls[i].center(screen) - pos));
            }
            if let Some((i, off)) = ed.drag.filter(|_| down) {
                if let Some(c) = pads.pad_mut().controls.get_mut(i) {
                    c.place(screen, pos + off);
                }
            }
        }
        if !down {
            ed.drag = None;
        }
        if pads::editor(ctx, pads, &mut ed.selected).done {
            self.editing = None;
            pads.save();
        }
    }

    fn draw(&self, ctx: &egui::Context, pad: &pads::Pad) {
        let screen = ctx.screen_rect();
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Middle,
            egui::Id::new("openvnc_game"),
        ));
        let fill = egui::Color32::from_black_alpha(90);
        let held = egui::Color32::from_white_alpha(90);
        let line = egui::Stroke::new(1.0_f32, egui::Color32::from_white_alpha(140));
        let chosen = egui::Stroke::new(3.0_f32, egui::Color32::YELLOW);
        let selected = self.editing.as_ref().and_then(|e| e.selected);
        for (i, c) in pad.controls.iter().enumerate() {
            let at = c.center(screen);
            let stroke = if selected == Some(i) { chosen } else { line };
            let font = egui::FontId::proportional((c.size * 0.45).clamp(10.0, 22.0));
            match &c.kind {
                Kind::Button { label, .. } => {
                    let down = self
                        .fingers
                        .values()
                        .any(|f| matches!(f, Finger::Button { control, .. } if *control == i));
                    painter.circle(at, c.size, if down { held } else { fill }, stroke);
                    painter.text(
                        at,
                        egui::Align2::CENTER_CENTER,
                        label,
                        font,
                        egui::Color32::WHITE,
                    );
                }
                Kind::Stick(_) => {
                    let active = self.fingers.values().find_map(|f| match f {
                        Finger::Stick {
                            control, from, at, ..
                        } if *control == i => Some((*from, *at)),
                        _ => None,
                    });
                    match active {
                        Some((from, to)) => {
                            painter.circle(from, c.size, fill, stroke);
                            let push = (to - from)
                                .clamp(egui::Vec2::splat(-c.size), egui::Vec2::splat(c.size));
                            painter.circle(from + push, c.size * 0.4, held, line);
                        }
                        None => {
                            painter.circle(at, c.size, fill, stroke);
                            painter.text(
                                at,
                                egui::Align2::CENTER_CENTER,
                                "Move",
                                font,
                                egui::Color32::WHITE,
                            );
                        }
                    }
                }
            }
        }
    }

    /// Offers game mode when the host detects a game.
    pub fn offer(&mut self, ctx: &egui::Context) {
        if !self.detected || self.on || self.dismissed {
            return;
        }
        let supported = self.supported;
        egui::Window::new("Game detected")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_TOP, [0.0, 48.0])
            .show(ctx, |ui| {
                ui.label(if supported {
                    "A full screen game seems to be running. Turn on game mode (beta)?"
                } else {
                    "A full screen game seems to be running. Game mode (beta) is off on that \
                     computer: turn it on in OpenVNC Config there. It ends all connections \
                     and uses more network."
                });
                ui.label(
                    egui::RichText::new(
                        "Some online games forbid simulated input and may ban the account.",
                    )
                    .small()
                    .weak(),
                );
                ui.horizontal(|ui| {
                    if supported && ui.button("Turn on").clicked() {
                        self.on = true;
                    }
                    let close = if supported { "Not now" } else { "OK" };
                    if ui.button(close).clicked() {
                        self.dismissed = true;
                    }
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_held_by_their_own_keysym() {
        assert_eq!(keysym(egui::Key::W), Some(0x77));
        assert_eq!(keysym(egui::Key::Num1), Some(0x31));
        assert_eq!(keysym(egui::Key::Space), Some(0x20));
        assert_eq!(keysym(egui::Key::Escape), Some(0xff1b));
    }

    #[test]
    fn stick_gives_eight_directions_with_a_dead_zone() {
        let wasd = pads::StickKeys::Wasd.keys();
        assert!(stick_keys(egui::vec2(5.0, 5.0), wasd).is_empty());
        assert_eq!(stick_keys(egui::vec2(0.0, -50.0), wasd), [0x77]);
        assert_eq!(stick_keys(egui::vec2(50.0, -50.0), wasd), [0x77, 0x64]);
        assert_eq!(stick_keys(egui::vec2(-50.0, 0.0), wasd), [0x61]);
        let arrows = pads::StickKeys::Arrows.keys();
        assert_eq!(stick_keys(egui::vec2(0.0, 50.0), arrows), [0xff54]);
    }

    #[test]
    fn leaving_releases_everything() {
        let mut game = Game::default();
        let mut out = Vec::new();
        game.key(0x77, true, &mut out);
        game.key(0x77, true, &mut out);
        game.set_buttons(LEFT, true, &mut out);
        assert_eq!(out.len(), 2);
        out.clear();
        game.release(&mut out);
        assert!(matches!(
            out[0],
            Command::Key(KeyEvent {
                keysym: 0x77,
                down: false
            })
        ));
        assert!(matches!(out[1], Command::Motion { buttons: 0, .. }));
    }

    #[test]
    fn touches_pick_buttons_before_sticks_and_look_elsewhere() {
        let pad = pads::Pad::standard();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 400.0));
        let fire = pad.controls[1].center(screen);
        assert!(matches!(
            finger_at(&pad, screen, fire),
            Finger::Button {
                action: Action::Mouse(LEFT),
                ..
            }
        ));
        let stick = pad.controls[0].center(screen) + egui::vec2(70.0, 0.0);
        assert!(matches!(
            finger_at(&pad, screen, stick),
            Finger::Stick { control: 0, .. }
        ));
        assert!(matches!(
            finger_at(&pad, screen, egui::pos2(400.0, 150.0)),
            Finger::Look { .. }
        ));
    }
}
