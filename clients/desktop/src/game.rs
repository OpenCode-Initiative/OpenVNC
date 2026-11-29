//! Game mode (beta): the mouse moves relatively, keys stay held as long as they are
//! held here, and a touch screen gets a stick, a look area and buttons.

use std::collections::{HashMap, HashSet};

use eframe::egui;
use openvnc_client::Command;
use openvnc_core::KeyEvent;

use super::input;

/// Mouse button bits (RFB order).
const LEFT: u8 = 1;
const MIDDLE: u8 = 2;
const RIGHT: u8 = 4;

/// Finger movement to mouse movement.
const TOUCH_LOOK: f32 = 2.0;
/// Distance from where the stick was touched that counts as a direction.
const STICK_DEAD: f32 = 18.0;
const STICK_RADIUS: f32 = 60.0;

/// What a button on the screen holds.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Action {
    Key(u32),
    Mouse(u8),
    Exit,
}

/// Label, position from the bottom right corner (points), radius and action.
const BUTTONS: [(&str, f32, f32, f32, Action); 9] = [
    ("Fire", 70.0, 110.0, 38.0, Action::Mouse(LEFT)),
    ("Aim", 155.0, 70.0, 30.0, Action::Mouse(RIGHT)),
    ("Jump", 60.0, 200.0, 30.0, Action::Key(0x20)),
    ("Shift", 225.0, 40.0, 26.0, Action::Key(0xffe1)),
    ("Ctrl", 285.0, 40.0, 26.0, Action::Key(0xffe3)),
    ("E", 150.0, 145.0, 26.0, Action::Key(0x65)),
    ("R", 140.0, 215.0, 26.0, Action::Key(0x72)),
    ("F", 60.0, 270.0, 24.0, Action::Key(0x66)),
    ("Esc", 135.0, 285.0, 24.0, Action::Key(0xff1b)),
];

/// What a finger is doing.
#[derive(Debug, Clone, Copy)]
enum Finger {
    Stick {
        from: egui::Pos2,
        at: egui::Pos2,
    },
    Look {
        last: egui::Pos2,
    },
    Button(Action),
    /// Started on a menu or window: not part of the game.
    Ignored,
}

/// Game mode of one connection.
#[derive(Debug, Default)]
pub struct Game {
    /// Game mode is turned on at the host.
    pub supported: bool,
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

/// W, A, S and D for a stick pushed by `push`.
fn stick_keys(push: egui::Vec2) -> Vec<u32> {
    if push.length() < STICK_DEAD {
        return Vec::new();
    }
    let n = push.normalized();
    // sin(22.5 degrees): eight directions
    let mut keys = Vec::new();
    for (on, ks) in [
        (n.y < -0.38, 0x77),
        (n.x < -0.38, 0x61),
        (n.y > 0.38, 0x73),
        (n.x > 0.38, 0x64),
    ] {
        if on {
            keys.push(ks);
        }
    }
    keys
}

fn button_at(screen: egui::Rect, pos: egui::Pos2) -> Option<Action> {
    if exit_rect(screen).contains(pos) {
        return Some(Action::Exit);
    }
    BUTTONS
        .iter()
        .find(|(_, x, y, r, _)| (screen.right_bottom() - egui::vec2(*x, *y)).distance(pos) <= *r)
        .map(|b| b.4)
}

fn exit_rect(screen: egui::Rect) -> egui::Rect {
    egui::Rect::from_center_size(
        egui::pos2(screen.center().x, screen.top() + 22.0),
        egui::vec2(110.0, 30.0),
    )
}

impl Game {
    /// The host told whether a game is running and whether game mode is on.
    pub fn hint(&mut self, detected: bool, enabled: bool) {
        self.supported = enabled;
        if !detected {
            self.dismissed = false;
        }
        self.detected = detected;
    }

    /// The connection was lost: the host forgets the mode.
    pub fn disconnected(&mut self) {
        self.supported = false;
        self.detected = false;
        self.applied = false;
        self.keys.clear();
        self.buttons = 0;
        self.fingers.clear();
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
    pub fn update(&mut self, ctx: &egui::Context, touch: bool) -> Vec<Command> {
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
            return out;
        }
        if touch {
            self.touches(ctx, &mut out);
            self.draw(ctx);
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

    fn touches(&mut self, ctx: &egui::Context, out: &mut Vec<Command>) {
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
                    } else if let Some(a) = button_at(screen, pos) {
                        Finger::Button(a)
                    } else if pos.x < screen.left() + screen.width() * 0.4 {
                        Finger::Stick { from: pos, at: pos }
                    } else {
                        Finger::Look { last: pos }
                    };
                    match finger {
                        Finger::Button(Action::Key(ks)) => self.key(ks, true, out),
                        Finger::Button(Action::Mouse(b)) => self.set_buttons(b, true, out),
                        Finger::Button(Action::Exit) => self.on = false,
                        _ => {}
                    }
                    self.fingers.insert(id, finger);
                }
                egui::TouchPhase::Move => match self.fingers.get_mut(&id) {
                    Some(Finger::Look { last }) => {
                        self.moved += (pos - *last) * TOUCH_LOOK;
                        *last = pos;
                    }
                    Some(Finger::Stick { at, .. }) => *at = pos,
                    _ => {}
                },
                egui::TouchPhase::End | egui::TouchPhase::Cancel => {
                    match self.fingers.remove(&id) {
                        Some(Finger::Button(Action::Key(ks))) => self.key(ks, false, out),
                        Some(Finger::Button(Action::Mouse(b))) => self.set_buttons(b, false, out),
                        _ => {}
                    }
                }
            }
        }
        // the stick holds the keys of its direction
        let want: Vec<u32> = self
            .fingers
            .values()
            .filter_map(|f| match f {
                Finger::Stick { from, at } => Some(stick_keys(*at - *from)),
                _ => None,
            })
            .flatten()
            .collect();
        for ks in [0x77, 0x61, 0x73, 0x64] {
            self.key(ks, want.contains(&ks), out);
        }
    }

    fn draw(&self, ctx: &egui::Context) {
        let screen = ctx.screen_rect();
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Middle,
            egui::Id::new("openvnc_game"),
        ));
        let fill = egui::Color32::from_black_alpha(90);
        let held = egui::Color32::from_white_alpha(90);
        let line = egui::Stroke::new(1.0_f32, egui::Color32::from_white_alpha(140));
        let label = |pos: egui::Pos2, text: &str| {
            painter.text(
                pos,
                egui::Align2::CENTER_CENTER,
                text,
                egui::FontId::proportional(14.0),
                egui::Color32::WHITE,
            );
        };
        for (text, x, y, r, action) in BUTTONS {
            let at = screen.right_bottom() - egui::vec2(x, y);
            let down = self
                .fingers
                .values()
                .any(|f| matches!(f, Finger::Button(a) if *a == action));
            painter.circle(at, r, if down { held } else { fill }, line);
            label(at, text);
        }
        let exit = exit_rect(screen);
        painter.rect(exit, 8.0, fill, line, egui::StrokeKind::Inside);
        label(exit.center(), "Leave game");
        let mut stick = false;
        for f in self.fingers.values() {
            if let Finger::Stick { from, at } = f {
                stick = true;
                painter.circle(*from, STICK_RADIUS, fill, line);
                let push = (*at - *from).clamp(
                    egui::Vec2::splat(-STICK_RADIUS),
                    egui::Vec2::splat(STICK_RADIUS),
                );
                painter.circle(*from + push, 24.0, held, line);
            }
        }
        if !stick {
            let at = screen.left_bottom() + egui::vec2(100.0, -110.0);
            painter.circle(at, STICK_RADIUS, fill, line);
            label(at, "Move");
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
        assert!(stick_keys(egui::vec2(5.0, 5.0)).is_empty());
        assert_eq!(stick_keys(egui::vec2(0.0, -50.0)), [0x77]);
        assert_eq!(stick_keys(egui::vec2(50.0, -50.0)), [0x77, 0x64]);
        assert_eq!(stick_keys(egui::vec2(-50.0, 0.0)), [0x61]);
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
}
