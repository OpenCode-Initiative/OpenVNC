//! Game mode button profiles: each person lays out the touch controls of
//! their games (which buttons, which keys, where and how big) and switches
//! between them with one tap.
//!
//! Stored in `game-pads.json` next to the saved connections. Positions are
//! fractions of the screen, so a layout survives a rotation or another phone.

use std::path::PathBuf;

use eframe::egui;
use serde_json::{json, Value};

use super::catalog;

/// Maximum number of profiles.
pub const MAX_PADS: usize = 20;
/// Maximum number of controls in one profile.
pub const MAX_CONTROLS: usize = 40;
const MAX_LABEL: usize = 12;
const MAX_NAME: usize = 40;
/// Control radius limits (points).
pub const MIN_SIZE: f32 = 16.0;
pub const MAX_SIZE: f32 = 120.0;
/// Finger movement to mouse movement limits.
pub const MIN_LOOK: f32 = 0.5;
pub const MAX_LOOK: f32 = 6.0;

/// Mouse button bits (RFB order).
pub const LEFT: u8 = 1;
pub const MIDDLE: u8 = 2;
pub const RIGHT: u8 = 4;

/// What a button holds while it is pressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Key(u32),
    Mouse(u8),
}

/// Keys a stick holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StickKeys {
    Wasd,
    Arrows,
}

impl StickKeys {
    /// Up, left, down and right.
    pub fn keys(self) -> [u32; 4] {
        match self {
            StickKeys::Wasd => [0x77, 0x61, 0x73, 0x64],
            StickKeys::Arrows => [0xff52, 0xff51, 0xff54, 0xff53],
        }
    }

    fn name(self) -> &'static str {
        match self {
            StickKeys::Wasd => "W A S D",
            StickKeys::Arrows => "Arrow keys",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Button { label: String, action: Action },
    Stick(StickKeys),
}

/// One control on the screen.
#[derive(Debug, Clone, PartialEq)]
pub struct Control {
    pub kind: Kind,
    /// Center, as a fraction of the screen width and height.
    pub x: f32,
    pub y: f32,
    /// Radius in points.
    pub size: f32,
}

impl Control {
    pub fn center(&self, screen: egui::Rect) -> egui::Pos2 {
        screen.min + egui::vec2(self.x * screen.width(), self.y * screen.height())
    }

    /// Moves the center to `pos`, kept inside the screen.
    pub fn place(&mut self, screen: egui::Rect, pos: egui::Pos2) {
        let w = screen.width().max(1.0);
        let h = screen.height().max(1.0);
        self.x = ((pos.x - screen.min.x) / w).clamp(0.0, 1.0);
        self.y = ((pos.y - screen.min.y) / h).clamp(0.0, 1.0);
    }

    fn button(label: &str, action: Action, x: f32, y: f32, size: f32) -> Control {
        Control {
            kind: Kind::Button {
                label: label.into(),
                action,
            },
            x,
            y,
            size,
        }
    }
}

/// A named layout of controls.
#[derive(Debug, Clone, PartialEq)]
pub struct Pad {
    pub name: String,
    pub controls: Vec<Control>,
    /// Locked: the layout cannot be edited or moved by accident.
    pub locked: bool,
    /// Finger movement to mouse movement.
    pub look: f32,
}

impl Pad {
    /// The layout game mode had before profiles existed.
    pub fn standard() -> Pad {
        use Action::{Key, Mouse};
        Pad {
            name: "Standard".into(),
            controls: vec![
                Control {
                    kind: Kind::Stick(StickKeys::Wasd),
                    x: 0.125,
                    y: 0.725,
                    size: 60.0,
                },
                Control::button("Fire", Mouse(LEFT), 0.912, 0.725, 38.0),
                Control::button("Aim", Mouse(RIGHT), 0.806, 0.825, 30.0),
                Control::button("Jump", Key(0x20), 0.925, 0.5, 30.0),
                Control::button("Shift", Key(0xffe1), 0.719, 0.9, 26.0),
                Control::button("Ctrl", Key(0xffe3), 0.644, 0.9, 26.0),
                Control::button("E", Key(0x65), 0.812, 0.638, 26.0),
                Control::button("R", Key(0x72), 0.825, 0.462, 26.0),
                Control::button("F", Key(0x66), 0.925, 0.325, 24.0),
                Control::button("Esc", Key(0xff1b), 0.831, 0.288, 24.0),
            ],
            locked: false,
            look: 2.0,
        }
    }

    fn empty(name: String) -> Pad {
        Pad {
            name,
            controls: vec![Control {
                kind: Kind::Stick(StickKeys::Wasd),
                x: 0.125,
                y: 0.725,
                size: 60.0,
            }],
            locked: false,
            look: 2.0,
        }
    }
}

/// Keys and mouse buttons a button can hold, with their names.
pub fn choices() -> Vec<(String, Action)> {
    use Action::{Key, Mouse};
    let mut v: Vec<(String, Action)> = vec![
        ("Mouse left".into(), Mouse(LEFT)),
        ("Mouse right".into(), Mouse(RIGHT)),
        ("Mouse middle".into(), Mouse(MIDDLE)),
        ("Space".into(), Key(0x20)),
        ("Shift".into(), Key(0xffe1)),
        ("Ctrl".into(), Key(0xffe3)),
        ("Alt".into(), Key(0xffe9)),
        ("Tab".into(), Key(0xff09)),
        ("Enter".into(), Key(0xff0d)),
        ("Esc".into(), Key(0xff1b)),
        ("Backspace".into(), Key(0xff08)),
        ("Up".into(), Key(0xff52)),
        ("Down".into(), Key(0xff54)),
        ("Left".into(), Key(0xff51)),
        ("Right".into(), Key(0xff53)),
    ];
    for c in 'A'..='Z' {
        v.push((c.to_string(), Key(u32::from(c.to_ascii_lowercase()))));
    }
    for c in '0'..='9' {
        v.push((c.to_string(), Key(u32::from(c))));
    }
    for n in 1..=12u32 {
        v.push((format!("F{n}"), Key(0xffbd + n)));
    }
    v
}

/// Name of what a button holds.
pub fn action_name(a: Action) -> String {
    choices()
        .into_iter()
        .find(|(_, x)| *x == a)
        .map(|(n, _)| n)
        .unwrap_or_else(|| match a {
            Action::Key(k) => format!("Key {k:#x}"),
            Action::Mouse(b) => format!("Mouse {b}"),
        })
}

/// All profiles and the one in use.
#[derive(Debug)]
pub struct Pads {
    pub list: Vec<Pad>,
    active: usize,
    /// Last save error, shown in the editor.
    pub error: Option<String>,
}

impl Default for Pads {
    fn default() -> Self {
        Pads {
            list: vec![Pad::standard()],
            active: 0,
            error: None,
        }
    }
}

impl Pads {
    pub fn active(&self) -> usize {
        self.active.min(self.list.len().saturating_sub(1))
    }

    pub fn pad(&self) -> &Pad {
        &self.list[self.active()]
    }

    pub fn pad_mut(&mut self) -> &mut Pad {
        let i = self.active();
        &mut self.list[i]
    }

    pub fn select(&mut self, i: usize) {
        if i < self.list.len() && i != self.active {
            self.active = i;
            self.save();
        }
    }

    fn unique_name(&self, base: &str) -> String {
        let taken = |n: &str| self.list.iter().any(|p| p.name.eq_ignore_ascii_case(n));
        if !taken(base) {
            return base.to_string();
        }
        (2..)
            .map(|i| format!("{base} {i}"))
            .find(|n| !taken(n))
            .unwrap_or_default()
    }

    /// Adds an empty profile and selects it.
    pub fn add(&mut self) {
        if self.list.len() < MAX_PADS {
            let name = self.unique_name("My game");
            self.list.push(Pad::empty(name));
            self.active = self.list.len() - 1;
        }
    }

    /// Copies the profile in use and selects the copy.
    pub fn duplicate(&mut self) {
        if self.list.len() < MAX_PADS {
            let mut p = self.pad().clone();
            p.name = self.unique_name(&p.name);
            p.locked = false;
            self.list.push(p);
            self.active = self.list.len() - 1;
        }
    }

    /// Removes the profile in use (the last one stays).
    pub fn remove(&mut self) {
        if self.list.len() > 1 {
            let i = self.active();
            self.list.remove(i);
            self.active = i.saturating_sub(1);
        }
    }

    /// Reads the profiles (the standard one if missing or corrupted).
    pub fn load() -> Pads {
        let Some(p) = default_path() else {
            return Pads::default();
        };
        let Ok(b) = std::fs::read(&p) else {
            return Pads::default();
        };
        match serde_json::from_slice::<Value>(&b) {
            Ok(v) => Pads::from_json(&v),
            Err(_) => {
                tracing::warn!("invalid game pads file: {}", p.display());
                Pads::default()
            }
        }
    }

    /// Writes the profiles; an error is kept for the editor to show.
    pub fn save(&mut self) {
        let r = default_path()
            .ok_or_else(|| anyhow::anyhow!("no config folder"))
            .and_then(|p| catalog::write_file(&p, &self.to_json()));
        self.error = r.err().map(|e| format!("Could not save the profiles: {e}"));
    }

    fn to_json(&self) -> Value {
        let pads: Vec<Value> = self
            .list
            .iter()
            .map(|p| {
                let controls: Vec<Value> = p
                    .controls
                    .iter()
                    .map(|c| {
                        let mut v = match &c.kind {
                            Kind::Button {
                                label,
                                action: Action::Key(k),
                            } => json!({"type": "button", "label": label, "key": k}),
                            Kind::Button {
                                label,
                                action: Action::Mouse(b),
                            } => json!({"type": "button", "label": label, "mouse": b}),
                            Kind::Stick(k) => json!({"type": "stick", "keys": match k {
                                StickKeys::Wasd => "wasd",
                                StickKeys::Arrows => "arrows",
                            }}),
                        };
                        if let Some(o) = v.as_object_mut() {
                            o.insert("x".into(), json!(c.x));
                            o.insert("y".into(), json!(c.y));
                            o.insert("size".into(), json!(c.size));
                        }
                        v
                    })
                    .collect();
                json!({"name": p.name, "locked": p.locked, "look": p.look, "controls": controls})
            })
            .collect();
        json!({"version": 1, "active": self.active(), "pads": pads})
    }

    fn from_json(v: &Value) -> Pads {
        let mut list: Vec<Pad> = v
            .get("pads")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(MAX_PADS)
            .filter_map(pad_from_json)
            .collect();
        if list.is_empty() {
            list.push(Pad::standard());
        }
        let active = v
            .get("active")
            .and_then(Value::as_u64)
            .map_or(0, |a| (a as usize).min(list.len() - 1));
        Pads {
            list,
            active,
            error: None,
        }
    }
}

fn default_path() -> Option<PathBuf> {
    Some(catalog::default_path()?.with_file_name("game-pads.json"))
}

fn text(v: &Value, k: &str, max: usize) -> String {
    v.get(k)
        .and_then(Value::as_str)
        .map(|s| s.chars().filter(|c| !c.is_control()).take(max).collect())
        .unwrap_or_default()
}

fn number(v: &Value, k: &str, min: f32, max: f32, default: f32) -> f32 {
    v.get(k)
        .and_then(Value::as_f64)
        .map(|n| n as f32)
        .filter(|n| n.is_finite())
        .map_or(default, |n| n.clamp(min, max))
}

fn pad_from_json(v: &Value) -> Option<Pad> {
    let name = text(v, "name", MAX_NAME);
    if name.trim().is_empty() {
        return None;
    }
    let controls = v
        .get("controls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_CONTROLS)
        .filter_map(control_from_json)
        .collect();
    Some(Pad {
        name,
        controls,
        locked: v.get("locked").and_then(Value::as_bool).unwrap_or(false),
        look: number(v, "look", MIN_LOOK, MAX_LOOK, 2.0),
    })
}

fn control_from_json(v: &Value) -> Option<Control> {
    let kind = match v.get("type").and_then(Value::as_str)? {
        "button" => {
            let action = if let Some(k) = v.get("key").and_then(Value::as_u64) {
                (1..=0xff_ffff)
                    .contains(&k)
                    .then_some(Action::Key(k as u32))?
            } else {
                let b = v.get("mouse").and_then(Value::as_u64)?;
                [LEFT, MIDDLE, RIGHT]
                    .into_iter()
                    .find(|x| u64::from(*x) == b)
                    .map(Action::Mouse)?
            };
            Kind::Button {
                label: text(v, "label", MAX_LABEL),
                action,
            }
        }
        "stick" => Kind::Stick(match v.get("keys").and_then(Value::as_str) {
            Some("arrows") => StickKeys::Arrows,
            _ => StickKeys::Wasd,
        }),
        _ => return None,
    };
    Some(Control {
        kind,
        x: number(v, "x", 0.0, 1.0, 0.5),
        y: number(v, "y", 0.0, 1.0, 0.5),
        size: number(v, "size", MIN_SIZE, MAX_SIZE, 30.0),
    })
}

/// What the editor window asks for.
#[derive(Debug, Default, PartialEq)]
pub struct EditorOut {
    pub done: bool,
}

/// The editor window: profile name, controls and their keys and sizes.
/// Controls are moved by dragging them on the screen.
pub fn editor(ctx: &egui::Context, pads: &mut Pads, selected: &mut Option<usize>) -> EditorOut {
    let mut out = EditorOut::default();
    egui::Window::new("Edit controls")
        .collapsible(true)
        .resizable(false)
        .default_pos(ctx.screen_rect().center_top() + egui::vec2(-150.0, 50.0))
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .max_height(ctx.screen_rect().height() * 0.6)
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new("Drag a control to move it. Tap it to change it.")
                            .small()
                            .weak(),
                    );
                    let pad = pads.pad_mut();
                    ui.horizontal(|ui| {
                        ui.label("Profile name");
                        ui.add(egui::TextEdit::singleline(&mut pad.name).char_limit(MAX_NAME));
                    });
                    ui.add(
                        egui::Slider::new(&mut pad.look, MIN_LOOK..=MAX_LOOK).text("Look speed"),
                    );
                    ui.horizontal(|ui| {
                        let room = pad.controls.len() < MAX_CONTROLS;
                        if ui
                            .add_enabled(room, egui::Button::new("Add button"))
                            .clicked()
                        {
                            pad.controls.push(Control::button(
                                "Q",
                                Action::Key(0x71),
                                0.5,
                                0.5,
                                30.0,
                            ));
                            *selected = Some(pad.controls.len() - 1);
                        }
                        if ui
                            .add_enabled(room, egui::Button::new("Add stick"))
                            .clicked()
                        {
                            pad.controls.push(Control {
                                kind: Kind::Stick(StickKeys::Wasd),
                                x: 0.3,
                                y: 0.6,
                                size: 60.0,
                            });
                            *selected = Some(pad.controls.len() - 1);
                        }
                    });
                    ui.separator();
                    match selected.and_then(|i| pad.controls.get_mut(i)) {
                        None => {
                            ui.label(egui::RichText::new("No control selected.").weak());
                        }
                        Some(c) => {
                            let mut remove = false;
                            match &mut c.kind {
                                Kind::Button { label, action } => {
                                    ui.horizontal(|ui| {
                                        ui.label("Label");
                                        ui.add(
                                            egui::TextEdit::singleline(label).char_limit(MAX_LABEL),
                                        );
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label("Holds");
                                        egui::ComboBox::from_id_salt("openvnc_pad_action")
                                            .selected_text(action_name(*action))
                                            .height(300.0)
                                            .show_ui(ui, |ui| {
                                                for (name, a) in choices() {
                                                    if ui
                                                        .selectable_label(*action == a, &name)
                                                        .clicked()
                                                    {
                                                        // the label follows the key unless it was renamed
                                                        if *label == action_name(*action)
                                                            || label.is_empty()
                                                        {
                                                            *label = name
                                                                .chars()
                                                                .take(MAX_LABEL)
                                                                .collect();
                                                        }
                                                        *action = a;
                                                    }
                                                }
                                            });
                                    });
                                }
                                Kind::Stick(keys) => {
                                    ui.horizontal(|ui| {
                                        ui.label("Stick moves with");
                                        for k in [StickKeys::Wasd, StickKeys::Arrows] {
                                            ui.radio_value(keys, k, k.name());
                                        }
                                    });
                                }
                            }
                            ui.add(
                                egui::Slider::new(&mut c.size, MIN_SIZE..=MAX_SIZE).text("Size"),
                            );
                            if ui.button("Remove this control").clicked() {
                                remove = true;
                            }
                            if remove {
                                if let Some(i) = selected.take() {
                                    pad.controls.remove(i);
                                }
                            }
                        }
                    }
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(
                                pads.list.len() < MAX_PADS,
                                egui::Button::new("New profile"),
                            )
                            .clicked()
                        {
                            pads.add();
                            *selected = None;
                        }
                        if ui
                            .add_enabled(pads.list.len() < MAX_PADS, egui::Button::new("Duplicate"))
                            .clicked()
                        {
                            pads.duplicate();
                            *selected = None;
                        }
                        if ui
                            .add_enabled(pads.list.len() > 1, egui::Button::new("Delete profile"))
                            .on_hover_text("Deletes this profile for good")
                            .clicked()
                        {
                            pads.remove();
                            *selected = None;
                        }
                    });
                    if let Some(e) = &pads.error {
                        ui.colored_label(ui.visuals().error_fg_color, e);
                    }
                    if ui.button("Done").clicked() {
                        out.done = true;
                    }
                });
        });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_survive_a_save_and_load() {
        let mut pads = Pads::default();
        pads.duplicate();
        pads.pad_mut().locked = true;
        pads.pad_mut()
            .controls
            .push(Control::button("M", Action::Mouse(MIDDLE), 0.1, 0.2, 20.0));
        let back = Pads::from_json(&pads.to_json());
        assert_eq!(back.list, pads.list);
        assert_eq!(back.active(), 1);
    }

    #[test]
    fn bad_values_are_clamped_or_dropped() {
        let v = json!({"active": 9, "pads": [
            {"name": "", "controls": []},
            {"name": "x", "look": 99, "controls": [
                {"type": "button", "label": "a\nb", "key": 0, "x": 0.5, "y": 0.5},
                {"type": "button", "label": "ok", "mouse": 3},
                {"type": "button", "label": "ok", "key": 0x61, "x": -4, "y": 9, "size": 1000},
                {"type": "stick", "keys": "arrows"},
                {"type": "laser"}
            ]}
        ]});
        let p = Pads::from_json(&v);
        assert_eq!(p.list.len(), 1);
        assert_eq!(p.active(), 0);
        let pad = p.pad();
        assert_eq!(pad.look, MAX_LOOK);
        assert_eq!(pad.controls.len(), 2);
        assert_eq!(
            (pad.controls[0].x, pad.controls[0].y, pad.controls[0].size),
            (0.0, 1.0, MAX_SIZE)
        );
        assert_eq!(pad.controls[1].kind, Kind::Stick(StickKeys::Arrows));
    }

    #[test]
    fn the_last_profile_stays_and_names_do_not_repeat() {
        let mut pads = Pads::default();
        pads.remove();
        assert_eq!(pads.list.len(), 1);
        pads.duplicate();
        assert_eq!(pads.pad().name, "Standard 2");
    }
}
