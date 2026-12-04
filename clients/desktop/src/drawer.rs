//! Side menu of the connection screen: saved connections and directory (AD)
//! sign-in profiles. On the phone it slides over the form (☰ button or swipe
//! from the left edge); on the desktop it is a collapsible panel.

use eframe::egui;

use super::profiles::{self, Profile};
use super::theme;
use super::{App, Security};

/// Side menu state.
#[derive(Default)]
pub(crate) struct Drawer {
    pub open: bool,
    /// Item being renamed and the new name.
    rename: Option<(Item, String)>,
    /// Item awaiting delete confirmation.
    delete: Option<Item>,
    /// Item whose actions are showing.
    expanded: Option<Item>,
}

impl Drawer {
    /// Drops pending actions (they point to list positions).
    pub fn reset(&mut self) {
        self.rename = None;
        self.delete = None;
        self.expanded = None;
    }
}

/// Directory profiles and the profile fields of the sign-in form.
#[derive(Default)]
pub(crate) struct ProfileUi {
    pub list: Vec<Profile>,
    name: String,
    /// Keep the password; off unless the user asks.
    keep: bool,
    /// Key of the profile being edited.
    editing: Option<String>,
    msg: Option<String>,
}

impl ProfileUi {
    pub fn load() -> Self {
        ProfileUi {
            list: profiles::load(),
            ..Default::default()
        }
    }

    /// Message shown with the profiles.
    pub fn notice(&mut self, text: &str) {
        self.msg = Some(text.to_owned());
    }

    fn store(&mut self) {
        if let Err(e) = profiles::save(&self.list) {
            self.msg = Some(format!("could not save the profiles: {e:#}"));
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Item {
    Session(usize),
    Profile(usize),
}

enum Action {
    Connect(usize),
    Use(usize),
    Edit(Item),
    Rename(Item, String),
    Delete(Item),
    NewSession,
    NewProfile,
}

impl App {
    /// Draws the side menu; must run before the central panel.
    pub(crate) fn drawer_ui(&mut self, ctx: &egui::Context) {
        self.catalog_poll();
        let mut action = None;
        if self.mobile {
            self.drawer_swipe(ctx);
            if self.drawer.open {
                self.drawer_overlay(ctx, &mut action);
            }
        } else {
            let open = self.drawer.open;
            egui::SidePanel::left("drawer")
                .resizable(true)
                .default_width(280.0)
                .show_animated(ctx, open, |ui| self.drawer_content(ui, &mut action));
        }
        if let Some(a) = action {
            self.drawer_apply(ctx, a);
        }
    }

    /// Swipe right from the left edge opens; swipe left closes.
    fn drawer_swipe(&mut self, ctx: &egui::Context) {
        let left = ctx.available_rect().left();
        let (origin, pos) = ctx.input(|i| (i.pointer.press_origin(), i.pointer.latest_pos()));
        let (Some(origin), Some(pos)) = (origin, pos) else {
            return;
        };
        let d = pos - origin;
        if d.x.abs() < 60.0 || d.x.abs() < 2.0 * d.y.abs() {
            return;
        }
        if d.x > 0.0 && origin.x < left + 40.0 {
            self.drawer.open = true;
        } else if d.x < 0.0 && self.drawer.rename.is_none() {
            self.drawer.open = false;
        }
    }

    fn drawer_overlay(&mut self, ctx: &egui::Context, action: &mut Option<Action>) {
        let rect = ctx.available_rect();
        // dimmed background: tapping it closes the menu
        egui::Area::new(egui::Id::new("drawer_scrim"))
            .order(egui::Order::Middle)
            .fixed_pos(rect.min)
            .show(ctx, |ui| {
                let r = ui.allocate_rect(rect, egui::Sense::click());
                ui.painter()
                    .rect_filled(rect, 0.0, egui::Color32::from_black_alpha(160));
                if r.clicked() {
                    self.drawer.open = false;
                }
            });
        egui::Area::new(egui::Id::new("drawer_panel"))
            .order(egui::Order::Foreground)
            .fixed_pos(rect.min)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(ui.visuals().panel_fill)
                    .inner_margin(egui::Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(rect.width() - 28.0);
                        ui.set_height(rect.height() - 28.0);
                        self.drawer_content(ui, action);
                    });
            });
    }

    fn drawer_content(&mut self, ui: &mut egui::Ui, action: &mut Option<Action>) {
        // client version pinned to the bottom, the sections scroll above it
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.label(
                egui::RichText::new(concat!("OpenVNC ", env!("CARGO_PKG_VERSION")))
                    .weak()
                    .small(),
            );
            ui.separator();
            ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                self.drawer_sections(ui, action);
            });
        });
    }

    fn drawer_sections(&mut self, ui: &mut egui::Ui, action: &mut Option<Action>) {
        egui::ScrollArea::vertical()
            .id_salt("drawer_scroll")
            .auto_shrink(false)
            .show(ui, |ui| {
                theme::compact(ui);
                ui.horizontal(|ui| {
                    ui.heading("Saved");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if theme::close_button(ui, "Hide the side menu") {
                            self.drawer.open = false;
                        }
                    });
                });
                theme::section(ui, "Connections");
                if self.cat.list.is_empty() {
                    ui.label(egui::RichText::new("No saved connections yet").weak());
                }
                for (i, e) in self.cat.list.iter().enumerate() {
                    let saved = if e.password.is_empty() {
                        ""
                    } else {
                        "  \u{00b7}  password saved"
                    };
                    let title = e.label();
                    let detail = format!("{}:{}{saved}", e.host, e.port);
                    let item = Item::Session(i);
                    if row(ui, &mut self.drawer, item, &title, &detail, &e.name, action) {
                        *action = Some(Action::Connect(i));
                    }
                }
                if ui.button("+ New connection").clicked() {
                    *action = Some(Action::NewSession);
                }
                if let Some(m) = &self.cat.msg {
                    ui.label(egui::RichText::new(m).weak());
                }

                ui.add_space(6.0);
                theme::section(ui, "Company sign-in (Active Directory)");
                if self.prof.list.is_empty() {
                    ui.label(egui::RichText::new("No profiles yet").weak());
                }
                for (i, p) in self.prof.list.iter().enumerate() {
                    let saved = if p.password.is_empty() {
                        ""
                    } else {
                        "  \u{00b7}  password saved"
                    };
                    let title = p.label();
                    let detail = format!("{}{saved}", p.url);
                    let item = Item::Profile(i);
                    if row(ui, &mut self.drawer, item, &title, &detail, &p.name, action) {
                        *action = Some(Action::Use(i));
                    }
                }
                if ui.button("+ New profile").clicked() {
                    *action = Some(Action::NewProfile);
                }
                if let Some(m) = &self.prof.msg {
                    ui.label(egui::RichText::new(m).weak());
                }
                self.link_section(ui);

                ui.add_space(6.0);
                ui.separator();
                self.transfer_section(ui);

                ui.add_space(6.0);
                ui.separator();
                if ui
                    .button("Network files")
                    .on_hover_text("FTP, SFTP, SCP and SMB: browse, transfer and map as a drive")
                    .clicked()
                {
                    self.netfs.open = true;
                    if self.mobile {
                        self.drawer.open = false;
                    }
                }
                if ui.button("Activity log").clicked() {
                    self.logs.show();
                    if self.mobile {
                        self.drawer.open = false;
                    }
                }
            });
    }

    /// Same import as the QR code of the connection sheet, from pasted text.
    fn link_section(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Add from a connection link")
            .id_salt("paste_link")
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.enroll.paste)
                        .hint_text("openvnc://enroll?...")
                        .desired_width(f32::INFINITY),
                );
                if ui.button("Read link").clicked()
                    && self.enroll.open(&self.enroll.paste.clone())
                    && self.mobile
                {
                    self.drawer.open = false;
                }
                if let Some(m) = &self.enroll.error {
                    ui.colored_label(egui::Color32::RED, m);
                }
            });
    }

    fn drawer_apply(&mut self, ctx: &egui::Context, action: Action) {
        // choosing something goes back to the form on the phone
        let leaves = matches!(
            action,
            Action::Connect(_)
                | Action::Use(_)
                | Action::Edit(_)
                | Action::NewSession
                | Action::NewProfile
        );
        self.drawer.reset();
        if leaves && self.mobile {
            self.drawer.open = false;
        }
        match action {
            Action::Connect(i) => self.drawer_connect(ctx, i),
            Action::Use(i) => self.use_profile(i),
            Action::Edit(Item::Session(i)) => {
                if let Some(e) = self.cat.list.get(i).cloned() {
                    self.apply_entry(&e);
                    self.central.on = false;
                    self.cat.editing = Some(e.key());
                    self.cat.msg = None;
                }
            }
            Action::Edit(Item::Profile(i)) => {
                self.use_profile(i);
                self.prof.editing = self.prof.list.get(i).map(Profile::key);
            }
            Action::Rename(Item::Session(i), name) => {
                let Some(mut e) = self.cat.list.get(i).cloned() else {
                    return;
                };
                e.name = name.trim().to_string();
                let key = e.key();
                let mut others = self.cat.list.iter().enumerate();
                if others.any(|(j, x)| j != i && x.key() == key) {
                    self.cat.msg = Some("Another saved connection already has this name".into());
                    return;
                }
                self.cat.list[i] = e;
                self.cat.editing = None;
                self.catalog_changed(ctx);
            }
            Action::Rename(Item::Profile(i), name) => {
                let Some(mut p) = self.prof.list.get(i).cloned() else {
                    return;
                };
                p.name = name.trim().to_string();
                let key = p.key();
                let mut others = self.prof.list.iter().enumerate();
                if others.any(|(j, x)| j != i && x.key() == key) {
                    self.prof.msg = Some("Another profile already has this name".into());
                    return;
                }
                self.prof.list[i] = p;
                self.prof.editing = None;
                self.prof.store();
            }
            Action::Delete(Item::Session(i)) => {
                if i < self.cat.list.len() {
                    self.cat.list.remove(i);
                    self.cat.editing = None;
                    self.cat.msg = Some("Connection deleted".into());
                    self.catalog_changed(ctx);
                }
            }
            Action::Delete(Item::Profile(i)) => {
                if i < self.prof.list.len() {
                    self.prof.list.remove(i);
                    self.prof.editing = None;
                    self.prof.msg = Some("Profile deleted".into());
                    self.prof.store();
                }
            }
            Action::NewSession => {
                self.apply_entry(&super::catalog::Entry {
                    shared: true,
                    ..Default::default()
                });
                self.cat.with_pw = true;
                self.cat.editing = None;
                self.central.on = false;
            }
            Action::NewProfile => {
                self.fill_sign_in(&Profile::default());
            }
        }
    }

    /// Connects right away when the saved connection has what it needs.
    fn drawer_connect(&mut self, ctx: &egui::Context, i: usize) {
        let Some(e) = self.cat.list.get(i).cloned() else {
            return;
        };
        self.apply_entry(&e);
        self.central.on = false;
        self.cat.editing = None;
        let ready = !e.password.is_empty() || !e.user.is_empty();
        let plain = self.security == Security::None && !e.password.is_empty();
        if ready && !plain {
            self.cat.msg = None;
            self.connect(ctx);
        } else {
            self.cat.msg = Some("Enter the password and tap Connect".into());
        }
    }

    /// Opens the company sign-in pre-filled; the user still taps Sign in.
    fn use_profile(&mut self, i: usize) {
        if let Some(p) = self.prof.list.get(i).cloned() {
            self.fill_sign_in(&p);
        }
    }

    pub(crate) fn fill_sign_in(&mut self, p: &Profile) {
        self.central.target = p.machine.clone();
        self.central.target_name = p.machine_name.clone();
        self.central.on = true;
        self.central.url = p.url.clone();
        self.central.ca = p.ca.clone();
        self.central.user = p.user.clone();
        self.central.password = p.password.clone();
        self.central.other_account = !p.user.is_empty();
        self.central.conn = None;
        self.central.machines.clear();
        self.central.busy = None;
        self.error = None;
        self.prof.name = p.name.clone();
        self.prof.keep = !p.password.is_empty();
        self.prof.editing = None;
        self.prof.msg = None;
    }

    /// "Save this profile", below the company sign-in.
    pub(crate) fn profile_form(&mut self, ui: &mut egui::Ui) {
        ui.add_space(10.0);
        let editing = self.prof.editing.is_some();
        let title = if editing {
            "Edit sign-in profile"
        } else {
            "Save this sign-in profile"
        };
        egui::CollapsingHeader::new(title)
            .id_salt("save_profile")
            .open(editing.then_some(true))
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.prof.name)
                        .hint_text("profile name (optional)")
                        .desired_width(f32::INFINITY),
                );
                ui.checkbox(&mut self.prof.keep, "Keep the password on this device")
                    .on_hover_text(
                        "Off: only the server, certificate and user are saved. On: the password \
                         is also stored on this device (encrypted on Windows and Android).",
                    );
                let ok = !self.central.url.trim().is_empty();
                let b = egui::Button::new("Save profile").min_size(egui::vec2(0.0, 36.0));
                if ui
                    .vertical_centered_justified(|ui| ui.add_enabled(ok, b))
                    .inner
                    .clicked()
                {
                    self.save_profile();
                }
            });
        if let Some(m) = &self.prof.msg {
            ui.label(egui::RichText::new(m).weak());
        }
    }

    fn save_profile(&mut self) {
        let mut p = Profile {
            name: self.prof.name.trim().to_string(),
            url: self.central.url.trim().to_string(),
            ca: self.central.ca.trim().to_string(),
            user: self.central.user.trim().to_string(),
            password: String::new(),
            machine: self.central.target.clone(),
            machine_name: self.central.target_name.clone(),
        };
        if self.prof.keep {
            p.password = self.central.password.clone();
            // the field is cleared after signing in: keep what was already saved
            if p.password.is_empty() {
                let same = |x: &&Profile| x.url == p.url && x.user == p.user;
                if let Some(old) = self.prof.list.iter().find(same) {
                    p.password = old.password.clone();
                }
            }
        }
        let key = p.key();
        let target = self.prof.editing.clone().unwrap_or_else(|| key.clone());
        let at = self.prof.list.iter().position(|x| x.key() == target);
        let mut others = self.prof.list.iter().enumerate();
        if others.any(|(i, x)| Some(i) != at && x.key() == key) {
            self.prof.msg = Some("Another profile already has this name".into());
            return;
        }
        let missing = self.prof.keep && p.password.is_empty();
        let what = p.label();
        match at {
            Some(i) => self.prof.list[i] = p,
            None if self.prof.list.len() < profiles::MAX => self.prof.list.push(p),
            None => {
                self.prof.msg = Some(format!("limit of {} profiles", profiles::MAX));
                return;
            }
        }
        self.prof.editing = None;
        self.drawer.reset();
        self.prof.msg = Some(if missing {
            format!("Profile \"{what}\" saved without a password: type it and save again")
        } else {
            format!("Profile \"{what}\" saved")
        });
        self.prof.store();
    }
}

/// One saved item: a card to tap, with its actions behind "...". Returns true
/// when the card is tapped.
fn row(
    ui: &mut egui::Ui,
    drawer: &mut Drawer,
    item: Item,
    title: &str,
    detail: &str,
    name: &str,
    action: &mut Option<Action>,
) -> bool {
    let mut tapped = false;
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(10.0)
        .inner_margin(egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let width = (ui.available_width() - 48.0).max(0.0);
                let card = egui::Button::new(format!("{title}\n{detail}"))
                    .frame(false)
                    .truncate()
                    .min_size(egui::vec2(width, 40.0));
                ui.allocate_ui_with_layout(
                    egui::vec2(width, 40.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| tapped = ui.add(card).clicked(),
                );
                let more = egui::Button::new("...").min_size(egui::vec2(40.0, 36.0));
                if ui.add(more).clicked() {
                    let open = drawer.expanded != Some(item);
                    drawer.reset();
                    drawer.expanded = open.then_some(item);
                }
            });
            if drawer.expanded != Some(item) {
                return;
            }
            match &mut drawer.rename {
                Some((it, new)) if *it == item => {
                    ui.add(
                        egui::TextEdit::singleline(new)
                            .hint_text("new name")
                            .desired_width(f32::INFINITY),
                    );
                    let new = new.clone();
                    ui.horizontal(|ui| {
                        if ui.button("OK").clicked() {
                            *action = Some(Action::Rename(item, new));
                        }
                        if ui.button("Cancel").clicked() {
                            drawer.rename = None;
                        }
                    });
                }
                _ => {
                    ui.horizontal_wrapped(|ui| {
                        if drawer.delete == Some(item) {
                            if ui.add(theme::danger("Confirm delete")).clicked() {
                                *action = Some(Action::Delete(item));
                            }
                            if ui.button("Cancel").clicked() {
                                drawer.delete = None;
                            }
                            return;
                        }
                        if ui.button("Edit").clicked() {
                            *action = Some(Action::Edit(item));
                        }
                        if ui.button("Rename").clicked() {
                            drawer.delete = None;
                            drawer.rename = Some((item, name.to_owned()));
                        }
                        if ui.add(theme::danger("Delete")).clicked() {
                            drawer.rename = None;
                            drawer.delete = Some(item);
                        }
                    });
                }
            }
        });
    tapped
}
