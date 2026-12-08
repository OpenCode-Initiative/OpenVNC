//! "Network files": browse and transfer over FTP/FTPS, SFTP/SCP and SMB
//! ([`openvnc_netfs`]), and map a share as a local drive. Works without a
//! VNC session.
//!
//! The netfs API is blocking: each browser runs two worker threads (one for
//! listing and file operations, one for the transfer queue), each with its
//! own connection, opened on first use. Passwords and file contents are never
//! logged.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use eframe::egui;
use openvnc_netfs::{Entry, Proto, RemoteFs, Target};
use serde_json::{json, Value};

use super::explorer::{fmt_time, local_roots, valid_name};
use super::{catalog, secret, transfer};

const ORANGE: egui::Color32 = egui::Color32::from_rgb(220, 160, 0);
const RED: egui::Color32 = egui::Color32::from_rgb(220, 90, 90);
const PROTOS: [Proto; 5] = [Proto::Ftp, Proto::Ftps, Proto::Sftp, Proto::Scp, Proto::Smb];
/// Most saved connections kept.
const MAX_SAVED: usize = 200;

fn proto_name(p: Proto) -> &'static str {
    match p {
        Proto::Ftp => "FTP",
        Proto::Ftps => "FTPS",
        Proto::Sftp => "SFTP",
        Proto::Scp => "SCP",
        Proto::Smb => "SMB",
    }
}

fn proto_parse(s: &str) -> Option<Proto> {
    PROTOS
        .into_iter()
        .find(|p| proto_name(*p).eq_ignore_ascii_case(s))
}

// ------------------------------------------------------------ saved entries

/// A saved connection. `password` is empty when not stored.
#[derive(Clone)]
struct Saved {
    name: String,
    proto: Proto,
    host: String,
    port: u16,
    user: String,
    share: String,
    password: String,
}

impl Saved {
    fn target(&self) -> Target {
        Target {
            proto: self.proto,
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            password: self.password.clone(),
            share: self.share.clone(),
        }
    }

    fn from_json(v: &Value) -> Option<Saved> {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(|s| s.chars().take(512).collect::<String>())
                .unwrap_or_default()
        };
        let proto = proto_parse(&s("proto"))?;
        let host = s("host");
        if host.trim().is_empty() {
            return None;
        }
        Some(Saved {
            name: s("name"),
            proto,
            port: v
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(proto.default_port()),
            host,
            user: s("user"),
            share: s("share"),
            password: secret::read(v),
        })
    }
}

fn store_path() -> Option<PathBuf> {
    Some(catalog::default_path()?.with_file_name("netfs.json"))
}

fn load_saved() -> Vec<Saved> {
    let Some(p) = store_path() else {
        return Vec::new();
    };
    let Ok(b) = std::fs::read(&p) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_slice::<Value>(&b) else {
        tracing::warn!("invalid network files list: {}", p.display());
        return Vec::new();
    };
    v.get("entries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_SAVED)
        .filter_map(Saved::from_json)
        .collect()
}

/// Writes the list; passwords go through the secret store. Fails after
/// writing if a password could not be encrypted (it is left out).
fn store_saved(list: &[Saved]) -> anyhow::Result<()> {
    let p = store_path().ok_or_else(|| anyhow::anyhow!("no config folder"))?;
    let mut lost = false;
    let items: Vec<Value> = list
        .iter()
        .take(MAX_SAVED)
        .map(|x| {
            let mut v = json!({
                "name": x.name, "proto": proto_name(x.proto), "host": x.host,
                "port": x.port, "user": x.user, "share": x.share,
            });
            if !x.password.is_empty() {
                if let Some(o) = v.as_object_mut() {
                    lost |= !secret::seal_into(o, &x.password);
                }
            }
            v
        })
        .collect();
    catalog::write_file(&p, &json!({"version": 1, "entries": items}))?;
    anyhow::ensure!(!lost, catalog::NOT_ENCRYPTED);
    Ok(())
}

// --------------------------------------------------------------------- form

struct Form {
    proto: Proto,
    host: String,
    port: String,
    user: String,
    password: String,
    share: String,
    name: String,
    save_pw: bool,
    /// Drive letter to map to (None = first free one).
    #[cfg_attr(target_os = "android", allow(dead_code))]
    letter: Option<char>,
    /// Map again at sign-in.
    #[cfg_attr(target_os = "android", allow(dead_code))]
    persistent: bool,
}

impl Default for Form {
    fn default() -> Self {
        Form {
            proto: Proto::Sftp,
            host: String::new(),
            port: Proto::Sftp.default_port().to_string(),
            user: String::new(),
            password: String::new(),
            share: String::new(),
            name: String::new(),
            save_pw: false,
            letter: None,
            persistent: false,
        }
    }
}

impl Form {
    fn target(&self) -> Result<Target, String> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err("Enter the host.".into());
        }
        let port = match self.port.trim() {
            "" => self.proto.default_port(),
            p => p.parse().map_err(|_| "Invalid port.".to_string())?,
        };
        if self.proto == Proto::Smb && self.share.trim().is_empty() {
            return Err("Enter the share name.".into());
        }
        Ok(Target {
            proto: self.proto,
            host: host.to_string(),
            port,
            user: self.user.trim().to_string(),
            password: self.password.clone(),
            share: self.share.trim().to_string(),
        })
    }

    fn fill(&mut self, s: &Saved) {
        self.proto = s.proto;
        self.host = s.host.clone();
        self.port = s.port.to_string();
        self.user = s.user.clone();
        self.password = s.password.clone();
        self.share = s.share.clone();
        self.name = s.name.clone();
        self.save_pw = !s.password.is_empty();
    }
}

// ------------------------------------------------------------ mapped drives

#[cfg(not(target_os = "android"))]
use openvnc_netfs::mount;

#[cfg(not(target_os = "android"))]
struct MapDone {
    /// Folder to open on success.
    result: Result<Option<PathBuf>, String>,
    list: Vec<mount::Mapped>,
    free: Vec<char>,
}

#[cfg(not(target_os = "android"))]
#[derive(Default)]
struct Maps {
    list: Vec<mount::Mapped>,
    free: Vec<char>,
    busy: bool,
    msg: String,
    error: bool,
    inbox: Arc<Mutex<Option<MapDone>>>,
}

#[cfg(not(target_os = "android"))]
impl Maps {
    /// Runs a (slow) mount call on a thread, then reloads the drive list.
    fn run(
        &mut self,
        ctx: &egui::Context,
        f: impl FnOnce() -> Result<Option<PathBuf>, String> + Send + 'static,
    ) {
        self.busy = true;
        self.msg.clear();
        let inbox = self.inbox.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = f();
            let done = MapDone {
                result,
                list: mount::mapped(),
                free: mount::free_letters(),
            };
            if let Ok(mut s) = inbox.lock() {
                *s = Some(done);
            }
            ctx.request_repaint();
        });
    }

    fn poll(&mut self) {
        let Some(d) = self.inbox.lock().ok().and_then(|mut s| s.take()) else {
            return;
        };
        self.busy = false;
        self.list = d.list;
        self.free = d.free;
        match d.result {
            Ok(Some(p)) => {
                self.msg = format!("Mapped as {}", p.display());
                self.error = false;
                super::open_path(&p);
            }
            Ok(None) => {}
            Err(e) => {
                self.msg = e;
                self.error = true;
            }
        }
    }
}

// ------------------------------------------------------------------ window

/// "Network files" window state.
#[derive(Default)]
pub(crate) struct NetFiles {
    pub open: bool,
    loaded: bool,
    form: Form,
    saved: Vec<Saved>,
    msg: String,
    browser: Option<Browser>,
    #[cfg(not(target_os = "android"))]
    maps: Maps,
    /// Window area (last frame), to claim OS drops.
    win_rect: Option<egui::Rect>,
}

enum SavedAct {
    Connect(usize),
    #[cfg_attr(target_os = "android", allow(dead_code))]
    Map(usize),
    Edit(usize),
    Delete(usize),
}

impl NetFiles {
    /// Draws the window when open.
    pub(crate) fn show(&mut self, ctx: &egui::Context, mobile: bool) {
        if !self.open {
            self.win_rect = None;
            return;
        }
        if !self.loaded {
            self.loaded = true;
            self.saved = load_saved();
            #[cfg(not(target_os = "android"))]
            self.maps.run(ctx, || Ok(None));
        }
        #[cfg(not(target_os = "android"))]
        self.maps.poll();
        let mut open = true;
        let mut w = egui::Window::new("Network files")
            .id(egui::Id::new("netfs_window"))
            .open(&mut open)
            .resizable(true)
            .default_size([960.0, 620.0]);
        if mobile {
            w = w.collapsible(false).fixed_rect(ctx.available_rect());
        }
        let r = w.show(ctx, |ui| self.ui(ui, mobile));
        self.win_rect = r.map(|r| r.response.rect);
        self.open = open;
    }

    /// Whether OS files dropped this frame land on this window (it handles
    /// them itself), so the caller must not send them elsewhere.
    pub(crate) fn claims_drop(&self, ctx: &egui::Context) -> bool {
        let Some(rect) = self.win_rect.filter(|_| self.open) else {
            return false;
        };
        ctx.input(|i| i.pointer.latest_pos())
            .is_some_and(|p| rect.contains(p))
    }

    fn ui(&mut self, ui: &mut egui::Ui, mobile: bool) {
        if let Some(b) = &mut self.browser {
            let mut close = false;
            ui.horizontal(|ui| {
                ui.strong(&b.title);
                if !b.encrypted {
                    ui.colored_label(ORANGE, "unencrypted");
                }
                if ui.button("Disconnect").clicked() {
                    close = true;
                }
            });
            b.ui(ui, mobile);
            if close {
                self.browser = None;
            }
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("netfs_home")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.form_ui(ui);
                ui.add_space(8.0);
                ui.separator();
                self.saved_ui(ui);
                #[cfg(not(target_os = "android"))]
                {
                    ui.add_space(8.0);
                    ui.separator();
                    self.maps_ui(ui);
                }
            });
    }

    fn form_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Connect");
        let f = &mut self.form;
        egui::Grid::new("netfs_form").num_columns(2).show(ui, |ui| {
            ui.label("Protocol");
            let before = f.proto;
            egui::ComboBox::from_id_salt("netfs_proto")
                .selected_text(proto_name(f.proto))
                .show_ui(ui, |ui| {
                    for p in PROTOS {
                        ui.selectable_value(&mut f.proto, p, proto_name(p));
                    }
                });
            // the port follows the protocol unless the user changed it
            if f.proto != before
                && (f.port.trim().is_empty() || f.port.trim() == before.default_port().to_string())
            {
                f.port = f.proto.default_port().to_string();
            }
            ui.end_row();
            ui.label("Host");
            ui.text_edit_singleline(&mut f.host);
            ui.end_row();
            ui.label("Port");
            ui.add(egui::TextEdit::singleline(&mut f.port).desired_width(80.0));
            ui.end_row();
            ui.label("User");
            ui.text_edit_singleline(&mut f.user);
            ui.end_row();
            ui.label("Password");
            ui.add(egui::TextEdit::singleline(&mut f.password).password(true));
            ui.end_row();
            ui.label(if f.proto == Proto::Smb {
                "Share"
            } else {
                "Start folder"
            });
            ui.text_edit_singleline(&mut f.share);
            ui.end_row();
            ui.label("Name");
            ui.add(egui::TextEdit::singleline(&mut f.name).hint_text("to save it"));
            ui.end_row();
        });
        if f.proto == Proto::Ftp {
            ui.colored_label(
                ORANGE,
                "FTP is unencrypted: the password and the files travel in clear text. Prefer FTPS or SFTP.",
            );
        }
        let tip = if secret::ENCRYPTS {
            "Stored encrypted for your user account."
        } else {
            "Stored in a private file, not encrypted."
        };
        ui.checkbox(&mut f.save_pw, "Save the password")
            .on_hover_text(tip);
        #[cfg(not(target_os = "android"))]
        ui.horizontal(|ui| {
            if cfg!(windows) {
                ui.label("Drive letter");
                let text = f
                    .letter
                    .map_or("Automatic".to_string(), |c| format!("{c}:"));
                egui::ComboBox::from_id_salt("netfs_letter")
                    .selected_text(text)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut f.letter, None, "Automatic");
                        for c in &self.maps.free {
                            ui.selectable_value(&mut f.letter, Some(*c), format!("{c}:"));
                        }
                    });
            }
            ui.checkbox(&mut f.persistent, "Reconnect at sign-in");
        });
        let mut connect = false;
        #[cfg_attr(target_os = "android", allow(unused_mut))]
        let mut map = false;
        let mut save = false;
        ui.horizontal(|ui| {
            connect = ui.button("Connect").clicked();
            #[cfg(not(target_os = "android"))]
            {
                map = ui
                    .add_enabled(!self.maps.busy, egui::Button::new("Map as drive"))
                    .clicked();
            }
            save = ui.button("Save").clicked();
        });
        if !self.msg.is_empty() {
            // Only "Saved as" is good news; everything else needs action.
            if self.msg.starts_with("Saved as ") {
                ui.label(egui::RichText::new(&self.msg).weak());
            } else {
                ui.colored_label(ORANGE, &self.msg);
            }
        }
        if !(connect || map || save) {
            return;
        }
        let t = match self.form.target() {
            Ok(t) => t,
            Err(e) => {
                self.msg = e;
                return;
            }
        };
        self.msg.clear();
        if save {
            self.save_form(&t);
        }
        if connect {
            self.browser = Some(Browser::new(t.clone(), ui.ctx()));
        }
        #[cfg(not(target_os = "android"))]
        if map {
            let (letter, persistent) = (self.form.letter, self.form.persistent);
            self.map(ui.ctx(), t, letter, persistent);
        }
    }

    fn save_form(&mut self, t: &Target) {
        let name = match self.form.name.trim() {
            "" if t.user.is_empty() => t.host.clone(),
            "" => format!("{}@{}", t.user, t.host),
            n => n.to_string(),
        };
        let s = Saved {
            name: name.clone(),
            proto: t.proto,
            host: t.host.clone(),
            port: t.port,
            user: t.user.clone(),
            share: t.share.clone(),
            password: if self.form.save_pw {
                t.password.clone()
            } else {
                String::new()
            },
        };
        match self
            .saved
            .iter_mut()
            .find(|x| x.name.eq_ignore_ascii_case(&name))
        {
            Some(x) => *x = s,
            None => self.saved.push(s),
        }
        self.store();
        if self.msg.is_empty() {
            self.msg = format!("Saved as {name}.");
        }
    }

    fn store(&mut self) {
        if let Err(e) = store_saved(&self.saved) {
            self.msg = format!("Could not save: {e}");
        }
    }

    /// The saved target, or None after asking for the password in the form.
    fn saved_target(&mut self, i: usize) -> Option<Target> {
        let s = self.saved.get(i)?.clone();
        let anonymous = s.user.is_empty() || s.user.eq_ignore_ascii_case("anonymous");
        if s.password.is_empty() && !anonymous {
            self.form.fill(&s);
            self.msg = format!("Enter the password for {}.", s.name);
            return None;
        }
        Some(s.target())
    }

    fn saved_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Saved");
        if self.saved.is_empty() {
            ui.weak("No saved connections yet.");
        }
        let mut act = None;
        for (i, s) in self.saved.iter().enumerate() {
            ui.horizontal_wrapped(|ui| {
                let pw = if s.password.is_empty() {
                    ""
                } else {
                    "  (password saved)"
                };
                ui.label(format!(
                    "{}  {} {}:{}{pw}",
                    s.name,
                    proto_name(s.proto),
                    s.host,
                    s.port
                ));
                if !s.proto.encrypted() {
                    ui.colored_label(ORANGE, "unencrypted");
                }
                if ui.button("Connect").clicked() {
                    act = Some(SavedAct::Connect(i));
                }
                #[cfg(not(target_os = "android"))]
                if ui
                    .add_enabled(!self.maps.busy, egui::Button::new("Map as drive"))
                    .on_hover_text("Maps it to the first free drive letter and opens it")
                    .clicked()
                {
                    act = Some(SavedAct::Map(i));
                }
                if ui.button("Edit").clicked() {
                    act = Some(SavedAct::Edit(i));
                }
                if ui.button("Delete").clicked() {
                    act = Some(SavedAct::Delete(i));
                }
            });
        }
        match act {
            Some(SavedAct::Connect(i)) => {
                if let Some(t) = self.saved_target(i) {
                    self.browser = Some(Browser::new(t, ui.ctx()));
                }
            }
            #[cfg(not(target_os = "android"))]
            Some(SavedAct::Map(i)) => {
                if let Some(t) = self.saved_target(i) {
                    self.map(ui.ctx(), t, None, false);
                }
            }
            Some(SavedAct::Edit(i)) => {
                if let Some(s) = self.saved.get(i).cloned() {
                    self.form.fill(&s);
                }
            }
            Some(SavedAct::Delete(i)) if i < self.saved.len() => {
                self.saved.remove(i);
                self.store();
            }
            _ => {}
        }
    }

    #[cfg(not(target_os = "android"))]
    fn map(&mut self, ctx: &egui::Context, t: Target, letter: Option<char>, persistent: bool) {
        self.maps.run(ctx, move || {
            mount::map(&t, letter, persistent)
                .map(|m| Some(m.local.clone()))
                .map_err(|e| e.to_string())
        });
    }

    #[cfg(not(target_os = "android"))]
    fn maps_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Mapped drives");
            if self.maps.busy {
                ui.spinner();
            } else if ui.button("Refresh").clicked() {
                self.maps.run(ui.ctx(), || Ok(None));
            }
        });
        if !self.maps.msg.is_empty() {
            if self.maps.error {
                ui.colored_label(RED, &self.maps.msg);
            } else {
                ui.label(&self.maps.msg);
            }
        }
        if self.maps.list.is_empty() {
            ui.weak("No mapped drives.");
        }
        let mut unmap = None;
        for (i, m) in self.maps.list.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(m.local.display().to_string());
                if ui.button("Open").clicked() {
                    super::open_path(&m.local);
                }
                if ui
                    .add_enabled(!self.maps.busy, egui::Button::new("Disconnect"))
                    .clicked()
                {
                    unmap = Some(i);
                }
            });
        }
        if let Some(i) = unmap {
            let m = self.maps.list.remove(i);
            self.maps.run(ui.ctx(), move || {
                mount::unmap(&m).map(|_| None).map_err(|e| e.to_string())
            });
        }
    }
}

// ----------------------------------------------------------------- browser

#[derive(Default)]
struct Pane {
    path: String,
    edit: String,
    entries: Vec<Entry>,
    selected: Option<String>,
    error: String,
    loading: bool,
}

/// Item dragged between the panes of this window.
#[derive(Clone)]
struct NetDrag {
    remote: bool,
    name: String,
}

/// A requested transfer (file or folder).
#[derive(Clone)]
struct Spec {
    up: bool,
    /// Full source path.
    src: String,
    /// Destination folder.
    dst_dir: String,
    name: String,
    dir: bool,
    size: u64,
}

struct Job {
    id: u32,
    up: bool,
    name: String,
    total: u64,
    done: u64,
    state: String,
    finished: bool,
    cancel: Arc<AtomicBool>,
}

type Listing = Result<(String, Vec<Entry>), String>;

/// Written by the workers, read by the UI.
#[derive(Default)]
struct Inbox {
    list: Option<(u64, Listing)>,
    msg: String,
    refresh_local: bool,
    refresh_remote: bool,
    jobs: Vec<Job>,
}

enum Op {
    List(u64, String),
    Mkdir(String),
    Rename(String, String),
    Remove(String, bool),
}

enum Dialog {
    Mkdir {
        remote: bool,
        name: String,
    },
    Rename {
        remote: bool,
        old: String,
        name: String,
    },
    Delete {
        remote: bool,
        name: String,
        dir: bool,
    },
    Overwrite(Vec<Spec>),
}

enum Act {
    Go(String),
    Up,
    Refresh,
    Open(String),
    Transfer(String),
    Mkdir,
    Rename(String),
    Delete(String),
    Dropped(NetDrag, Option<String>),
}

struct Browser {
    title: String,
    encrypted: bool,
    st: Arc<Mutex<Inbox>>,
    ops: Sender<Op>,
    queue: Sender<(u32, Spec, Arc<AtomicBool>)>,
    local: Pane,
    remote: Pane,
    local_roots: Vec<String>,
    next_job: u32,
    list_seq: u64,
    dialog: Option<Dialog>,
    /// Mobile: which pane is shown.
    show_remote: bool,
    remote_rect: Option<egui::Rect>,
    remote_dirs: Vec<(egui::Rect, String)>,
}

impl Drop for Browser {
    fn drop(&mut self) {
        // workers stop when the channels close; abort what is running
        if let Ok(s) = self.st.lock() {
            for j in &s.jobs {
                j.cancel.store(true, Ordering::SeqCst);
            }
        }
    }
}

impl Browser {
    fn new(t: Target, ctx: &egui::Context) -> Self {
        let st = Arc::new(Mutex::new(Inbox::default()));
        let (ops, orx) = mpsc::channel();
        let (queue, qrx) = mpsc::channel();
        {
            let (t, st, ctx) = (t.clone(), st.clone(), ctx.clone());
            std::thread::spawn(move || browse_worker(t, orx, st, ctx));
        }
        {
            let (t, st, ctx) = (t.clone(), st.clone(), ctx.clone());
            std::thread::spawn(move || transfer_worker(t, qrx, st, ctx));
        }
        let user = if t.user.is_empty() {
            String::new()
        } else {
            format!("{}@", t.user)
        };
        let start = if t.proto == Proto::Smb || t.share.is_empty() {
            "/".to_string()
        } else {
            t.share.clone()
        };
        let share = if t.proto == Proto::Smb {
            format!(" ({})", t.share)
        } else {
            String::new()
        };
        let mut b = Browser {
            title: format!("{} {user}{}:{}{share}", proto_name(t.proto), t.host, t.port),
            encrypted: t.proto.encrypted(),
            st,
            ops,
            queue,
            local: Pane::default(),
            remote: Pane::default(),
            local_roots: local_roots(),
            next_job: 0,
            list_seq: 0,
            dialog: None,
            show_remote: true,
            remote_rect: None,
            remote_dirs: Vec::new(),
        };
        let home = b.local_roots.first().cloned().unwrap_or_else(|| "/".into());
        b.local_go(home);
        b.remote_go(start);
        b
    }

    fn local_go(&mut self, path: String) {
        let p = PathBuf::from(&path);
        match std::fs::read_dir(&p) {
            Ok(rd) => {
                let mut v = Vec::new();
                for e in rd.flatten() {
                    let Some(name) = e.file_name().to_str().map(str::to_string) else {
                        continue;
                    };
                    let (dir, size, mtime) =
                        match std::fs::metadata(e.path()).or_else(|_| e.metadata()) {
                            Ok(m) => (
                                m.is_dir(),
                                if m.is_dir() { 0 } else { m.len() },
                                m.modified()
                                    .ok()
                                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                    .map_or(0, |d| d.as_secs()),
                            ),
                            Err(_) => (false, 0, 0),
                        };
                    v.push(Entry {
                        name,
                        dir,
                        size,
                        mtime,
                    });
                }
                let shown = p.display().to_string();
                if self.local.path != shown {
                    self.local.selected = None;
                }
                self.local.path = shown.clone();
                self.local.edit = shown;
                self.local.entries = v;
                self.local.error.clear();
            }
            Err(e) => self.local.error = format!("{path}: {e}"),
        }
    }

    fn local_full(&self, name: &str) -> PathBuf {
        Path::new(&self.local.path).join(name)
    }

    fn remote_go(&mut self, path: String) {
        self.list_seq += 1;
        self.remote.loading = true;
        let _ = self.ops.send(Op::List(self.list_seq, path));
    }

    fn remote_reload(&mut self) {
        let p = if self.remote.path.is_empty() {
            "/".to_string()
        } else {
            self.remote.path.clone()
        };
        self.remote_go(p);
    }

    fn poll(&mut self) {
        let (list, msg, rl, rr) = {
            let Ok(mut s) = self.st.lock() else { return };
            (
                s.list.take(),
                std::mem::take(&mut s.msg),
                std::mem::take(&mut s.refresh_local),
                std::mem::take(&mut s.refresh_remote),
            )
        };
        if !msg.is_empty() {
            self.remote.error = msg;
        }
        if let Some((seq, r)) = list {
            if seq == self.list_seq {
                self.remote.loading = false;
                match r {
                    Ok((path, entries)) => {
                        if self.remote.path != path {
                            self.remote.selected = None;
                        }
                        self.remote.edit = path.clone();
                        self.remote.path = path;
                        self.remote.entries = entries;
                        self.remote.error.clear();
                    }
                    Err(e) => {
                        self.remote.error = e;
                        self.remote.edit = self.remote.path.clone();
                    }
                }
            }
        }
        if rl {
            let p = self.local.path.clone();
            self.local_go(p);
        }
        if rr {
            self.remote_reload();
        }
    }

    /// Copies `name` from the `from_remote` pane to the folder open on the
    /// other side, or to its subfolder `into`.
    fn transfer(&mut self, from_remote: bool, name: &str, into: Option<&str>) {
        let (src, dst) = if from_remote {
            (&self.remote, &self.local)
        } else {
            (&self.local, &self.remote)
        };
        let Some(e) = src.entries.iter().find(|e| e.name == name).cloned() else {
            return;
        };
        if dst.path.is_empty() {
            return;
        }
        let spec = Spec {
            up: !from_remote,
            src: if from_remote {
                rjoin(&self.remote.path, name)
            } else {
                self.local_full(name).display().to_string()
            },
            dst_dir: match (into, from_remote) {
                (None, _) => dst.path.clone(),
                (Some(d), true) => self.local_full(d).display().to_string(),
                (Some(d), false) => rjoin(&self.remote.path, d),
            },
            name: e.name.clone(),
            dir: e.dir,
            size: e.size,
        };
        let exists = if from_remote {
            Path::new(&spec.dst_dir).join(name).exists()
        } else {
            into.is_none() && self.remote.entries.iter().any(|x| x.name == name)
        };
        if exists {
            self.dialog = Some(Dialog::Overwrite(vec![spec]));
        } else {
            self.enqueue(spec);
        }
    }

    /// Uploads files dropped from the OS onto the remote pane.
    fn os_drop(&mut self, ctx: &egui::Context) {
        let (files, pos) = ctx.input(|i| {
            let files: Vec<PathBuf> = i
                .raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect();
            (files, i.pointer.latest_pos())
        });
        if files.is_empty() || self.remote.path.is_empty() {
            return;
        }
        let (Some(pos), Some(rect)) = (pos, self.remote_rect) else {
            return;
        };
        if !rect.contains(pos) {
            return;
        }
        let dst_dir = match self.remote_dirs.iter().find(|(r, _)| r.contains(pos)) {
            Some((_, d)) => rjoin(&self.remote.path, d),
            None => self.remote.path.clone(),
        };
        let mut conflicts = Vec::new();
        for p in files {
            let Some(name) = p.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
                continue;
            };
            let spec = Spec {
                up: true,
                src: p.display().to_string(),
                dst_dir: dst_dir.clone(),
                dir: p.is_dir(),
                size: 0,
                name,
            };
            if dst_dir == self.remote.path
                && self.remote.entries.iter().any(|x| x.name == spec.name)
            {
                conflicts.push(spec);
            } else {
                self.enqueue(spec);
            }
        }
        if !conflicts.is_empty() {
            self.dialog = Some(Dialog::Overwrite(conflicts));
        }
    }

    fn enqueue(&mut self, spec: Spec) {
        self.next_job += 1;
        let cancel = Arc::new(AtomicBool::new(false));
        if let Ok(mut s) = self.st.lock() {
            s.jobs.push(Job {
                id: self.next_job,
                up: spec.up,
                name: spec.name.clone(),
                total: 0,
                done: 0,
                state: "queued".into(),
                finished: false,
                cancel: cancel.clone(),
            });
        }
        let _ = self.queue.send((self.next_job, spec, cancel));
    }

    fn ui(&mut self, ui: &mut egui::Ui, mobile: bool) {
        self.poll();
        self.remote_rect = None;
        self.remote_dirs.clear();
        let mut acts: Vec<(bool, Act)> = Vec::new();
        if mobile {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.show_remote, false, "This device");
                ui.selectable_value(&mut self.show_remote, true, "Server");
            });
            let remote = self.show_remote;
            let h = (ui.available_height() - 150.0).max(160.0);
            self.pane_ui(ui, remote, h, &mut acts);
        } else {
            let h = (ui.available_height() - 150.0).max(200.0);
            ui.columns(2, |cols| {
                cols[0].strong("This computer");
                self.pane_ui(&mut cols[0], false, h, &mut acts);
                cols[1].strong("Server");
                self.pane_ui(&mut cols[1], true, h, &mut acts);
            });
        }
        for (remote, a) in acts {
            self.act(remote, a);
        }
        self.os_drop(ui.ctx());
        ui.separator();
        self.queue_ui(ui);
        self.dialog_ui(ui.ctx());
    }

    fn act(&mut self, remote: bool, a: Act) {
        match a {
            Act::Go(p) if remote => self.remote_go(p),
            Act::Go(p) => self.local_go(p),
            Act::Up if remote => {
                if let Some(p) = rparent(&self.remote.path) {
                    self.remote_go(p);
                }
            }
            Act::Up => {
                if let Some(p) = Path::new(&self.local.path).parent() {
                    let p = p.display().to_string();
                    self.local_go(p);
                }
            }
            Act::Refresh if remote => self.remote_reload(),
            Act::Refresh => {
                let p = self.local.path.clone();
                self.local_go(p);
            }
            Act::Open(name) if remote => {
                let p = rjoin(&self.remote.path, &name);
                self.remote_go(p);
            }
            Act::Open(name) => {
                let p = self.local_full(&name).display().to_string();
                self.local_go(p);
            }
            Act::Transfer(name) => self.transfer(remote, &name, None),
            Act::Dropped(d, into) => {
                if d.remote != remote {
                    self.transfer(d.remote, &d.name, into.as_deref());
                }
            }
            Act::Mkdir => {
                self.dialog = Some(Dialog::Mkdir {
                    remote,
                    name: String::new(),
                })
            }
            Act::Rename(old) => {
                self.dialog = Some(Dialog::Rename {
                    remote,
                    name: old.clone(),
                    old,
                })
            }
            Act::Delete(name) => {
                let p = if remote { &self.remote } else { &self.local };
                let dir = p.entries.iter().any(|e| e.name == name && e.dir);
                self.dialog = Some(Dialog::Delete { remote, name, dir });
            }
        }
    }

    fn pane_ui(
        &mut self,
        ui: &mut egui::Ui,
        remote: bool,
        height: f32,
        acts: &mut Vec<(bool, Act)>,
    ) {
        let roots = if remote {
            Vec::new()
        } else {
            self.local_roots.clone()
        };
        let p = if remote {
            &mut self.remote
        } else {
            &mut self.local
        };
        ui.horizontal(|ui| {
            if ui.button("^").on_hover_text("Up one level").clicked() {
                acts.push((remote, Act::Up));
            }
            if ui.button("Refresh").clicked() {
                acts.push((remote, Act::Refresh));
            }
            if !roots.is_empty() {
                egui::ComboBox::from_id_salt(("netfs_roots", remote))
                    .selected_text("Drives")
                    .show_ui(ui, |ui| {
                        for r in &roots {
                            if ui.selectable_label(false, r).clicked() {
                                acts.push((remote, Act::Go(r.clone())));
                            }
                        }
                    });
            }
        });
        let r = ui.add(egui::TextEdit::singleline(&mut p.edit).desired_width(f32::INFINITY));
        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            acts.push((remote, Act::Go(p.edit.trim().to_string())));
        }
        ui.horizontal_wrapped(|ui| {
            // Nothing to create a folder in until the server listed one.
            let can_mkdir = !remote || !p.path.is_empty();
            if ui
                .add_enabled(can_mkdir, egui::Button::new("New folder"))
                .clicked()
            {
                acts.push((remote, Act::Mkdir));
            }
            let sel = p.selected.clone();
            ui.add_enabled_ui(sel.is_some(), |ui| {
                if ui
                    .button(if remote { "Download" } else { "Upload" })
                    .clicked()
                {
                    if let Some(s) = &sel {
                        acts.push((remote, Act::Transfer(s.clone())));
                    }
                }
                if ui.button("Rename").clicked() {
                    if let Some(s) = &sel {
                        acts.push((remote, Act::Rename(s.clone())));
                    }
                }
                if ui.button("Delete").clicked() {
                    if let Some(s) = &sel {
                        acts.push((remote, Act::Delete(s.clone())));
                    }
                }
            });
            if p.loading {
                ui.spinner();
            }
        });
        if !p.error.is_empty() {
            ui.colored_label(RED, &p.error);
        }
        let mut entries = p.entries.clone();
        // folders first, then by name
        entries.sort_by(|a, b| {
            b.dir
                .cmp(&a.dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        let mut dir_rows: Vec<(egui::Rect, String)> = Vec::new();
        let w = ui.available_width();
        let inner = egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_max_width(w - 8.0);
            ui.set_min_height(height);
            egui::ScrollArea::both()
                .id_salt(("netfs_pane", remote))
                .max_height(height)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new(("netfs_grid", remote))
                        .striped(true)
                        .num_columns(3)
                        .show(ui, |ui| {
                            for e in &entries {
                                let icon = if e.dir { "[D] " } else { "" };
                                let sel = p.selected.as_deref() == Some(e.name.as_str());
                                let r = ui
                                    .selectable_label(sel, format!("{icon}{}", e.name))
                                    .interact(egui::Sense::click_and_drag());
                                r.dnd_set_drag_payload(NetDrag {
                                    remote,
                                    name: e.name.clone(),
                                });
                                if r.clicked() {
                                    p.selected = Some(e.name.clone());
                                }
                                if r.double_clicked() {
                                    let a = if e.dir {
                                        Act::Open(e.name.clone())
                                    } else {
                                        Act::Transfer(e.name.clone())
                                    };
                                    acts.push((remote, a));
                                }
                                if e.dir {
                                    // a folder row is a drop target into that folder
                                    let foreign = r
                                        .dnd_hover_payload::<NetDrag>()
                                        .is_some_and(|d| d.remote != remote);
                                    let os_hover = remote
                                        && r.contains_pointer()
                                        && ui.input(|i| !i.raw.hovered_files.is_empty());
                                    if foreign || os_hover {
                                        ui.painter().rect_stroke(
                                            r.rect,
                                            2.0,
                                            ui.visuals().selection.stroke,
                                            egui::StrokeKind::Inside,
                                        );
                                    }
                                    if let Some(d) = r.dnd_release_payload::<NetDrag>() {
                                        acts.push((
                                            remote,
                                            Act::Dropped((*d).clone(), Some(e.name.clone())),
                                        ));
                                    }
                                    if remote {
                                        dir_rows.push((r.rect, e.name.clone()));
                                    }
                                }
                                ui.label(if e.dir {
                                    String::new()
                                } else {
                                    transfer::human(e.size)
                                });
                                ui.label(fmt_time(e.mtime));
                                ui.end_row();
                            }
                        });
                });
        });
        let rect = inner.response.rect;
        let zone = ui.interact(
            rect,
            egui::Id::new(("netfs_drop", remote)),
            egui::Sense::hover(),
        );
        let foreign = zone
            .dnd_hover_payload::<NetDrag>()
            .is_some_and(|d| d.remote != remote);
        let os_hover = remote
            && ui.input(|i| {
                !i.raw.hovered_files.is_empty()
                    && i.pointer.latest_pos().is_some_and(|p| rect.contains(p))
            });
        if foreign || os_hover {
            ui.painter().rect_stroke(
                rect,
                4.0,
                ui.visuals().selection.stroke,
                egui::StrokeKind::Outside,
            );
        }
        if let Some(d) = zone.dnd_release_payload::<NetDrag>() {
            acts.push((remote, Act::Dropped((*d).clone(), None)));
        }
        if remote {
            self.remote_rect = Some(rect);
            self.remote_dirs = dir_rows
                .into_iter()
                .filter(|(r, _)| rect.intersects(*r))
                .collect();
        }
    }

    fn queue_ui(&mut self, ui: &mut egui::Ui) {
        let Ok(mut s) = self.st.lock() else { return };
        ui.horizontal(|ui| {
            ui.strong("Transfer queue");
            if s.jobs.iter().any(|j| j.finished) && ui.small_button("Clear finished").clicked() {
                s.jobs.retain(|j| !j.finished);
            }
        });
        egui::ScrollArea::vertical()
            .id_salt("netfs_queue")
            .max_height(110.0)
            .show(ui, |ui| {
                if s.jobs.is_empty() {
                    ui.weak("Drag items from one pane to the other, or drop files from your computer on the server pane.");
                }
                for j in s.jobs.iter().rev() {
                    ui.horizontal(|ui| {
                        ui.label(if j.up { "Upload" } else { "Download" });
                        ui.label(&j.name);
                        let f = if j.total > 0 {
                            (j.done as f32 / j.total as f32).clamp(0.0, 1.0)
                        } else if j.finished {
                            1.0
                        } else {
                            0.0
                        };
                        ui.add(egui::ProgressBar::new(f).desired_width(140.0).text(format!(
                            "{} / {}",
                            transfer::human(j.done),
                            transfer::human(j.total)
                        )));
                        ui.label(&j.state);
                        if !j.finished && ui.small_button("Cancel").clicked() {
                            j.cancel.store(true, Ordering::SeqCst);
                        }
                    });
                }
            });
    }

    fn dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(d) = self.dialog.as_mut() else {
            return;
        };
        let mut close = false;
        #[allow(clippy::type_complexity)]
        let mut run: Option<Box<dyn FnOnce(&mut Browser)>> = None;
        egui::Window::new("Confirm")
            .id(egui::Id::new("netfs_confirm"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| match d {
                Dialog::Mkdir { remote, name } => {
                    ui.label("New folder name:");
                    ui.text_edit_singleline(name);
                    ui.horizontal(|ui| {
                        if ui.button("Create").clicked() && valid_name(name) {
                            let (remote, name) = (*remote, name.clone());
                            run = Some(Box::new(move |b: &mut Browser| {
                                if remote {
                                    let _ = b.ops.send(Op::Mkdir(rjoin(&b.remote.path, &name)));
                                } else {
                                    if let Err(e) = std::fs::create_dir(b.local_full(&name)) {
                                        b.local.error = e.to_string();
                                    }
                                    let p = b.local.path.clone();
                                    b.local_go(p);
                                }
                            }));
                        }
                        close = ui.button("Cancel").clicked();
                    });
                }
                Dialog::Rename { remote, old, name } => {
                    ui.label(format!("New name for {old}:"));
                    ui.text_edit_singleline(name);
                    ui.horizontal(|ui| {
                        if ui.button("Rename").clicked() && valid_name(name) && name != old {
                            let (remote, old, name) = (*remote, old.clone(), name.clone());
                            run = Some(Box::new(move |b: &mut Browser| {
                                if remote {
                                    let from = rjoin(&b.remote.path, &old);
                                    let to = rjoin(&b.remote.path, &name);
                                    let _ = b.ops.send(Op::Rename(from, to));
                                } else {
                                    let to = b.local_full(&name);
                                    if to.exists() {
                                        b.local.error = format!("{name}: already exists");
                                    } else if let Err(e) = std::fs::rename(b.local_full(&old), to) {
                                        b.local.error = e.to_string();
                                    }
                                    let p = b.local.path.clone();
                                    b.local_go(p);
                                }
                            }));
                        }
                        close = ui.button("Cancel").clicked();
                    });
                }
                Dialog::Delete { remote, name, dir } => {
                    let side = if *remote {
                        "on the server"
                    } else {
                        "on this computer"
                    };
                    if *dir {
                        ui.label(format!(
                            "Delete the folder {name} and all of its contents {side}?"
                        ));
                    } else {
                        ui.label(format!("Delete {name} {side}?"));
                    }
                    ui.horizontal(|ui| {
                        if ui.button("Delete").clicked() {
                            let (remote, name, dir) = (*remote, name.clone(), *dir);
                            run = Some(Box::new(move |b: &mut Browser| {
                                if remote {
                                    let _ =
                                        b.ops.send(Op::Remove(rjoin(&b.remote.path, &name), dir));
                                } else {
                                    let p = b.local_full(&name);
                                    // symlink_metadata: deletes the link, never the target
                                    let link = std::fs::symlink_metadata(&p)
                                        .map(|m| m.file_type().is_symlink())
                                        .unwrap_or(false);
                                    let r = if dir && !link {
                                        std::fs::remove_dir_all(&p)
                                    } else {
                                        std::fs::remove_file(&p)
                                            .or_else(|_| std::fs::remove_dir(&p))
                                    };
                                    if let Err(e) = r {
                                        b.local.error = e.to_string();
                                    }
                                    let p = b.local.path.clone();
                                    b.local_go(p);
                                }
                            }));
                        }
                        close = ui.button("Cancel").clicked();
                    });
                }
                Dialog::Overwrite(specs) => {
                    let names: Vec<_> = specs.iter().map(|s| s.name.as_str()).collect();
                    ui.label(format!(
                        "{} already exists at the destination. Replace?",
                        names.join(", ")
                    ));
                    ui.horizontal(|ui| {
                        if ui.button("Replace").clicked() {
                            let specs = specs.clone();
                            run = Some(Box::new(move |b: &mut Browser| {
                                for s in specs {
                                    b.enqueue(s);
                                }
                            }));
                        }
                        close = ui.button("Cancel").clicked();
                    });
                }
            });
        if let Some(f) = run {
            self.dialog = None;
            f(self);
        } else if close {
            self.dialog = None;
        }
    }
}

// ----------------------------------------------------------------- workers

type Conn = Option<Box<dyn RemoteFs>>;

/// Runs `f` on the connection, opening it first if needed. A broken
/// connection is dropped so the next call reconnects.
fn with_conn<T>(
    conn: &mut Conn,
    t: &Target,
    f: impl FnOnce(&mut dyn RemoteFs) -> openvnc_netfs::Result<T>,
) -> Result<T, String> {
    if conn.is_none() {
        *conn = Some(openvnc_netfs::connect(t).map_err(|e| e.to_string())?);
    }
    let Some(fs) = conn.as_mut() else {
        return Err("not connected".into());
    };
    let r = f(&mut **fs);
    if let Err(openvnc_netfs::Error::Connect(_) | openvnc_netfs::Error::Io(_)) = &r {
        *conn = None;
    }
    r.map_err(|e| e.to_string())
}

fn browse_worker(t: Target, rx: Receiver<Op>, st: Arc<Mutex<Inbox>>, ctx: egui::Context) {
    let mut conn: Conn = None;
    while let Ok(op) = rx.recv() {
        match op {
            Op::List(seq, path) => {
                let r = with_conn(&mut conn, &t, |fs| fs.list(&path)).map(|v| {
                    let v = v.into_iter().filter(|e| !skip(&e.name)).collect();
                    (path, v)
                });
                if let Ok(mut s) = st.lock() {
                    s.list = Some((seq, r));
                }
            }
            op => {
                let r = with_conn(&mut conn, &t, |fs| match &op {
                    Op::Mkdir(p) => fs.mkdir(p),
                    Op::Rename(a, b) => fs.rename(a, b),
                    Op::Remove(p, dir) => remove_all(fs, p, *dir),
                    Op::List(..) => Ok(()),
                });
                if let Ok(mut s) = st.lock() {
                    if let Err(e) = r {
                        s.msg = e;
                    }
                    s.refresh_remote = true;
                }
            }
        }
        ctx.request_repaint();
    }
}

fn transfer_worker(
    t: Target,
    rx: Receiver<(u32, Spec, Arc<AtomicBool>)>,
    st: Arc<Mutex<Inbox>>,
    ctx: egui::Context,
) {
    let mut conn: Conn = None;
    let set = |id: u32, f: &mut dyn FnMut(&mut Job)| {
        if let Ok(mut s) = st.lock() {
            if let Some(j) = s.jobs.iter_mut().find(|j| j.id == id) {
                f(j);
            }
        }
    };
    while let Ok((id, spec, cancel)) = rx.recv() {
        if cancel.load(Ordering::SeqCst) {
            set(id, &mut |j| {
                j.state = "canceled".into();
                j.finished = true;
            });
            continue;
        }
        set(id, &mut |j| j.state = "running".into());
        ctx.request_repaint();
        let mut last = std::time::Instant::now();
        let r = with_conn(&mut conn, &t, |fs| {
            run_job(fs, &spec, &cancel, &mut |done, total| {
                set(id, &mut |j| {
                    j.done = done;
                    j.total = total;
                });
                // repaint at most ~10 times a second
                if last.elapsed().as_millis() >= 100 {
                    last = std::time::Instant::now();
                    ctx.request_repaint();
                }
            })
        });
        let state = match r {
            Ok(()) => "done".to_string(),
            Err(_) if cancel.load(Ordering::SeqCst) => "canceled".to_string(),
            Err(e) => e,
        };
        set(id, &mut |j| {
            j.state = state.clone();
            j.finished = true;
        });
        if let Ok(mut s) = st.lock() {
            if spec.up {
                s.refresh_remote = true;
            } else {
                s.refresh_local = true;
            }
        }
        ctx.request_repaint();
    }
}

/// Copies one file or folder tree; `prog` gets (bytes done, total).
fn run_job(
    fs: &mut dyn RemoteFs,
    spec: &Spec,
    cancel: &AtomicBool,
    prog: &mut dyn FnMut(u64, u64),
) -> openvnc_netfs::Result<()> {
    let mut done = 0;
    if spec.up {
        let src = Path::new(&spec.src);
        let total = local_size(src);
        prog(0, total);
        put(
            fs,
            src,
            &rjoin(&spec.dst_dir, &spec.name),
            cancel,
            &mut done,
            &mut |d| prog(d, total),
        )
    } else {
        if !valid_name(&spec.name) {
            return Err(openvnc_netfs::Error::Other(format!(
                "unsafe file name from the server: {:?}",
                spec.name
            )));
        }
        let total = if spec.dir {
            remote_size(fs, &spec.src, cancel)?
        } else {
            spec.size
        };
        prog(0, total);
        let dst = Path::new(&spec.dst_dir).join(&spec.name);
        get(fs, &spec.src, spec.dir, &dst, cancel, &mut done, &mut |d| {
            prog(d, total.max(d))
        })
    }
}

fn check(cancel: &AtomicBool) -> openvnc_netfs::Result<()> {
    if cancel.load(Ordering::SeqCst) {
        Err(openvnc_netfs::Error::Other("canceled".into()))
    } else {
        Ok(())
    }
}

/// Reader/writer that fails once the job is canceled and counts bytes.
struct Guarded<'a, T> {
    inner: T,
    cancel: &'a AtomicBool,
    n: u64,
}

impl<T> Guarded<'_, T> {
    fn guard(&self) -> std::io::Result<()> {
        if self.cancel.load(Ordering::SeqCst) {
            Err(std::io::Error::other("canceled"))
        } else {
            Ok(())
        }
    }
}

impl<T: Read> Read for Guarded<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.guard()?;
        let k = self.inner.read(buf)?;
        self.n += k as u64;
        Ok(k)
    }
}

impl<T: Write> Write for Guarded<'_, T> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.guard()?;
        let k = self.inner.write(buf)?;
        self.n += k as u64;
        Ok(k)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn put(
    fs: &mut dyn RemoteFs,
    src: &Path,
    dst: &str,
    cancel: &AtomicBool,
    done: &mut u64,
    prog: &mut dyn FnMut(u64),
) -> openvnc_netfs::Result<()> {
    check(cancel)?;
    let link = std::fs::symlink_metadata(src)?.file_type().is_symlink();
    let md = std::fs::metadata(src)?;
    if md.is_dir() {
        if link {
            // never follow folder links (loops)
            return Ok(());
        }
        if let Err(e) = fs.mkdir(dst) {
            if !fs.stat(dst).map(|s| s.dir).unwrap_or(false) {
                return Err(e);
            }
        }
        for e in std::fs::read_dir(src)? {
            let e = e?;
            let Some(name) = e.file_name().to_str().map(str::to_string) else {
                continue;
            };
            put(fs, &e.path(), &rjoin(dst, &name), cancel, done, prog)?;
        }
        return Ok(());
    }
    let base = *done;
    let mut r = Guarded {
        inner: std::fs::File::open(src)?,
        cancel,
        n: 0,
    };
    fs.upload(dst, &mut r, md.len(), &mut |p| prog(base + p))?;
    *done = base + md.len();
    prog(*done);
    Ok(())
}

fn get(
    fs: &mut dyn RemoteFs,
    src: &str,
    dir: bool,
    dst: &Path,
    cancel: &AtomicBool,
    done: &mut u64,
    prog: &mut dyn FnMut(u64),
) -> openvnc_netfs::Result<()> {
    check(cancel)?;
    if dir {
        std::fs::create_dir_all(dst)?;
        for e in fs.list(src)? {
            if skip(&e.name) {
                continue;
            }
            // a hostile server must not write outside the destination
            if !valid_name(&e.name) {
                return Err(openvnc_netfs::Error::Other(format!(
                    "unsafe name: {}",
                    e.name
                )));
            }
            get(
                fs,
                &rjoin(src, &e.name),
                e.dir,
                &dst.join(&e.name),
                cancel,
                done,
                prog,
            )?;
        }
        return Ok(());
    }
    let base = *done;
    let mut w = Guarded {
        inner: std::io::BufWriter::new(std::fs::File::create(dst)?),
        cancel,
        n: 0,
    };
    let r = fs
        .download(src, &mut w, &mut |p| prog(base + p))
        .and_then(|()| w.flush().map_err(Into::into));
    *done = base + w.n;
    drop(w);
    if r.is_err() {
        // no half-written files
        let _ = std::fs::remove_file(dst);
    }
    r?;
    prog(*done);
    Ok(())
}

fn remove_all(fs: &mut dyn RemoteFs, path: &str, dir: bool) -> openvnc_netfs::Result<()> {
    if dir {
        for e in fs.list(path)? {
            if !skip(&e.name) {
                remove_all(fs, &rjoin(path, &e.name), e.dir)?;
            }
        }
    }
    fs.remove(path, dir)
}

fn remote_size(
    fs: &mut dyn RemoteFs,
    path: &str,
    cancel: &AtomicBool,
) -> openvnc_netfs::Result<u64> {
    check(cancel)?;
    let mut n = 0;
    for e in fs.list(path)? {
        if skip(&e.name) {
            continue;
        }
        n += if e.dir {
            remote_size(fs, &rjoin(path, &e.name), cancel)?
        } else {
            e.size
        };
    }
    Ok(n)
}

fn local_size(p: &Path) -> u64 {
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return 0;
    };
    if m.is_dir() {
        std::fs::read_dir(p)
            .map(|rd| rd.flatten().map(|e| local_size(&e.path())).sum())
            .unwrap_or(0)
    } else {
        std::fs::metadata(p).map_or(0, |m| m.len())
    }
}

/// "." and ".." as some servers list them.
fn skip(name: &str) -> bool {
    name.is_empty() || name == "." || name == ".."
}

/// Joins a remote folder and a name (`/`-separated).
fn rjoin(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Remote parent folder (None at the root).
fn rparent(p: &str) -> Option<String> {
    let t = p.trim_end_matches('/');
    if t.is_empty() {
        return None;
    }
    match t.rfind('/') {
        Some(0) | None => Some("/".into()),
        Some(i) => Some(t[..i].to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_paths() {
        assert_eq!(rjoin("/", "a"), "/a");
        assert_eq!(rjoin("/a", "b"), "/a/b");
        assert_eq!(rparent("/a/b"), Some("/a".into()));
        assert_eq!(rparent("/a"), Some("/".into()));
        assert_eq!(rparent("/"), None);
        assert_eq!(proto_parse("sftp"), Some(Proto::Sftp));
    }
}
