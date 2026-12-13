//! Desktop VNC client: egui + wgpu. Networking runs in a tokio task
//! (`openvnc-client`); the UI only reads the shared frame and sends input.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod catalog;
mod drawer;
mod enroll;
pub(crate) mod explorer;
mod find;
mod game;
mod hud;
mod input;
mod keybar;
mod logs;
mod logview;
mod native;
mod netfs_ui;
mod pads;
mod profiles;
mod secret;
mod sound;
mod theme;
pub(crate) mod transfer;
mod view;

use std::sync::Arc;

use eframe::egui;
use openvnc_client::native::NativeAuth;
use openvnc_client::{Command, ConnectOptions, Session, SessionEvent};
use openvnc_core::PointerEvent;
use openvnc_rfb::Password;
use openvnc_transport::tls::{load_certs, normalize_fingerprint, ClientTls, KnownHosts, Trust};

/// Window title with the client version (e.g. "OpenVNC 1.0.0").
pub(crate) const APP_TITLE: &str = concat!("OpenVNC ", env!("CARGO_PKG_VERSION"));

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    // `openvnc-desktop [host]` connects directly (password via OPENVNC_PASSWORD)
    let mut target = std::env::args().nth(1);
    // a connection link instead of a host: ask before saving it
    let link = target.take_if(|t| t.starts_with("openvnc:"));
    // With a host on the command line the default is the native renderer (softbuffer,
    // ~12 MB); OPENVNC_RENDERER=glow|wgpu goes back to the egui GUI.
    let renderer = std::env::var("OPENVNC_RENDERER").unwrap_or_default();
    if let (Some(t), "" | "native") = (&target, renderer.as_str()) {
        if let Err(e) = run_native_renderer(t) {
            eprintln!("openvnc-desktop: {e:#}");
            std::process::exit(1);
        }
        return Ok(());
    }
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(APP_TITLE)
            .with_inner_size([1024.0, 768.0])
            // below this the form and the remote screen stop being usable
            .with_min_inner_size([480.0, 400.0])
            .with_icon(std::sync::Arc::new(
                eframe::icon_data::from_png_bytes(include_bytes!(
                    "../../../assets/brand/openvnc-256.png"
                ))
                .unwrap_or_default(),
            )),
        // Default: OpenGL (glow), ~100 MB of RAM versus ~360 MB for wgpu
        // on Vulkan, measured on Windows. OPENVNC_RENDERER=wgpu switches.
        renderer: match std::env::var("OPENVNC_RENDERER").as_deref() {
            Ok("wgpu") => eframe::Renderer::Wgpu,
            _ => eframe::Renderer::Glow,
        },
        ..Default::default()
    };
    eframe::run_native(
        "OpenVNC",
        opts,
        Box::new(move |cc| {
            ui_style(&cc.egui_ctx);
            let mut app = App::new();
            if let Some(l) = link {
                app.open_link(&l);
            }
            if let Some(t) = target {
                app.host = t;
                if let Ok(p) = std::env::var("OPENVNC_PASSWORD") {
                    app.password = p;
                }
                app.connect(&cc.egui_ctx);
            }
            Ok(Box::new(app))
        }),
    )
}

fn run_native_renderer(host: &str) -> anyhow::Result<()> {
    let mut o = ConnectOptions::new(openvnc_transport::parse_address(host)?);
    if let Ok(p) = std::env::var("OPENVNC_PASSWORD") {
        o.config.password = Some(Password::new(p));
    }
    // OPENVNC_TLS=tofu (default)|tofu-accept|tls|pin:<sha256>|ca:<file>|none,
    // OPENVNC_USER=<device>. No TLS only when explicitly requested (none).
    let sec = std::env::var("OPENVNC_TLS").unwrap_or_default();
    let (mode, arg) = sec.split_once(':').unwrap_or((sec.as_str(), ""));
    let (mode, accept) = match mode {
        "" | "tofu" => (Security::Tofu, false),
        "none" | "plain" => (Security::None, false),
        "tls" => (Security::WebPki, false),
        "tofu-accept" => (Security::Tofu, true),
        "pin" => (Security::Pin, false),
        "ca" => (Security::Ca, false),
        m => anyhow::bail!("invalid OPENVNC_TLS: {m}"),
    };
    o.tls = build_tls(mode, arg, accept)?;
    o.config.username = std::env::var("OPENVNC_USER").ok().filter(|u| !u.is_empty());
    if o.tls.is_none() && o.config.username.is_some() {
        anyhow::bail!("OPENVNC_USER requires OPENVNC_TLS");
    }
    native::run(o)
}

/// Strips control characters from the received clipboard, except
/// line feed, tab and carriage return.
fn clean_clipboard(t: &str) -> String {
    t.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
        .collect()
}

/// Security mode chosen on the connection screen.
#[derive(PartialEq, Clone, Copy, Debug)]
enum Security {
    None,
    WebPki,
    Tofu,
    Pin,
    Ca,
}

impl Security {
    /// Stable name (saved connections).
    fn id(self) -> &'static str {
        match self {
            Security::None => "none",
            Security::WebPki => "webpki",
            Security::Tofu => "tofu",
            Security::Pin => "pin",
            Security::Ca => "ca",
        }
    }

    fn from_id(s: &str) -> Security {
        match s {
            "none" => Security::None,
            "webpki" => Security::WebPki,
            "pin" => Security::Pin,
            "ca" => Security::Ca,
            _ => Security::Tofu,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Security::None => "No TLS (legacy)",
            Security::WebPki => "TLS (public CA)",
            Security::Tofu => "TLS (trust on first connection)",
            Security::Pin => "TLS (pinned fingerprint)",
            Security::Ca => "TLS (own CA, PEM)",
        }
    }
}

fn build_tls(mode: Security, arg: &str, accept_new: bool) -> anyhow::Result<Option<ClientTls>> {
    let trust = match mode {
        Security::None => return Ok(None),
        Security::WebPki => Trust::default(),
        Security::Pin => Trust::Pinned(normalize_fingerprint(arg)?),
        Security::Ca => Trust::WebPki {
            extra_roots: load_certs(&std::fs::read(arg)?)?,
        },
        Security::Tofu => Trust::Tofu {
            store: KnownHosts::new(
                KnownHosts::default_path()
                    .ok_or_else(|| anyhow::anyhow!("no directory for known_hosts"))?,
            ),
            accept_new,
        },
    };
    Ok(Some(ClientTls { trust }))
}

/// TLS trust failure detected in the disconnect reason.
enum TrustIssue {
    /// New host under TOFU: ask to confirm the fingerprint.
    Unknown(String),
    /// Certificate differs from the known one: block.
    Changed(ChangedCert),
}

/// A computer whose certificate is not the one saved on this device.
#[derive(Default)]
struct ChangedCert {
    old: String,
    new: String,
    /// What the user typed to connect (shown, and used to reconnect).
    label: String,
    /// Address the saved certificate belongs to.
    address: String,
    /// The saved certificate came from a first connection, so the user may
    /// replace it here (never a fingerprint or CA set in the connection).
    replaceable: bool,
    /// The user stated that the change is expected.
    confirmed: bool,
}

impl ChangedCert {
    /// Entries of `known_hosts` for this computer: its address and its ID.
    fn entries(&self) -> Vec<String> {
        let id = openvnc_security::discovery::parse_id(&self.label).map(|id| format!("id:{id}"));
        std::iter::once(self.address.clone()).chain(id).collect()
    }

    fn at(mut self, address: &str, label: &str, security: Security) -> Self {
        self.address = address.to_string();
        self.label = label.to_string();
        self.replaceable = security == Security::Tofu
            && !self.new.is_empty()
            && KnownHosts::default_path()
                .map(KnownHosts::new)
                .is_some_and(|store| {
                    self.entries()
                        .iter()
                        .any(|e| matches!(store.get(e), Ok(Some(fp)) if fp == self.old))
                });
        self
    }

    /// Saves the new certificate in place of the old one.
    fn trust_new(&self) -> anyhow::Result<()> {
        let store = KnownHosts::new(
            KnownHosts::default_path()
                .ok_or_else(|| anyhow::anyhow!("no directory for known_hosts"))?,
        );
        for e in self.entries() {
            store.replace(&e, &self.old, &self.new)?;
        }
        Ok(())
    }
}

#[derive(PartialEq, Debug)]
enum ChangedChoice {
    None,
    Close,
    Trust,
}

/// Keeps a dialog inside the screen, phones included.
fn fit_dialog(ctx: &egui::Context, ui: &mut egui::Ui) {
    ui.set_max_width((ctx.screen_rect().width() - 48.0).min(400.0));
}

/// Explains, in plain words, that the computer is not the one saved.
fn changed_dialog(ctx: &egui::Context, c: &mut ChangedCert) -> ChangedChoice {
    let mut choice = ChangedChoice::None;
    egui::Window::new("Connection blocked")
        .id(egui::Id::new("certificate_changed"))
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            fit_dialog(ctx, ui);
            egui::ScrollArea::vertical()
                .max_height((ctx.screen_rect().height() - 110.0).max(80.0))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "{} does not look like the same computer as before.",
                            c.label
                        ))
                        .strong(),
                    );
                    ui.add_space(6.0);
                    if c.replaceable {
                        ui.label(
                            "This is normal if the computer was replaced or reinstalled, if \
                             OpenVNC was set up again on it, or if another computer now uses \
                             this address.",
                        );
                        ui.add_space(6.0);
                        ui.label(
                            "If you did not expect any change, do not connect: someone may be \
                             trying to see your password and your screen.",
                        );
                    } else {
                        ui.label(
                            "Its certificate is not the one required by this connection. Ask \
                             whoever manages that computer before you change the security \
                             settings of the connection.",
                        );
                    }
                    ui.add_space(6.0);
                    ui.collapsing("Technical details", |ui| {
                        for (name, fp) in [("Expected", &c.old), ("Received", &c.new)] {
                            ui.label(format!("{name} certificate (SHA-256):"));
                            ui.label(egui::RichText::new(fp).monospace().small());
                        }
                    });
                    ui.add_space(8.0);
                    if c.replaceable {
                        ui.checkbox(&mut c.confirmed, "I know why it changed");
                        ui.add_space(6.0);
                    }
                    ui.vertical_centered(|ui| {
                        let width = ui.available_width();
                        if ui.add(theme::primary("Do not connect", width)).clicked() {
                            choice = ChangedChoice::Close;
                        }
                        if c.replaceable {
                            ui.add_space(4.0);
                            let trust = egui::Button::new("Update certificate and continue")
                                .corner_radius(10.0)
                                .min_size(egui::vec2(width, 44.0));
                            if ui.add_enabled(c.confirmed, trust).clicked() {
                                choice = ChangedChoice::Trust;
                            }
                        }
                    });
                });
        });
    choice
}

/// Opens the native channel (files, monitors) planned for `remote`, once;
/// `auth` replaces the planned credentials (the session ticket).
fn start_files(
    rt: &tokio::runtime::Runtime,
    remote: &mut Remote,
    auth: Option<NativeAuth>,
    ctx: &egui::Context,
) {
    let Some((addr, planned)) = remote.files_plan.take() else {
        return;
    };
    match files_tls(remote.security, &remote.tls_arg, &remote.title) {
        Ok(tls) => {
            remote.files = Some(transfer::FileLink::spawn(
                rt.handle(),
                addr,
                tls,
                auth.unwrap_or(planned),
                ctx.clone(),
            ));
        }
        Err(e) => tracing::warn!("files: {e:#}"),
    }
}

/// Why a connection ended, in words for the user (screen and activity log).
fn disconnect_reason(r: &str, had_password: bool, got_frame: bool) -> String {
    // the host's own reason (RFB SecurityResult), e.g. nobody to approve
    if let Some(i) = r.find("server refused: ") {
        let why = r[i + "server refused: ".len()..].trim();
        if !why.is_empty() {
            return why.chars().filter(|c| !c.is_control()).take(300).collect();
        }
    }
    if r.contains("VeNCrypt subtype") && !had_password {
        return "This computer requires a password. Enter the remote access password set on \
                the server."
            .into();
    }
    if r.contains("authentication failed") {
        return "Wrong password.".into();
    }
    if !got_frame && (r.contains("close_notify") || r.contains("authentication rejected")) {
        return "The remote computer did not approve the connection (nobody clicked Allow, or \
                it was denied)."
            .into();
    }
    if r.contains("close_notify") {
        return "The remote computer closed the connection.".into();
    }
    format!("disconnected: {r}")
}

impl TrustIssue {
    /// Completes the failure with the connection it happened on.
    fn at(self, address: &str, label: &str, security: Security) -> Self {
        match self {
            TrustIssue::Changed(c) => TrustIssue::Changed(c.at(address, label, security)),
            other => other,
        }
    }
}

fn trust_issue(reason: &str) -> Option<TrustIssue> {
    // text sent by the server is never a verdict of our own TLS check
    if reason.contains("server refused: ") {
        return None;
    }
    if let Some(i) = reason.find("CERTIFICATE CHANGED") {
        let after = |mark: &str| {
            reason[i..]
                .split_once(mark)
                .map(|(_, r)| {
                    r.chars()
                        .take_while(|c| c.is_ascii_hexdigit() || *c == ':')
                        .collect::<String>()
                })
                .unwrap_or_default()
        };
        return Some(TrustIssue::Changed(ChangedCert {
            old: after("expected "),
            new: after("got "),
            ..Default::default()
        }));
    }
    let i = reason.find("unknown host")?;
    let fp = reason[i..]
        .split("fingerprint ")
        .nth(1)
        .and_then(|r| r.split(')').next())
        .unwrap_or("?");
    Some(TrustIssue::Unknown(fp.to_string()))
}

#[derive(PartialEq, Clone, Copy)]
enum Scale {
    Fit,
    Native,
}

struct Remote {
    session: Session,
    texture: Option<egui::TextureHandle>,
    generation: u64,
    title: String,
    status: String,
    legacy_auth: bool,
    encrypted: bool,
    connected: bool,
    ended: bool,
    /// received at least one screen update (session really open)
    got_frame: bool,
    keys: input::KeyState,
    buttons: u8,
    last_pos: (u16, u16),
    /// Remote cursor (texture, hotspot).
    cursor: Option<(egui::TextureHandle, egui::Vec2)>,
    /// Native file connection (opened after RFB connects, if TLS is on).
    files: Option<transfer::FileLink>,
    /// Native address and credentials to open `files`.
    files_plan: Option<(String, NativeAuth)>,
    show_files: bool,
    /// Two-pane explorer (created when opened).
    explorer: Option<explorer::Explorer>,
    show_explorer: bool,
    send_path: String,
    /// Name shown on the tab (remote desktop name, or the address).
    label: String,
    /// Security used for this connection (to open the file connection).
    security: Security,
    tls_arg: String,
    /// Connected with a password/token (to explain rejections).
    had_password: bool,
    /// The window has already been fitted to the remote size.
    fitted: bool,
    /// Gesture in progress on the virtual mouse.
    touch: Touch,
    /// Game mode of this connection.
    game: game::Game,
    /// Sound of the remote computer.
    sound: sound::Sound,
    /// Security risks of this connection still to be shown.
    advisories: Vec<openvnc_client::advisory::Advisory>,
    /// File transfer was left off (no password and no TLS): notice to show.
    files_off: bool,
    /// Computer ID used to connect, if any.
    computer_id: Option<String>,
    /// Zoom and position of the image.
    view: view::View,
    /// Modifiers latched by the key bar (keysyms already sent).
    latch: Vec<u32>,
    /// Ultra fast mode (8-bit color) on this connection.
    fast: bool,
}

/// Touch state on the virtual mouse: decides between tap (click), long
/// press (right button), drag (moves the cursor) and double tap + drag
/// (holds the left button).
/// Turns the tab's ultra fast mode on or off (switches live, no reconnect).
fn set_fast(remote: &mut Remote, fast: bool) {
    if remote.fast != fast {
        remote.fast = fast;
        remote.session.send(Command::SetFast(fast));
    }
}

#[derive(Default)]
struct Touch {
    /// Start of the current touch (egui time).
    start: Option<f64>,
    /// Distance traveled in the current touch (points).
    moved: f32,
    /// Offset not yet applied (within the slop).
    pending: egui::Vec2,
    dragging: bool,
    /// Right button already sent in this touch.
    long: bool,
    /// Touch started right after another: dragging holds the left button.
    hold: bool,
    /// Left button is held (drag with `hold`).
    pressed: bool,
    /// Two fingers at some point during this touch.
    multi: bool,
    /// End of the last single tap.
    last_tap: f64,
}

const REMOTE_FOCUS_ID: &str = "openvnc_remote_focus";
const OSK_ID: &str = "openvnc_osk";
const FULL_SCREEN_ID: &str = "openvnc_full_screen";

/// Whether the phone should hide its system bars: while a session is on screen.
#[allow(dead_code)]
pub fn wants_full_screen(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<bool>(egui::Id::new(FULL_SCREEN_ID)))
        .unwrap_or(false)
}

/// Whether the phone's on-screen keyboard should appear: always for text fields;
/// on the remote screen, only when the "Keyboard" button is on (otherwise every
/// virtual mouse tap would open the keyboard).
#[allow(dead_code)]
pub fn wants_soft_keyboard(ctx: &egui::Context) -> bool {
    let (remote, osk) = ctx.data(|d| {
        (
            d.get_temp::<bool>(egui::Id::new(REMOTE_FOCUS_ID))
                .unwrap_or(false),
            d.get_temp::<bool>(egui::Id::new(OSK_ID)).unwrap_or(false),
        )
    });
    if osk {
        true
    } else if remote {
        false
    } else {
        ctx.wants_keyboard_input()
    }
}

/// Called every frame on the phone; returns the bands (top, bottom) covered
/// by the system bars.
/// Returns the bands (points) covered by the system bars:
/// top, bottom, left and right (in landscape, the navigation bar is on the side).
pub type MobileHook = Box<dyn FnMut(&egui::Context) -> [f32; 4]>;

/// GUI entry point shared with the Android app
/// (`clients/android`): opens the connection screen with the virtual mouse on and
/// calls `hook` every frame (e.g. to show the on-screen keyboard).
#[allow(dead_code)]
pub fn run_mobile(
    opts: eframe::NativeOptions,
    hook: MobileHook,
    link: Option<String>,
) -> eframe::Result<()> {
    struct Mobile {
        app: App,
        hook: MobileHook,
    }
    impl eframe::App for Mobile {
        fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
            // the hook returns the bands (in points) covered by the status bar
            // and the navigation bar; reserved before the UI so nothing ends up underneath
            let [top, bottom, left, right] = (self.hook)(ctx);
            // some devices report a huge band at the top (landscape);
            // the status bar never exceeds ~28 points, the navigation bar ~56
            let top = top.min(28.0);
            let (bottom, left, right) = (bottom.min(56.0), left.min(56.0), right.min(56.0));
            let fill = egui::Frame::default().fill(ctx.style().visuals.panel_fill);
            if top > 0.0 {
                egui::TopBottomPanel::top("safe_top")
                    .exact_height(top)
                    .show_separator_line(false)
                    .frame(fill)
                    .show(ctx, |_| {});
            }
            if bottom > 0.0 {
                egui::TopBottomPanel::bottom("safe_bottom")
                    .exact_height(bottom)
                    .show_separator_line(false)
                    .frame(fill)
                    .show(ctx, |_| {});
            }
            if left > 0.0 {
                egui::SidePanel::left("safe_left")
                    .exact_width(left)
                    .resizable(false)
                    .show_separator_line(false)
                    .frame(fill)
                    .show(ctx, |_| {});
            }
            if right > 0.0 {
                egui::SidePanel::right("safe_right")
                    .exact_width(right)
                    .resizable(false)
                    .show_separator_line(false)
                    .frame(fill)
                    .show(ctx, |_| {});
            }
            self.app.update(ctx, frame);
        }
    }
    eframe::run_native(
        "OpenVNC",
        opts,
        Box::new(move |cc| {
            ui_style(&cc.egui_ctx);
            // small screens: everything a bit bigger for fingers
            cc.egui_ctx.set_zoom_factor(1.0);
            let mut app = App::new();
            app.touchpad = true;
            app.mobile = true;
            app.drawer.open = false;
            if let Some(l) = link {
                app.open_link(&l);
            }
            Ok(Box::new(Mobile { app, hook }))
        }),
    )
}

struct App {
    rt: tokio::runtime::Runtime,
    /// Phone: compact bar and single-pane explorer.
    mobile: bool,
    host: String,
    password: String,
    shared: bool,
    scale: Scale,
    /// Virtual mouse: dragging moves the remote cursor, tapping clicks (phone,
    /// tablet, touch screen).
    touchpad: bool,
    touch_seen: bool,
    /// Game mode button profiles (touch screens).
    pads: pads::Pads,
    /// Phone on-screen keyboard for typing on the remote machine.
    osk: bool,
    /// Extra key bar (Ctrl, Alt, Win, Tab, arrows, F1 to F12).
    keybar: bool,
    /// Ultra fast mode for new connections (form).
    fast: bool,
    fullscreen: bool,
    /// Accepts the clipboard sent by the server (only while the window has focus).
    recv_clipboard: bool,
    /// Explicit confirmation to send the password without TLS.
    plain_ok: bool,
    error: Option<String>,
    /// Open connections, one per tab.
    tabs: Vec<Remote>,
    /// Active tab; None = new connection screen.
    active: Option<usize>,
    security: Security,
    /// Fingerprint (Pin) or PEM path (Ca).
    tls_arg: String,
    user: String,
    /// Password kept while a TOFU confirmation is pending.
    pending_password: String,
    trust: Option<TrustIssue>,
    /// Native protocol port (files); empty = port + 1.
    files_port: String,
    /// Custom port used when the address has none; empty = the protocol's
    /// default (5900 OpenVNC, 3389 RDP).
    port: String,
    /// Sign in with company SSO (OIDC, native protocol).
    sso: bool,
    /// Connect with Remote Desktop (RDP) instead of VNC.
    rdp: bool,
    /// RDP user, `user` or `DOMAIN\user`.
    rdp_user: String,
    /// Extra CA (PEM) for the identity provider; empty = system CAs.
    sso_ca: String,
    /// SSO login in progress.
    sso_wait: Option<SsoWait>,
    /// Company central server mode.
    central: CentralUi,
    /// Saved connections.
    cat: CatalogUi,
    /// Side menu with the saved connections and directory profiles.
    drawer: drawer::Drawer,
    /// Saved directory sign-in profiles.
    prof: drawer::ProfileUi,
    /// Connection link import.
    enroll: enroll::EnrollUi,
    /// Search for computers on the local network.
    find: find::Find,
    /// Activity log of the last 7 days (or off).
    logs: logs::Logs,
    /// "Network files" window (FTP, SFTP, SCP, SMB), no session needed.
    netfs: netfs_ui::NetFiles,
}

/// Saved connections state.
#[derive(Default)]
struct CatalogUi {
    list: Vec<catalog::Entry>,
    /// Name to save the form's connection under.
    name: String,
    /// Store the password too (on this device only).
    with_pw: bool,
    /// File to export or import.
    path: String,
    /// Pasted JSON to import.
    paste: String,
    /// Notice from the last action.
    msg: Option<String>,
    /// Key of the saved connection being edited in the form.
    editing: Option<String>,
    /// Upload of the list to the central server in progress.
    sync: Option<std::sync::mpsc::Receiver<Result<(), String>>>,
}

type CentralConn = Arc<(
    openvnc_security::central::Central,
    openvnc_security::central::Session,
)>;

/// State of the "Company central server" mode.
#[derive(Default)]
struct CentralUi {
    on: bool,
    url: String,
    ca: String,
    user: String,
    password: String,
    /// Session open on the central server.
    conn: Option<CentralConn>,
    /// Machines allowed for the user.
    machines: Vec<openvnc_security::central::Machine>,
    /// Task in progress (login or ticket).
    busy: Option<std::sync::mpsc::Receiver<CentralMsg>>,
    /// System session account (read once; `Some(None)` = none
    /// usable for Kerberos).
    account: Option<Option<openvnc_security::negotiate::Account>>,
    /// "Use another account": shows user and password even with a session account.
    other_account: bool,
    /// Machine id of the profile in use, offered first after the sign-in.
    target: String,
    target_name: String,
}

/// Session, allowed machines and connections saved on the central server (None if
/// the central server lacks the route).
type CentralLogin = (
    CentralConn,
    Vec<openvnc_security::central::Machine>,
    Option<Vec<serde_json::Value>>,
);

/// Replies from the central mode tasks.
enum CentralMsg {
    Login(Result<CentralLogin, String>),
    /// Login with the session account: `Ok(None)` = central server without Kerberos.
    Negotiate(Result<Option<CentralLogin>, String>),
    Ticket(Result<(openvnc_client::native::NativeOptions, String), String>),
}

/// Messages from the SSO login task to the UI.
enum SsoMsg {
    /// Code to approve: (url, code, validity in s).
    Code(String, String, u64),
    /// Finished: authenticated options or error.
    Done(Result<openvnc_client::native::NativeOptions, String>),
}

/// SSO login awaiting approval in the browser.
struct SsoWait {
    rx: std::sync::mpsc::Receiver<SsoMsg>,
    code: Option<(String, String, u64)>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    address: String,
    label: String,
    security: Security,
    tls_arg: String,
}

/// Larger text and fields, with more breathing room.
fn ui_style(ctx: &egui::Context) {
    use egui::{FontFamily, FontId, TextStyle};
    ctx.all_styles_mut(|s| {
        s.text_styles = [
            (
                TextStyle::Heading,
                FontId::new(28.0, FontFamily::Proportional),
            ),
            (TextStyle::Body, FontId::new(17.0, FontFamily::Proportional)),
            (
                TextStyle::Button,
                FontId::new(17.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Small,
                FontId::new(14.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Monospace,
                FontId::new(15.0, FontFamily::Monospace),
            ),
        ]
        .into();
        s.spacing.item_spacing = egui::vec2(10.0, 8.0);
        s.spacing.button_padding = egui::vec2(12.0, 7.0);
        s.spacing.interact_size.y = 34.0;
        s.spacing.icon_width = 20.0;
        s.visuals.widgets.inactive.corner_radius = 6.0.into();
        s.visuals.widgets.hovered.corner_radius = 6.0.into();
        s.visuals.widgets.active.corner_radius = 6.0.into();
    });
    theme::apply(ctx);
}

impl App {
    fn new() -> Self {
        let mut app = App {
            rt: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("runtime tokio"),
            host: String::new(),
            password: String::new(),
            shared: true,
            scale: Scale::Fit,
            touchpad: false,
            touch_seen: false,
            pads: pads::Pads::load(),
            osk: false,
            keybar: false,
            fast: false,
            fullscreen: false,
            recv_clipboard: true,
            plain_ok: false,
            error: None,
            tabs: Vec::new(),
            active: None,
            security: Security::Tofu,
            tls_arg: String::new(),
            user: String::new(),
            pending_password: String::new(),
            trust: None,
            files_port: String::new(),
            port: String::new(),
            mobile: false,
            sso: false,
            rdp: false,
            rdp_user: String::new(),
            sso_ca: String::new(),
            sso_wait: None,
            central: CentralUi::default(),
            cat: CatalogUi {
                list: catalog::load(),
                with_pw: true,
                path: catalog::export_path(),
                ..Default::default()
            },
            drawer: drawer::Drawer::default(),
            prof: drawer::ProfileUi::load(),
            enroll: enroll::EnrollUi::default(),
            find: find::Find::default(),
            logs: logs::Logs::open(),
            netfs: netfs_ui::NetFiles::default(),
        };
        // a wide window starts with the side menu open when it has something
        app.drawer.open = !app.cat.list.is_empty() || !app.prof.list.is_empty();
        app
    }

    /// Opens a connection link received from the system or the command line.
    fn open_link(&mut self, link: &str) {
        if !self.enroll.open(link) {
            self.error = self.enroll.error.clone();
            // the error of a sign-in link belongs to the company sign-in form
            self.central.on = true;
        }
    }

    /// Final address: if the field already has a port or display, use it as is;
    /// otherwise join the host with the chosen port.
    fn target(&self) -> String {
        if let Some(address) = self.find.address(&self.host) {
            return address;
        }
        let h = self.host.trim();
        let port = match self.port.trim() {
            "" => self.default_port(),
            p => p,
        };
        let colons = h.matches(':').count();
        if h.starts_with('[') {
            if h.ends_with(']') {
                format!("{h}:{port}")
            } else {
                h.to_string()
            }
        } else if colons > 2 || h.starts_with("::") {
            // IPv6 without brackets
            format!("[{h}]:{port}")
        } else if colons > 0 {
            // host:display or host::port typed by hand
            h.to_string()
        } else {
            format!("{h}::{port}")
        }
    }

    fn connect(&mut self, ctx: &egui::Context) {
        self.connect_with(ctx, false);
    }

    fn connect_with(&mut self, ctx: &egui::Context, accept_new: bool) {
        // an ID is first looked up on the network, then this runs again
        if !self.find_id(ctx, accept_new) {
            return;
        }
        let addr = match openvnc_transport::parse_address(&self.target()) {
            Ok(a) => a,
            Err(e) => {
                self.error = Some(e.to_string());
                return;
            }
        };
        if self.wants_rdp() {
            self.connect_rdp(ctx, addr, accept_new);
            return;
        }
        let mut o = ConnectOptions::new(addr.clone());
        // phone: a lost session stays closed and says so; reconnecting on its own
        // would also undo the server's idle timeout
        o.reconnect = !self.mobile;
        o.config.shared = self.shared;
        o.config.fast = self.fast;
        o.tls = match build_tls(self.security, self.tls_arg.trim(), accept_new) {
            Ok(t) => t,
            Err(e) => {
                self.error = Some(format!("TLS: {e:#}"));
                return;
            }
        };
        // by ID the certificate belongs to the computer, whatever its address
        let id = openvnc_security::discovery::parse_id(&self.host);
        if self.security == Security::Tofu {
            if let Some(fp) = id.as_deref().and_then(find::pinned) {
                o.tls = Some(ClientTls {
                    trust: Trust::Pinned(fp),
                });
            }
        }
        if o.tls.is_none() && !self.user.is_empty() {
            self.error = Some("user/device requires TLS".into());
            return;
        }
        o.config.username = (!self.user.is_empty()).then(|| self.user.clone());
        if self.security == Security::Tofu && !accept_new {
            // keep the password in case we need to reconnect after confirming the host
            self.pending_password = self.password.clone();
        }
        let files_port = match self.files_port.trim() {
            "" => Ok(addr
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
                .map_or(5901, |p| p.wrapping_add(1))),
            p => p.parse::<u16>(),
        };
        let files_plan = match (o.tls.is_some(), files_port.clone()) {
            (true, Ok(port)) if port > 0 => {
                let auth = if !self.user.is_empty() && !self.user.starts_with("dev-") {
                    NativeAuth::User {
                        user: self.user.clone(),
                        password: self.password.clone(),
                    }
                } else if !self.user.is_empty() {
                    NativeAuth::Device {
                        id: self.user.clone(),
                        token: self.password.clone(),
                    }
                } else if !self.password.is_empty() {
                    NativeAuth::Password(self.password.clone())
                } else {
                    NativeAuth::None
                };
                Some((transfer::native_address(&addr, port), auth))
            }
            _ => None,
        };
        if self.sso {
            let Some(tls) = o.tls.take() else {
                self.error = Some("SSO requires TLS (choose a security option)".into());
                return;
            };
            match files_port {
                Ok(port) if port > 0 => {
                    self.start_sso(ctx, transfer::native_address(&addr, port), tls)
                }
                _ => self.error = Some("invalid native port".into()),
            }
            return;
        }
        self.logs.record("connect", &[("address", &addr)]);
        let had_password = !self.password.is_empty();
        if had_password {
            o.config.password = Some(Password::new(std::mem::take(&mut self.password)));
        }
        let c = ctx.clone();
        let session = Session::spawn(self.rt.handle(), o, Arc::new(move || c.request_repaint()));
        self.error = None;
        let (label, sec, arg) = (
            self.host.trim().to_string(),
            self.security,
            self.tls_arg.trim().to_string(),
        );
        self.push_tab(session, addr, label, sec, arg, files_plan, had_password);
    }

    /// True when the connection goes over RDP: chosen in the form or implied
    /// by the standard RDP port.
    fn default_port(&self) -> &'static str {
        if self.rdp {
            "3389"
        } else {
            "5900"
        }
    }

    fn wants_rdp(&self) -> bool {
        self.rdp || self.port.trim() == "3389"
    }

    /// Opens a Remote Desktop (RDP) tab (ADR 0002). NLA always runs inside
    /// TLS, so "no security" is refused.
    #[cfg(feature = "rdp")]
    fn connect_rdp(&mut self, ctx: &egui::Context, addr: String, accept_new: bool) {
        use openvnc_client::rdp::RdpOptions;
        if self.security == Security::None {
            self.error = Some("RDP requires TLS (choose a security option)".into());
            return;
        }
        let tls = match build_tls(self.security, self.tls_arg.trim(), accept_new) {
            Ok(Some(t)) => t,
            Ok(None) => return,
            Err(e) => {
                self.error = Some(format!("TLS: {e:#}"));
                return;
            }
        };
        let full = self.rdp_user.trim();
        if full.is_empty() {
            self.error = Some("RDP requires a user name".into());
            return;
        }
        let (domain, user) = match full.split_once('\\') {
            Some((d, u)) => (Some(d.to_string()), u.to_string()),
            None => (None, full.to_string()),
        };
        if self.security == Security::Tofu && !accept_new {
            // keep the password in case we need to reconnect after confirming the host
            self.pending_password = self.password.clone();
        }
        self.logs
            .record("connect", &[("address", &addr), ("protocol", "rdp")]);
        let had_password = !self.password.is_empty();
        let mut o = RdpOptions::new(addr.clone(), user, std::mem::take(&mut self.password), tls);
        o.domain = domain;
        let c = ctx.clone();
        let session =
            Session::spawn_rdp(self.rt.handle(), o, Arc::new(move || c.request_repaint()));
        self.error = None;
        let (label, sec, arg) = (
            self.host.trim().to_string(),
            self.security,
            self.tls_arg.trim().to_string(),
        );
        self.push_tab(session, addr, label, sec, arg, None, had_password);
    }

    /// Build without the `rdp` feature: explain instead of hanging on a VNC
    /// handshake the RDP server never answers.
    #[cfg(not(feature = "rdp"))]
    fn connect_rdp(&mut self, _ctx: &egui::Context, _addr: String, _accept_new: bool) {
        self.error = Some("this build has no RDP support (port 3389 is Remote Desktop)".into());
    }

    /// Starts the SSO login (device code) in a separate task.
    fn start_sso(&mut self, ctx: &egui::Context, addr: String, tls: ClientTls) {
        use openvnc_client::native::{NativeClient, NativeOptions, NativeTransport};
        use std::sync::atomic::{AtomicBool, Ordering};
        let ca = match self.sso_ca.trim() {
            "" => None,
            p => match std::fs::read(p) {
                Ok(b) => Some(b),
                Err(e) => {
                    self.error = Some(format!("SSO CA ({p}): {e}"));
                    return;
                }
            },
        };
        let address = addr.clone();
        let no = NativeOptions {
            address: addr,
            tls,
            transport: NativeTransport::Auto,
            auth: NativeAuth::None,
            timeout: std::time::Duration::from_secs(15),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let (c1, c2, t1) = (ctx.clone(), ctx.clone(), tx.clone());
        let stop = cancel.clone();
        self.rt.spawn(async move {
            let r = NativeClient::oidc_login(
                &no,
                move |d| {
                    let url = d
                        .verification_uri_complete
                        .clone()
                        .unwrap_or_else(|| d.verification_uri.clone());
                    let _ = t1.send(SsoMsg::Code(url, d.user_code.clone(), d.expires_in));
                    c1.request_repaint();
                },
                move || stop.load(Ordering::Relaxed),
                ca,
            )
            .await;
            let _ = tx.send(SsoMsg::Done(r.map_err(|e| format!("{e:#}"))));
            c2.request_repaint();
        });
        self.error = None;
        self.sso_wait = Some(SsoWait {
            rx,
            code: None,
            cancel,
            address,
            label: self.host.trim().to_string(),
            security: self.security,
            tls_arg: self.tls_arg.trim().to_string(),
        });
    }

    /// SSO waiting screen. Returns true while the login is in progress.
    fn sso_screen(&mut self, ctx: &egui::Context) -> bool {
        use std::sync::atomic::Ordering;
        let Some(w) = self.sso_wait.as_mut() else {
            return false;
        };
        let mut done = None;
        while let Ok(m) = w.rx.try_recv() {
            match m {
                SsoMsg::Code(u, c, e) => w.code = Some((u, c, e)),
                SsoMsg::Done(r) => done = Some(r),
            }
        }
        if let Some(r) = done {
            let Some(w) = self.sso_wait.take() else {
                return false;
            };
            match r {
                Ok(no) => {
                    let c = ctx.clone();
                    let addr = no.address.clone();
                    let session = Session::spawn_native(
                        self.rt.handle(),
                        no,
                        Arc::new(move || c.request_repaint()),
                    );
                    self.push_tab(session, addr, w.label, w.security, w.tls_arg, None, false);
                }
                Err(e) if w.cancel.load(Ordering::Relaxed) => {
                    tracing::info!("SSO canceled: {e}");
                }
                Err(e) => match trust_issue(&e) {
                    Some(t) => self.trust = Some(t.at(&w.address, &w.label, w.security)),
                    None => self.error = Some(format!("SSO: {e}")),
                },
            }
            return false;
        }
        let mut cancel = false;
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(40.0);
                ui.heading("Sign in with your company account");
                ui.add_space(12.0);
                match &w.code {
                    None => {
                        ui.spinner();
                        ui.label("contacting the server...");
                    }
                    Some((url, code, exp)) => {
                        ui.label(
                            "Open the address below, sign in with your account and confirm the code:",
                        );
                        ui.add_space(8.0);
                        ui.hyperlink(url);
                        ui.add_space(8.0);
                        ui.label(egui::RichText::new(code).size(30.0).strong().monospace());
                        ui.label(egui::RichText::new(format!("valid for {exp} s")).weak());
                        ui.add_space(8.0);
                        ui.spinner();
                    }
                }
                ui.add_space(16.0);
                if w.cancel.load(Ordering::Relaxed) {
                    ui.label("canceling...");
                } else {
                    cancel = ui.button("Cancel").clicked();
                }
            });
        });
        if cancel {
            w.cancel.store(true, Ordering::Relaxed);
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn push_tab(
        &mut self,
        session: Session,
        addr: String,
        label: String,
        security: Security,
        tls_arg: String,
        files_plan: Option<(String, NativeAuth)>,
        had_password: bool,
    ) {
        let computer_id = openvnc_security::discovery::parse_id(&label);
        self.tabs.push(Remote {
            computer_id,
            session,
            texture: None,
            generation: 0,
            label,
            security,
            tls_arg,
            had_password,
            fitted: false,
            touch: Touch::default(),
            game: game::Game::default(),
            sound: sound::Sound::default(),
            advisories: Vec::new(),
            files_off: false,
            view: view::View::default(),
            latch: Vec::new(),
            fast: self.fast,
            title: addr,
            status: "connecting...".into(),
            legacy_auth: false,
            encrypted: false,
            connected: false,
            ended: false,
            got_frame: false,
            keys: input::KeyState::default(),
            buttons: 0,
            last_pos: (0, 0),
            cursor: None,
            files: None,
            files_plan,
            show_files: false,
            explorer: None,
            show_explorer: false,
            send_path: String::new(),
        });
        self.active = Some(self.tabs.len() - 1);
    }

    /// Removes tab `i` and adjusts the active tab.
    fn close_tab(&mut self, i: usize) {
        self.tabs.remove(i);
        self.active = match self.active {
            _ if self.tabs.is_empty() => None,
            Some(a) if a == i => Some(i.min(self.tabs.len() - 1)),
            Some(a) if a > i => Some(a - 1),
            a => a,
        };
    }

    /// Processes events from all connections (including background tabs).
    fn pump(&mut self, ctx: &egui::Context) {
        let mut i = 0;
        while i < self.tabs.len() {
            let mut drop_tab = false;
            let remote = &mut self.tabs[i];
            while let Some(e) = remote.session.try_event() {
                match e {
                    SessionEvent::Connected {
                        width,
                        height,
                        name,
                        legacy_auth,
                        encrypted,
                        ..
                    } => {
                        // logged as "connected" on the first screen update:
                        // the host may still refuse (local approval)
                        remote.connected = true;
                        if remote.files_plan.is_some() && remote.security == Security::Tofu {
                            if let Some(id) = &remote.computer_id {
                                find::pin(id, &remote.title);
                            }
                        }
                        // without credentials the second channel waits for the
                        // session ticket, so the host does not ask twice
                        if !matches!(remote.files_plan, Some((_, NativeAuth::None))) {
                            start_files(&self.rt, remote, None, ctx);
                        }
                        remote.advisories =
                            openvnc_client::advisory::for_connection(encrypted, legacy_auth);
                        for a in &remote.advisories {
                            self.logs.record(
                                "security_advisory",
                                &[("computer", &remote.label), ("advisory", a.id)],
                            );
                        }
                        remote.legacy_auth = legacy_auth;
                        remote.encrypted = encrypted;
                        if !name.trim().is_empty() {
                            remote.label = name.clone();
                        }
                        remote.status = format!("{name} ({width}x{height})");
                    }
                    SessionEvent::Disconnected { reason, .. } if trust_issue(&reason).is_some() => {
                        // a trust failure is never retried silently
                        self.trust = trust_issue(&reason)
                            .map(|t| t.at(&remote.title, &remote.label, remote.security));
                        drop_tab = true;
                        break;
                    }
                    SessionEvent::Disconnected { reason, retrying } => {
                        remote.connected = false;
                        remote.game.disconnected();
                        remote.sound.disconnected();
                        let why = disconnect_reason(
                            &reason.to_string(),
                            remote.had_password,
                            remote.got_frame,
                        );
                        // a session that never opened is a failed attempt
                        let event = if remote.got_frame {
                            "disconnected"
                        } else {
                            "connection_failed"
                        };
                        self.logs
                            .record(event, &[("computer", &remote.label), ("reason", &why)]);
                        remote.status = if retrying {
                            format!("connection lost ({why}); reconnecting...")
                        } else {
                            remote.ended = true;
                            why
                        };
                    }
                    SessionEvent::CutText(t) => {
                        // only while the window has focus, so the server cannot replace the
                        // local clipboard in the background
                        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(false));
                        if self.recv_clipboard && focused {
                            ctx.copy_text(clean_clipboard(&t));
                        }
                    }
                    SessionEvent::Cursor {
                        hot_x,
                        hot_y,
                        width,
                        height,
                        rgba,
                    } => {
                        remote.cursor = (width > 0 && height > 0).then(|| {
                            let img = egui::ColorImage::from_rgba_unmultiplied(
                                [usize::from(width), usize::from(height)],
                                &rgba,
                            );
                            let tex =
                                ctx.load_texture("cursor", img, egui::TextureOptions::NEAREST);
                            (tex, egui::vec2(f32::from(hot_x), f32::from(hot_y)))
                        });
                    }
                    SessionEvent::Resized { width, height } => {
                        remote.status = format!("{width}x{height}");
                    }
                    SessionEvent::Ticket(t) => {
                        start_files(&self.rt, remote, Some(NativeAuth::Ticket(t)), ctx);
                    }
                    SessionEvent::Updated => {
                        if !remote.got_frame {
                            self.logs
                                .record("connected", &[("computer", &remote.label)]);
                            if matches!(remote.files_plan, Some((_, NativeAuth::None)))
                                && !remote.encrypted
                            {
                                // no ticket without TLS: opening the channel
                                // would make the host ask a second time
                                remote.files_plan = None;
                                remote.files_off = true;
                                self.logs.record(
                                    "files_unavailable",
                                    &[
                                        ("computer", &remote.label),
                                        ("reason", "no password and no TLS"),
                                    ],
                                );
                            } else {
                                // a host without tickets: the channel opens as before
                                start_files(&self.rt, remote, None, ctx);
                            }
                        }
                        remote.got_frame = true;
                    }
                    SessionEvent::Bell => {}
                    SessionEvent::AudioAvailable => remote.sound.available = true,
                    SessionEvent::Game { detected, enabled } => remote.game.hint(detected, enabled),
                }
            }
            if !drop_tab && remote.ended && !remote.connected && !remote.got_frame {
                // never got to show the screen: back to the form with the error
                self.error = Some(remote.status.clone());
                drop_tab = true;
            }
            if drop_tab {
                let was_active = self.active == Some(i);
                self.close_tab(i);
                if was_active {
                    self.active = None;
                }
            } else {
                sync_texture(ctx, &mut self.tabs[i]);
                i += 1;
            }
        }
    }

    /// Notice over the frozen image of a session that is no longer connected.
    /// Returns true if the user closed it.
    fn ended_notice(&mut self, ctx: &egui::Context, i: usize) -> bool {
        let Some(remote) = self.tabs.get(i) else {
            return false;
        };
        if remote.connected || !remote.got_frame {
            return false;
        }
        let (title, text) = if remote.ended {
            ("Connection ended", ended_text(&remote.status))
        } else {
            ("Connection lost", remote.status.clone())
        };
        let mut close = false;
        egui::Window::new(title)
            .id(egui::Id::new("ended_notice"))
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width((ctx.screen_rect().width() - 48.0).min(380.0));
                ui.add(egui::Label::new(text).wrap());
                ui.add_space(10.0);
                close = ui
                    .add(theme::primary("Close", ui.available_width()))
                    .clicked();
            });
        if close {
            self.close_tab(i);
            self.active = None;
        }
        close
    }

    /// Tab bar: one per connection, plus "+" to open another.
    fn tab_bar(&mut self, ctx: &egui::Context) {
        let mut close = None;
        egui::TopBottomPanel::top("tabs")
            .frame(
                egui::Frame::side_top_panel(&ctx.style())
                    .inner_margin(egui::Margin::symmetric(8, 6)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::horizontal().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        for (i, t) in self.tabs.iter().enumerate() {
                            // drawn, not text: the Android font has no
                            // circle or cross glyphs (they showed as boxes)
                            let dot = if t.connected {
                                egui::Color32::from_rgb(80, 180, 80)
                            } else {
                                egui::Color32::from_rgb(220, 160, 0)
                            };
                            let on = self.active == Some(i);
                            egui::Frame::NONE
                                .fill(if on {
                                    ui.visuals().selection.bg_fill
                                } else {
                                    ui.visuals().widgets.inactive.weak_bg_fill
                                })
                                .corner_radius(8.0)
                                .inner_margin(egui::Margin::symmetric(10, 4))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let (rect, _) = ui.allocate_exact_size(
                                            egui::vec2(10.0, 10.0),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter().circle_filled(rect.center(), 5.0, dot);
                                        let r = ui
                                            .add(
                                                egui::Label::new(
                                                    egui::RichText::new(&t.label).strong(),
                                                )
                                                .selectable(false)
                                                .sense(egui::Sense::click()),
                                            )
                                            .on_hover_text(format!("{}\n{}", t.title, t.status));
                                        if r.clicked() {
                                            self.active = Some(i);
                                        }
                                        let side = ui.text_style_height(&egui::TextStyle::Body);
                                        let (rect, x) = ui.allocate_exact_size(
                                            egui::vec2(side, side),
                                            egui::Sense::click(),
                                        );
                                        let color = ui.style().interact(&x).fg_stroke.color;
                                        let r = rect.shrink(side * 0.25);
                                        let stroke = egui::Stroke::new(2.0_f32, color);
                                        ui.painter()
                                            .line_segment([r.left_top(), r.right_bottom()], stroke);
                                        ui.painter()
                                            .line_segment([r.right_top(), r.left_bottom()], stroke);
                                        if x.on_hover_text("Disconnect and close the tab").clicked()
                                        {
                                            close = Some(i);
                                        }
                                    });
                                });
                        }
                        let plus = ui
                            .add(
                                egui::Button::new(egui::RichText::new("+").size(20.0).strong())
                                    .selected(self.active.is_none())
                                    .min_size(egui::vec2(36.0, 30.0)),
                            )
                            .on_hover_text("New connection (Ctrl+T)");
                        if plus.clicked() {
                            self.active = None;
                        }
                    });
                });
            });
        if let Some(i) = close {
            self.close_tab(i);
        }
    }

    /// TLS trust dialogs. Returns true if a dialog is open.
    fn trust_dialog(&mut self, ctx: &egui::Context) -> bool {
        let Some(issue) = &mut self.trust else {
            return false;
        };
        let mut close = false;
        let mut accept = false;
        let mut reconnect = false;
        match issue {
            TrustIssue::Unknown(fp) => {
                // the name is only what the computer announced on the local
                // network; the certificate is what gets remembered
                let seen = self.find.announced(&self.host);
                let norm = |s: &str| s.replace(':', "").to_ascii_lowercase();
                let matches = seen
                    .as_ref()
                    .and_then(|(_, f)| f.as_deref())
                    .is_some_and(|f| norm(f) == norm(fp));
                let address = self
                    .find
                    .address(&self.host)
                    .unwrap_or_else(|| self.host.trim().to_string());
                egui::Window::new("First connection")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        fit_dialog(ctx, ui);
                        match &seen {
                            Some((name, _)) if !name.trim().is_empty() => {
                                ui.heading(name.trim());
                            }
                            _ => {
                                ui.heading("New computer");
                            }
                        }
                        ui.label(format!("Address: {address}"));
                        if matches {
                            ui.colored_label(
                                egui::Color32::from_rgb(80, 180, 80),
                                "Same computer that answered on this network.",
                            );
                        }
                        ui.add_space(6.0);
                        ui.label("This is the first connection from this device. Connect only if this is the address you were given. From now on, the app checks that it is always the same computer.");
                        ui.add_space(4.0);
                        ui.collapsing("Technical details", |ui| {
                            ui.label("Certificate fingerprint (SHA-256):");
                            ui.monospace(fp);
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Connect").clicked() {
                                accept = true;
                            }
                            if ui.button("Cancel").clicked() {
                                close = true;
                            }
                        });
                    });
            }
            TrustIssue::Changed(c) => match changed_dialog(ctx, c) {
                ChangedChoice::None => {}
                ChangedChoice::Close => close = true,
                ChangedChoice::Trust => match c.trust_new() {
                    Ok(()) => {
                        self.logs
                            .record("certificate_replaced", &[("computer", &c.label)]);
                        // only the certificate just shown is accepted now
                        reconnect = c.label == self.host.trim();
                        close = !reconnect;
                    }
                    Err(e) => {
                        self.error = Some(format!("Could not save the new certificate: {e:#}"));
                        close = true;
                    }
                },
            },
        }
        if accept || reconnect {
            self.trust = None;
            self.password = std::mem::take(&mut self.pending_password);
            self.connect_with(ctx, accept);
        } else if close {
            self.trust = None;
            self.pending_password.clear();
        }
        true
    }

    fn connect_screen(&mut self, ctx: &egui::Context) {
        if self.trust_dialog(ctx)
            || self.sso_screen(ctx)
            || self.enroll_screen(ctx)
            || self.log_screen(ctx)
        {
            return;
        }
        self.poll_find(ctx);
        self.drawer_ui(ctx);
        egui::CentralPanel::default().show(ctx, |ui| {
            // menu button in the window's top left corner
            let menu = egui::Button::new(egui::RichText::new("\u{2630}").size(22.0))
                .min_size(egui::vec2(44.0, 40.0));
            if ui.add(menu).on_hover_text("Saved connections").clicked() {
                self.drawer.open = !self.drawer.open;
            }
            egui::ScrollArea::vertical()
                .auto_shrink(false)
                .show(ui, |ui| {
                    // centered column, never wider than the screen, top aligned
                    // (no empty band above, so no scroll bar when it fits)
                    let full = ui.available_width();
                    let w = (full - 16.0).clamp(0.0, 520.0);
                    ui.horizontal_top(|ui| {
                        ui.add_space((full - w) / 2.0);
                        ui.vertical(|ui| {
                            ui.set_width(w);
                            if self.mobile {
                                self.connect_form(ui);
                                return;
                            }
                            egui::Frame::group(ui.style())
                                .inner_margin(egui::Margin::same(28))
                                .corner_radius(12.0)
                                .show(ui, |ui| {
                                    ui.set_width((w - 58.0).max(0.0));
                                    self.connect_form(ui);
                                });
                        });
                    });
                });
        });
    }

    /// Central server CA read from the file (empty = system); errors go to the UI.
    fn central_ca(&mut self) -> Result<Option<Vec<u8>>, ()> {
        match self.central.ca.trim() {
            "" => Ok(None),
            p => match std::fs::read(p) {
                Ok(b) => Ok(Some(b)),
                Err(e) => {
                    self.error = Some(format!("central server CA ({p}): {e}"));
                    Err(())
                }
            },
        }
    }

    /// Login with the session account (Kerberos, no password) in a thread.
    fn central_login_negotiate(&mut self, ctx: &egui::Context) {
        let Ok(ca) = self.central_ca() else {
            return;
        };
        let url = self.central.url.trim().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        let c = ctx.clone();
        std::thread::spawn(move || {
            let r = (|| {
                let cen = openvnc_security::central::Central::new(&url, ca.as_deref())
                    .map_err(|e| e.to_string())?;
                let Some(s) = cen.login_negotiate_opt().map_err(|e| e.to_string())? else {
                    return Ok(None);
                };
                let m = cen.machines(&s).map_err(|e| e.to_string())?;
                let cat = cen.catalog_get(&s).ok();
                Ok(Some((Arc::new((cen, s)), m, cat)))
            })();
            let _ = tx.send(CentralMsg::Negotiate(r));
            c.request_repaint();
        });
        self.error = None;
        self.central.busy = Some(rx);
    }

    /// Login to the central server in a thread (blocking HTTP calls).
    fn central_login(&mut self, ctx: &egui::Context) {
        let Ok(ca) = self.central_ca() else {
            return;
        };
        let url = self.central.url.trim().to_string();
        let user = self.central.user.trim().to_string();
        let pw = std::mem::take(&mut self.central.password);
        let (tx, rx) = std::sync::mpsc::channel();
        let c = ctx.clone();
        std::thread::spawn(move || {
            let r = (|| {
                let cen = openvnc_security::central::Central::new(&url, ca.as_deref())
                    .map_err(|e| e.to_string())?;
                let s = cen.login(&user, &pw).map_err(|e| e.to_string())?;
                let m = cen.machines(&s).map_err(|e| e.to_string())?;
                let cat = cen.catalog_get(&s).ok();
                Ok((Arc::new((cen, s)), m, cat))
            })();
            drop(pw);
            let _ = tx.send(CentralMsg::Login(r));
            c.request_repaint();
        });
        self.error = None;
        self.central.busy = Some(rx);
    }

    /// Requests the machine ticket and prepares the native connection (TLS pinned
    /// to the catalog fingerprint, when present).
    fn central_open(&mut self, ctx: &egui::Context, m: openvnc_security::central::Machine) {
        use openvnc_client::native::{NativeOptions, NativeTransport};
        let Some(conn) = self.central.conn.clone() else {
            return;
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let c = ctx.clone();
        std::thread::spawn(move || {
            let r = (|| {
                let trust = match &m.fingerprint {
                    Some(f) => Trust::Pinned(normalize_fingerprint(f).map_err(|e| e.to_string())?),
                    None => Trust::default(),
                };
                let ticket = conn.0.ticket(&conn.1, &m.id).map_err(|e| e.to_string())?;
                let address = if m.address.contains(':') && !m.address.starts_with('[') {
                    format!("[{}]:{}", m.address, m.port)
                } else {
                    format!("{}:{}", m.address, m.port)
                };
                let label = if m.name.is_empty() {
                    m.id.clone()
                } else {
                    m.name.clone()
                };
                Ok((
                    NativeOptions {
                        address,
                        tls: ClientTls { trust },
                        transport: NativeTransport::Auto,
                        auth: NativeAuth::OidcToken(ticket),
                        timeout: std::time::Duration::from_secs(15),
                    },
                    label,
                ))
            })();
            let _ = tx.send(CentralMsg::Ticket(r));
            c.request_repaint();
        });
        self.error = None;
        self.central.busy = Some(rx);
    }

    /// Processes the pending central mode reply.
    fn central_poll(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.central.busy else {
            return;
        };
        let msg = match rx.try_recv() {
            Ok(m) => m,
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            Err(_) => {
                self.central.busy = None;
                return;
            }
        };
        self.central.busy = None;
        let msg = match msg {
            CentralMsg::Negotiate(Ok(Some(l))) => CentralMsg::Login(Ok(l)),
            CentralMsg::Negotiate(Ok(None)) => {
                // central server without Kerberos: user and password, quietly
                self.central.other_account = true;
                return;
            }
            CentralMsg::Negotiate(Err(e)) => {
                self.central.other_account = true;
                CentralMsg::Login(Err(format!("{e} (sign in with user and password)")))
            }
            m => m,
        };
        match msg {
            CentralMsg::Login(Ok((conn, m, remote))) => {
                self.logs
                    .record("company_sign_in", &[("server", &self.central.url)]);
                self.central.conn = Some(conn);
                self.central.machines = m;
                if let Some(r) = remote {
                    let r: Vec<_> = r.iter().filter_map(catalog::Entry::from_json).collect();
                    if r.is_empty() {
                        // first time: push the local list to the central server
                        if !self.cat.list.is_empty() {
                            self.catalog_push(ctx);
                        }
                    } else {
                        catalog::replace_from_remote(&mut self.cat.list, r);
                        self.drawer.reset();
                        if let Err(e) = catalog::save(&self.cat.list) {
                            self.cat.msg = Some(format!("saved connections: {e:#}"));
                        } else {
                            self.cat.msg =
                                Some("Saved connections synced with the central server".into());
                        }
                    }
                }
            }
            CentralMsg::Ticket(Ok((no, label))) => {
                let c = ctx.clone();
                let addr = no.address.clone();
                let session = Session::spawn_native(
                    self.rt.handle(),
                    no,
                    Arc::new(move || c.request_repaint()),
                );
                self.push_tab(
                    session,
                    addr,
                    label,
                    Security::Pin,
                    String::new(),
                    None,
                    false,
                );
            }
            CentralMsg::Login(Err(e)) | CentralMsg::Ticket(Err(e)) => {
                self.logs.record("company_error", &[("reason", &e)]);
                self.error = Some(format!("central server: {e}"));
            }
            CentralMsg::Negotiate(_) => {}
        }
    }

    /// Central server mode form.
    fn central_form(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.central_poll(&ctx);
        let field = |ui: &mut egui::Ui, label: &str| {
            ui.add_space(5.0);
            ui.label(egui::RichText::new(label).strong());
        };
        let busy = self.central.busy.is_some();
        if self.central.conn.is_none() {
            field(ui, "Central server address");
            ui.add(
                egui::TextEdit::singleline(&mut self.central.url)
                    .hint_text("https://central.company.local:8443")
                    .desired_width(f32::INFINITY),
            );
            field(ui, "Central server CA (PEM, optional)");
            ui.add(
                egui::TextEdit::singleline(&mut self.central.ca)
                    .hint_text("empty = system certificates")
                    .desired_width(f32::INFINITY),
            );
            // session account (domain-joined machine or Kerberos ticket): signs in
            // without a password; Android never has one
            let account = self
                .central
                .account
                .get_or_insert_with(|| {
                    openvnc_security::negotiate::session_account().filter(|a| a.in_domain)
                })
                .clone();
            if let Some(a) = account.as_ref().filter(|_| !self.central.other_account) {
                ui.add_space(8.0);
                ui.label(format!("Signed in as {}", a.display));
                ui.add_space(8.0);
                let ok = !busy && !self.central.url.trim().is_empty();
                let btn = theme::primary("Sign in", ui.available_width());
                if ui
                    .vertical_centered_justified(|ui| ui.add_enabled(ok, btn))
                    .inner
                    .on_hover_text("Signs in with the session account (Kerberos), without asking for a password.")
                    .clicked()
                {
                    self.central_login_negotiate(&ctx);
                }
                if ui.link("Use another account").clicked() {
                    self.central.other_account = true;
                }
                self.central_status(ui, busy);
                self.profile_form(ui);
                return;
            }
            field(ui, "User");
            ui.add(egui::TextEdit::singleline(&mut self.central.user).desired_width(f32::INFINITY));
            field(ui, "Password");
            let p = ui.add(
                egui::TextEdit::singleline(&mut self.central.password)
                    .password(true)
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(12.0);
            let ok = !busy
                && !self.central.url.trim().is_empty()
                && !self.central.user.trim().is_empty()
                && !self.central.password.is_empty();
            let enter = p.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let btn = theme::primary("Sign in", ui.available_width());
            let clicked = ui
                .vertical_centered_justified(|ui| ui.add_enabled(ok, btn))
                .inner
                .clicked();
            if (clicked || enter) && ok {
                self.central_login(&ctx);
            }
            if let Some(a) = &account {
                if ui
                    .link(format!("Use the session account ({})", a.display))
                    .clicked()
                {
                    self.central.other_account = false;
                }
            }
        } else {
            let who = self
                .central
                .conn
                .as_ref()
                .map(|c| c.1.display.clone().unwrap_or_else(|| c.1.user.clone()))
                .unwrap_or_default();
            ui.horizontal(|ui| {
                ui.label(format!("Signed in as {who}"));
                if ui.button("Sign out").clicked() {
                    self.central.conn = None;
                    self.central.machines.clear();
                }
            });
            let mut pick = None;
            // the machine of the connection sheet comes first, one tap away
            if !self.central.target.is_empty() {
                let wanted = self
                    .central
                    .machines
                    .iter()
                    .find(|m| m.id == self.central.target);
                let name = match self.central.target_name.as_str() {
                    "" => &self.central.target,
                    n => n,
                };
                ui.add_space(8.0);
                if let Some(m) = wanted {
                    let b = theme::primary(format!("Connect to {name}"), ui.available_width());
                    if ui.add_enabled(!busy, b).clicked() {
                        pick = Some(m.clone());
                    }
                } else {
                    ui.label(format!("{name} is not in your allowed machines"));
                }
            }
            field(ui, "Allowed machines");
            if self.central.machines.is_empty() {
                ui.label(egui::RichText::new("no machines allowed").weak());
            }
            for m in &self.central.machines {
                let name = if m.name.is_empty() { &m.id } else { &m.name };
                let t = format!(
                    "{name}  ({}:{})  [{}]",
                    m.address,
                    m.port,
                    m.perms.join(",")
                );
                let b = egui::Button::new(t).min_size(egui::vec2(ui.available_width(), 32.0));
                if ui.add_enabled(!busy, b).clicked() {
                    pick = Some(m.clone());
                }
            }
            if let Some(m) = pick {
                self.central_open(&ctx, m);
            }
        }
        self.central_status(ui, busy);
        self.profile_form(ui);
    }

    /// Progress indicator and last error of the central mode.
    fn central_status(&self, ui: &mut egui::Ui, busy: bool) {
        if busy {
            ui.add_space(8.0);
            ui.spinner();
        }
        if let Some(e) = &self.error {
            ui.add_space(10.0);
            ui.colored_label(egui::Color32::RED, e);
        }
    }

    /// The form's connection as a catalog entry.
    fn form_entry(&self) -> catalog::Entry {
        catalog::Entry {
            name: self.cat.name.trim().to_string(),
            host: self.host.trim().to_string(),
            port: match self.port.trim() {
                "" => self.default_port().to_string(),
                p => p.to_string(),
            },
            user: self.user.trim().to_string(),
            security: self.security.id().to_string(),
            tls: self.tls_arg.trim().to_string(),
            files_port: self.files_port.trim().to_string(),
            fast: self.fast,
            shared: self.shared,
            password: if self.cat.with_pw {
                self.password.clone()
            } else {
                String::new()
            },
        }
    }

    /// Fills the form with a saved connection.
    fn apply_entry(&mut self, e: &catalog::Entry) {
        self.cat.name = e.name.clone();
        self.host = e.host.clone();
        self.rdp = e.port.trim() == "3389";
        self.port = match e.port.trim() {
            "" | "5900" | "3389" => String::new(),
            p => p.to_string(),
        };
        self.user = e.user.clone();
        self.security = Security::from_id(&e.security);
        self.tls_arg = e.tls.clone();
        self.files_port = e.files_port.clone();
        self.fast = e.fast;
        self.shared = e.shared;
        self.password = e.password.clone();
        self.cat.with_pw = !e.password.is_empty();
        self.plain_ok = false;
        self.error = None;
    }

    /// Saves the local list and, with a central server session, uploads it there.
    fn catalog_changed(&mut self, ctx: &egui::Context) {
        if let Err(e) = catalog::save(&self.cat.list) {
            self.cat.msg = Some(format!("could not save the connections: {e:#}"));
        }
        self.catalog_push(ctx);
    }

    /// Sends the list (without passwords) to the central server, if there is a session.
    fn catalog_push(&mut self, ctx: &egui::Context) {
        let Some(conn) = self.central.conn.clone() else {
            return;
        };
        let list: Vec<serde_json::Value> = self
            .cat
            .list
            .iter()
            .map(catalog::Entry::to_public)
            .collect();
        let (tx, rx) = std::sync::mpsc::channel();
        let c = ctx.clone();
        std::thread::spawn(move || {
            let r = conn
                .0
                .catalog_put(&conn.1, &list)
                .map_err(|e| e.to_string());
            let _ = tx.send(r);
            c.request_repaint();
        });
        self.cat.sync = Some(rx);
    }

    fn catalog_poll(&mut self) {
        let Some(rx) = &self.cat.sync else {
            return;
        };
        match rx.try_recv() {
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Ok(Err(e)) => {
                self.cat.sync = None;
                self.cat.msg = Some(format!("sync with the central server: {e}"));
            }
            _ => self.cat.sync = None,
        }
    }

    /// Stores the form's connection, replacing the one being edited.
    fn save_connection(&mut self, ctx: &egui::Context) {
        let e = self.form_entry();
        let key = e.key();
        let target = self.cat.editing.clone().unwrap_or_else(|| key.clone());
        let at = self.cat.list.iter().position(|x| x.key() == target);
        let mut others = self.cat.list.iter().enumerate();
        if others.any(|(i, x)| Some(i) != at && x.key() == key) {
            self.cat.msg = Some("Another saved connection already has this name".into());
            return;
        }
        let what = e.label();
        match at {
            Some(i) => self.cat.list[i] = e,
            None if self.cat.list.len() < catalog::MAX => self.cat.list.push(e),
            None => {
                self.cat.msg = Some(format!("limit of {} saved connections", catalog::MAX));
                return;
            }
        }
        self.cat.editing = None;
        self.drawer.reset();
        self.cat.msg = Some(format!("Connection \"{what}\" saved"));
        self.catalog_changed(ctx);
    }

    /// Saves the form's connection (collapsed until needed).
    fn save_section(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let editing = self.cat.editing.is_some();
        let title = if editing {
            "Edit saved connection"
        } else {
            "Save this connection"
        };
        ui.add_space(8.0);
        egui::CollapsingHeader::new(title)
            .id_salt("save_conn")
            .open(editing.then_some(true))
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.cat.name)
                        .hint_text("name (optional)")
                        .desired_width(f32::INFINITY),
                );
                ui.checkbox(&mut self.cat.with_pw, "Store the password on this device")
                    .on_hover_text(
                        "The password stays on this device only (encrypted on Windows and \
                         Android). The exported file and the central server never get it.",
                    );
                let ok = !self.host.trim().is_empty();
                let label = if editing { "Save changes" } else { "Save" };
                let b = egui::Button::new(label).min_size(egui::vec2(0.0, 36.0));
                if ui
                    .vertical_centered_justified(|ui| ui.add_enabled(ok, b))
                    .inner
                    .clicked()
                {
                    self.save_connection(&ctx);
                }
                if editing && ui.link("Cancel editing").clicked() {
                    self.cat.editing = None;
                    self.cat.name.clear();
                }
            });
        if let Some(m) = &self.cat.msg {
            ui.label(egui::RichText::new(m).weak());
        }
    }

    /// Exports or imports the saved connections (side menu).
    fn transfer_section(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        egui::CollapsingHeader::new("Export or import (JSON)").show(ui, |ui| {
            ui.label(egui::RichText::new("The file never contains the passwords.").weak());
            ui.add(
                egui::TextEdit::singleline(&mut self.cat.path)
                    .hint_text("path to the .json file")
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal_wrapped(|ui| {
                let has_path = !self.cat.path.trim().is_empty();
                let some = !self.cat.list.is_empty();
                if ui
                    .add_enabled(has_path && some, egui::Button::new("Export"))
                    .clicked()
                {
                    let p = self.cat.path.trim().to_string();
                    let r = std::fs::write(&p, catalog::export(&self.cat.list));
                    self.cat.msg = Some(match r {
                        Ok(()) => format!("{} connections exported to {p}", self.cat.list.len()),
                        Err(e) => format!("export ({p}): {e}"),
                    });
                }
                if ui
                    .add_enabled(has_path, egui::Button::new("Import"))
                    .clicked()
                {
                    let p = self.cat.path.trim().to_string();
                    match std::fs::read_to_string(&p) {
                        Ok(t) => self.import_text(&ctx, &t),
                        Err(e) => self.cat.msg = Some(format!("import ({p}): {e}")),
                    }
                }
                if ui
                    .add_enabled(some, egui::Button::new("Copy JSON"))
                    .clicked()
                {
                    ctx.copy_text(catalog::export(&self.cat.list));
                    self.cat.msg = Some("JSON copied (no passwords)".into());
                }
            });
            ui.add(
                egui::TextEdit::multiline(&mut self.cat.paste)
                    .hint_text("or paste the JSON here")
                    .desired_rows(3)
                    .desired_width(f32::INFINITY),
            );
            let pasted = !self.cat.paste.trim().is_empty();
            if ui
                .add_enabled(pasted, egui::Button::new("Import the pasted text"))
                .clicked()
            {
                let t = std::mem::take(&mut self.cat.paste);
                self.import_text(&ctx, &t);
            }
        });
    }

    fn import_text(&mut self, ctx: &egui::Context, text: &str) {
        match catalog::parse(text) {
            Ok(v) => {
                let total = v.len();
                let n = catalog::merge(&mut self.cat.list, v);
                self.drawer.reset();
                self.cat.msg = Some(format!("{n} of {total} connections imported"));
                if n > 0 {
                    self.catalog_changed(ctx);
                }
            }
            Err(e) => self.cat.msg = Some(e),
        }
    }

    fn connect_form(&mut self, ui: &mut egui::Ui) {
        let field = |ui: &mut egui::Ui, label: &str| {
            ui.add_space(5.0);
            ui.label(egui::RichText::new(label).strong());
        };
        fn big(t: egui::TextEdit<'_>) -> egui::TextEdit<'_> {
            t.margin(egui::vec2(8.0, 6.0)).font(egui::TextStyle::Body)
        }
        theme::header(ui, if self.mobile { 64.0 } else { 72.0 }, 30.0);
        ui.add_space(10.0);
        let labels = ["Direct connection", "Company sign-in"];
        if theme::switch(ui, &mut self.central.on, labels) {
            self.error = None;
        }
        ui.add_space(8.0);
        if self.central.on {
            self.central_form(ui);
            return;
        }
        field(ui, "Computer address");
        let r = ui
            .horizontal(|ui| {
                let pw = if cfg!(feature = "rdp") { 130.0 } else { 0.0 };
                let r = ui.add(big(egui::TextEdit::singleline(&mut self.host)
                    .hint_text("ID (123 456 789), IP or name")
                    .desired_width(ui.available_width() - pw - 10.0)));
                if cfg!(feature = "rdp") {
                    let before = self.rdp;
                    egui::ComboBox::from_id_salt("protocol")
                        .width(pw - 16.0)
                        .selected_text(if self.rdp { "RDP" } else { "OpenVNC" })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.rdp, false, "OpenVNC (5900)")
                                .on_hover_text("OpenVNC host or any VNC server.");
                            ui.selectable_value(&mut self.rdp, true, "RDP (3389)")
                                .on_hover_text("Windows Remote Desktop.");
                        })
                        .response
                        .on_hover_text("Protocol");
                    if before != self.rdp {
                        self.error = None;
                    }
                }
                r
            })
            .inner;
        self.find_ui(ui);
        if cfg!(feature = "rdp") && self.wants_rdp() {
            field(ui, "Windows user");
            ui.add(big(egui::TextEdit::singleline(&mut self.rdp_user)
                .hint_text("user or DOMAIN\\user")
                .desired_width(f32::INFINITY)));
        }
        field(
            ui,
            if self.wants_rdp() || self.user.is_empty() {
                "Password"
            } else {
                "Device token"
            },
        );
        let p = ui.add(big(egui::TextEdit::singleline(&mut self.password)
            .password(true)
            .hint_text("remote access password")
            .desired_width(f32::INFINITY)));
        ui.add_space(10.0);
        egui::CollapsingHeader::new("Advanced options").show(ui, |ui| {
            field(ui, "Port");
            let hint = format!("{} (default)", self.default_port());
            ui.add(big(egui::TextEdit::singleline(&mut self.port)
                .hint_text(hint)
                .desired_width(f32::INFINITY)))
                .on_hover_text("Only change it if the server listens on another port.");
            field(ui, "Security");
            egui::ComboBox::from_id_salt("sec")
                .width(ui.available_width())
                .selected_text(self.security.label())
                .show_ui(ui, |ui| {
                    for m in [
                        Security::Tofu,
                        Security::WebPki,
                        Security::Pin,
                        Security::Ca,
                        Security::None,
                    ] {
                        ui.selectable_value(&mut self.security, m, m.label());
                    }
                });
            match self.security {
                Security::Pin => {
                    field(ui, "SHA-256 fingerprint");
                    ui.add(big(egui::TextEdit::singleline(&mut self.tls_arg)
                        .hint_text("AB:CD:...")
                        .desired_width(f32::INFINITY)));
                }
                Security::Ca => {
                    field(ui, "CA (PEM)");
                    ui.add(big(egui::TextEdit::singleline(&mut self.tls_arg)
                        .hint_text("file path")
                        .desired_width(f32::INFINITY)));
                }
                _ => {}
            }
            if self.security != Security::None {
                ui.add_space(6.0);
                ui.checkbox(&mut self.sso, "Sign in with your company account (SSO)")
                    .on_hover_text(
                        "OIDC login in the browser (Entra ID, Okta, Keycloak...). Uses the \
                         native protocol on the files port; the password is not used.",
                    );
                if self.sso {
                    field(ui, "SSO provider CA (optional)");
                    ui.add(big(egui::TextEdit::singleline(&mut self.sso_ca)
                        .hint_text("empty = system certificates")
                        .desired_width(f32::INFINITY)));
                }
                field(ui, "Paired device user");
                ui.add(big(egui::TextEdit::singleline(&mut self.user)
                    .hint_text("empty = sign in with the password")
                    .desired_width(f32::INFINITY)));
                field(ui, "Files port");
                ui.add(big(egui::TextEdit::singleline(&mut self.files_port)
                    .hint_text("automatic (port + 1)")
                    .desired_width(f32::INFINITY)));
            }
            ui.add_space(6.0);
            ui.checkbox(&mut self.shared, "Shared session")
                .on_hover_text("Lets other people stay connected at the same time.");
            ui.checkbox(&mut self.fast, "Ultra fast mode")
                .on_hover_text("256 colors: uglier image, but much lighter and faster (good for games and slow networks).");
        });
        let enter =
            (r.lost_focus() || p.lost_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(16.0);
        let btn = theme::primary("Connect", ui.available_width());
        let plain_pw = self.security == Security::None && !self.password.is_empty();
        if plain_pw {
            ui.checkbox(
                &mut self.plain_ok,
                "I understand the password will be sent unencrypted (no TLS)",
            );
        } else {
            self.plain_ok = false;
        }
        let ok = !self.host.trim().is_empty() && (!plain_pw || self.plain_ok);
        let clicked = ui
            .vertical_centered_justified(|ui| ui.add_enabled(ok, btn))
            .inner
            .clicked();
        if (clicked || enter) && ok {
            self.connect(ui.ctx());
        }
        // right below the button, where the user is looking
        if let Some(e) = &self.error {
            ui.add_space(8.0);
            ui.colored_label(egui::Color32::RED, e);
            if let Some(hint) = error_hint(e) {
                ui.label(hint);
            }
        }
        self.save_section(ui);
        if self.security == Security::None {
            ui.add_space(10.0);
            ui.colored_label(
                egui::Color32::from_rgb(220, 160, 0),
                "Legacy VNC connections are NOT encrypted. Use an SSH tunnel \
                 (ssh -L 5901:localhost:5901 host) on untrusted networks.",
            );
        }
    }
}

/// Explains why a session that was showing the remote screen ended.
fn ended_text(status: &str) -> String {
    let s = status.to_lowercase();
    let closed_by_server = [
        "end of file",
        "eof",
        "close_notify",
        "server closed",
        "closed (",
    ]
    .iter()
    .any(|w| s.contains(w));
    if closed_by_server {
        format!(
            "The server ended the connection. It may have been closed for inactivity.

{status}"
        )
    } else {
        format!(
            "The connection to the server was closed.

{status}"
        )
    }
}

/// What to check after a common network error.
fn error_hint(e: &str) -> Option<&'static str> {
    let e = e.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| e.contains(w));
    if has(&["no route to host", "unreachable"]) {
        Some(
            "Check that this device and the computer are on the same network or VPN, \
             and that the computer is on.",
        )
    } else if has(&["refused"]) {
        Some(
            "The computer answered, but nothing is listening on this port. Check the \
             port and that the server is running.",
        )
    } else if has(&["timed out", "timeout"]) {
        Some("No answer. Check the address and that a firewall is not blocking the port.")
    } else {
        None
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // set again this frame by the session, if any
        ctx.data_mut(|d| {
            d.insert_temp(egui::Id::new(REMOTE_FOCUS_ID), false);
            d.insert_temp(egui::Id::new(OSK_ID), false);
            d.insert_temp(egui::Id::new(FULL_SCREEN_ID), false);
        });
        self.pump(ctx);
        self.log_tick(ctx);
        self.netfs.show(ctx, self.mobile);
        // Ctrl+T: new connection; Ctrl+Tab: next tab
        let (new_tab, next_tab) = ctx.input(|i| {
            (
                i.modifiers.ctrl && i.key_pressed(egui::Key::T),
                i.modifiers.ctrl && i.key_pressed(egui::Key::Tab),
            )
        });
        if new_tab {
            self.active = None;
        }
        if next_tab && !self.tabs.is_empty() {
            self.active = Some(self.active.map_or(0, |a| (a + 1) % self.tabs.len()));
        }
        // phone connected: full screen, the tabs live in the floating menu
        if !self.tabs.is_empty() && !(self.mobile && self.active.is_some()) {
            self.tab_bar(ctx);
        }
        let title = match self.active {
            Some(i) => format!("{} - {}", APP_TITLE, self.tabs[i].label),
            None => APP_TITLE.to_string(),
        };
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
        let Some(i) = self.active else {
            self.connect_screen(ctx);
            return;
        };
        // before anything else: it also gives the mouse back when it ends
        let touch = self.mobile || self.touch_seen;
        let remote = &mut self.tabs[i];
        for c in remote.game.update(ctx, touch, &mut self.pads) {
            remote.session.send(c);
        }
        // a game is played with full colors
        if remote.game.on && remote.game.supported {
            set_fast(remote, false);
        }
        if let Some(c) = remote.sound.update() {
            remote.session.send(c);
        }
        if self.ended_notice(ctx, i) {
            return;
        }
        let (f11, touched) = ctx.input(|i| {
            (
                i.key_pressed(egui::Key::F11),
                i.events
                    .iter()
                    .any(|e| matches!(e, egui::Event::Touch { .. })),
            )
        });
        if f11 {
            self.fullscreen = !self.fullscreen;
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(self.fullscreen));
        }
        // touch screen: turn on the virtual mouse the first time it is touched
        if touched && !self.touch_seen {
            self.touch_seen = true;
            self.touchpad = true;
        }
        let remote = &mut self.tabs[i];
        // first image: window sized to the remote (limited by the screen)
        if !remote.fitted && !self.fullscreen {
            if let Some(t) = &remote.texture {
                remote.fitted = true;
                fit_window(ctx, t.size_vec2());
            }
        }

        let mut disconnect = false;
        let mobile = self.mobile;
        if mobile && remote.connected {
            ctx.data_mut(|d| d.insert_temp(egui::Id::new(FULL_SCREEN_ID), true));
        }
        let (mut switch_to, mut new_conn) = (None, false);
        let tabs_list: Vec<(String, bool)> = if mobile {
            self.tabs
                .iter()
                .map(|t| (t.label.clone(), t.connected))
                .collect()
        } else {
            Vec::new()
        };
        let remote = &mut self.tabs[i];
        if mobile {
            let mut fit = self.scale == Scale::Fit;
            let mut want_screen = false;
            let many = remote.files.as_ref().is_some_and(|f| f.screen_count() > 1);
            let mut fast = remote.fast;
            let mut game = remote.game.on;
            let mut sound_on = remote.sound.on;
            hud::show(
                ctx,
                hud::Hud {
                    disconnect: &mut disconnect,
                    fit: &mut fit,
                    touchpad: &mut self.touchpad,
                    osk: &mut self.osk,
                    keybar: &mut self.keybar,
                    fast: &mut fast,
                    game: remote.game.supported.then_some(&mut game),
                    game_off_at_host: remote.game.host_has && !remote.game.supported,
                    sound: remote.sound.available.then_some(&mut sound_on),
                    show_files: &mut remote.show_files,
                    show_explorer: &mut remote.show_explorer,
                    files: remote.files.as_ref(),
                    title: &remote.title,
                    status: &remote.status,
                    encrypted: remote.encrypted,
                    tabs: tabs_list,
                    active: i,
                    switch_to: &mut switch_to,
                    new_conn: &mut new_conn,
                    next_screen: many.then_some(&mut want_screen),
                },
            );
            set_fast(remote, fast);
            remote.game.on = game;
            remote.sound.on = sound_on;
            if want_screen {
                if let Some(f) = &remote.files {
                    f.next_screen();
                }
            }
            self.scale = if fit { Scale::Fit } else { Scale::Native };
            let osk = self.osk;
            ctx.data_mut(|d| d.insert_temp(egui::Id::new(OSK_ID), osk));
        }
        // server notice (e.g. Ctrl+Alt+Del refused): stays until closed
        if let Some(f) = &remote.files {
            if let Some(text) = f.notice() {
                let mut close = false;
                egui::Window::new("Server notice")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_TOP, [0.0, 48.0])
                    .show(ctx, |ui| {
                        ui.label(text);
                        close = ui.button("OK").clicked();
                    });
                if close {
                    f.clear_notice();
                }
            }
        }
        // extra key bar: turned on in the menu or along with the keyboard
        if self.keybar || (self.osk && self.touch_seen) {
            for k in keybar::show(ctx, &mut remote.latch) {
                remote.session.send(Command::Key(k));
            }
        }
        egui::TopBottomPanel::top("bar").show_animated(ctx, !mobile, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(theme::danger("Disconnect"))
                    .on_hover_text("Ends this connection and closes the tab")
                    .clicked()
                {
                    disconnect = true;
                }
                ui.separator();
                ui.selectable_value(&mut self.scale, Scale::Fit, "Fit")
                    .on_hover_text("Scales the remote screen to the window");
                ui.selectable_value(&mut self.scale, Scale::Native, "1:1")
                    .on_hover_text("One remote pixel per screen pixel");
                if let Some(t) = &remote.texture {
                    if ui
                        .button("Window")
                        .on_hover_text("Fits the window to the remote resolution, without exceeding the screen")
                        .clicked()
                    {
                        fit_window(ui.ctx(), t.size_vec2());
                    }
                }
                if ui
                    .toggle_value(&mut self.fullscreen, "Full screen")
                    .on_hover_text("F11")
                    .changed()
                {
                    ui.ctx()
                        .send_viewport_cmd(egui::ViewportCommand::Fullscreen(self.fullscreen));
                }
                ui.separator();
                ui.toggle_value(&mut self.touchpad, "Touchpad").on_hover_text(
                    "Virtual mouse: drag to move, tap to click, long press = right button, two fingers = scroll",
                );
                if self.touch_seen {
                    ui.toggle_value(&mut self.osk, "Keyboard")
                        .on_hover_text("Opens the phone keyboard to type on the remote computer");
                }
                ui.toggle_value(&mut self.keybar, "Keys")
                    .on_hover_text("Bar with Ctrl, Alt, Win, Tab, Esc, arrows and F1 to F12");
                ui.separator();
                let mut fast = remote.fast;
                ui.toggle_value(&mut fast, "Ultra fast")
                    .on_hover_text("256 colors: uglier image, but much lighter and faster (games, slow networks)");
                set_fast(remote, fast);
                if remote.sound.available {
                    let r = ui
                        .toggle_value(&mut remote.sound.on, "Sound")
                        .on_hover_text("Plays what the remote computer is playing");
                    if let Some(problem) = &remote.sound.problem {
                        r.on_hover_text(problem);
                    }
                } else {
                    ui.add_enabled(false, egui::Button::new("Sound")).on_disabled_hover_text(
                        "This computer's sound is not shared. Turn it on there: OpenVNC Config, \"Share this computer's sound\".",
                    );
                }
                if remote.game.supported {
                    ui.toggle_value(&mut remote.game.on, "Game mode (beta)").on_hover_text(
                        "The mouse is captured and moves as in a local game; keys stay held. Ctrl+Alt+G gives the mouse back. Some online games forbid simulated input and may ban the account.",
                    );
                } else if remote.game.host_has {
                    ui.add_enabled(false, egui::Button::new("Game mode (beta)"))
                        .on_disabled_hover_text("Game mode is off on that computer. Turn it on there: OpenVNC Config, \"Game mode (beta)\" in the side menu.");
                }
                let osk = self.osk;
                ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new(OSK_ID), osk));
                ui.toggle_value(&mut self.recv_clipboard, "Receive clipboard")
                    .on_hover_text(
                        "Copies text copied on the remote machine to this computer (only while the window has focus)",
                    );
                ui.separator();
                if remote.files.is_some() {
                    ui.toggle_value(&mut remote.show_files, "Files");
                    ui.toggle_value(&mut remote.show_explorer, "Explorer");
                    if let Some(link) = remote.files.as_ref().filter(|f| f.screen_count() > 1) {
                        if ui.button("Switch monitor").clicked() {
                            link.next_screen();
                        }
                    }
                    if let Some(link) = &remote.files {
                        explorer::lock_toggle(ui, link, false);
                    }
                    ui.separator();
                }
                ui.label(egui::RichText::new(&remote.title).strong());
                if !remote.connected {
                    theme::pill(ui, &remote.status, theme::AMBER);
                } else {
                    ui.label(egui::RichText::new(&remote.status).weak());
                    if remote.encrypted {
                        theme::pill(ui, "Encrypted", theme::GREEN)
                            .on_hover_text("The connection is protected with TLS");
                    } else {
                        theme::pill(ui, "Not encrypted", theme::AMBER).on_hover_text(
                            "Anyone on the network can see this session. Use a TLS security option.",
                        );
                    }
                }
                if remote.legacy_auth {
                    theme::pill(ui, "Weak VNC password (DES)", theme::AMBER);
                }
            });
        });
        if let Some(link) = &remote.files {
            let dropped: Vec<_> = ctx.input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .filter_map(|f| f.path.clone())
                    .collect()
            });
            // drops on the explorer window are handled by the explorer
            let claimed = explorer::claims_drop(ctx, &remote.explorer, remote.show_explorer)
                || self.netfs.claims_drop(ctx);
            if !dropped.is_empty() && !claimed {
                remote.show_files = true;
                for p in dropped {
                    link.offer(p);
                }
            }
            if remote.show_files {
                files_panel(ctx, link, &mut remote.send_path);
            }
            explorer::show(
                ctx,
                self.rt.handle(),
                link,
                &mut remote.explorer,
                &mut remote.show_explorer,
                mobile,
            );
        }
        remote.game.offer(ctx);
        advisory_notice(ctx, &mut remote.advisories);
        if remote.advisories.is_empty() {
            files_off_notice(ctx, &mut remote.files_off);
        }
        let scale = self.scale;
        let playing = remote.game.on && remote.game.supported;
        // the game controls replace the virtual mouse
        let touchpad = self.touchpad && !playing;
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(egui::Color32::BLACK))
            .show(ctx, |ui| {
                let Some(tex) = remote.texture.clone() else {
                    ui.vertical_centered(|ui| {
                        ui.add_space((ui.available_height() / 2.0 - 60.0).max(0.0));
                        let white = egui::Color32::from_gray(230);
                        if !remote.connected {
                            ui.add(egui::Spinner::new().size(32.0).color(white));
                            ui.add_space(10.0);
                        }
                        ui.label(
                            egui::RichText::new(&remote.title)
                                .size(18.0)
                                .strong()
                                .color(white),
                        );
                        ui.label(
                            egui::RichText::new(&remote.status)
                                .color(egui::Color32::from_gray(170)),
                        );
                        ui.add_space(14.0);
                        if ui.add(theme::danger("Cancel")).clicked() {
                            disconnect = true;
                        }
                    });
                    return;
                };
                let size = tex.size_vec2();
                let draw = |ui: &mut egui::Ui, remote: &mut Remote| {
                    let avail = ui.available_size();
                    let k = match scale {
                        Scale::Fit => fit_scale(avail, size),
                        Scale::Native => 1.0,
                    };
                    let (rect, resp) = match scale {
                        // fitted image, which can be zoomed and moved
                        Scale::Fit => {
                            let (area, resp) =
                                ui.allocate_exact_size(avail, egui::Sense::click_and_drag());
                            ui.set_clip_rect(area.intersect(ui.clip_rect()));
                            let cursor = touchpad.then_some((remote.last_pos, size));
                            (remote.view.place(ui, area, size * k, cursor), resp)
                        }
                        Scale::Native => {
                            ui.allocate_exact_size(size * k, egui::Sense::click_and_drag())
                        }
                    };
                    ui.painter().image(
                        tex.id(),
                        rect,
                        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        egui::Color32::WHITE,
                    );
                    if remote.connected && !playing {
                        if touchpad {
                            touchpad_input(ui, remote, rect, size, &resp);
                        }
                        handle_input(ui, remote, rect, size, &resp, touchpad);
                    }
                    if touchpad {
                        draw_virtual_cursor(ui, remote, rect, size);
                    }
                    // remote cursor (Cursor pseudo-encoding) drawn locally
                    let hover = resp.hover_pos().filter(|_| !touchpad);
                    if let (Some((cur, hot)), Some(pos)) = (&remote.cursor, hover) {
                        let k = rect.width() / size.x;
                        let min = pos - *hot * k;
                        ui.painter().image(
                            cur.id(),
                            egui::Rect::from_min_size(min, cur.size_vec2() * k),
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            egui::Color32::WHITE,
                        );
                        if cur.size_vec2().x > 0.0 {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::None);
                        }
                    }
                };
                match scale {
                    Scale::Fit => draw(ui, remote),
                    Scale::Native => {
                        egui::ScrollArea::both().show(ui, |ui| draw(ui, remote));
                    }
                }
            });
        if disconnect {
            self.close_tab(i);
        } else if new_conn {
            self.active = None;
        } else if let Some(j) = switch_to {
            self.active = Some(j);
        }
    }
}

/// Warns about an outdated, risky protocol in use, until dismissed.
fn advisory_notice(ctx: &egui::Context, list: &mut Vec<openvnc_client::advisory::Advisory>) {
    if list.is_empty() {
        return;
    }
    let mut close = false;
    egui::Window::new("Security warning")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_max_width(360.0);
            ui.label("This connection uses an outdated protocol with a security risk.");
            for a in list.iter() {
                ui.label(egui::RichText::new(format!("{}: {}", a.id, a.title)).strong());
                ui.hyperlink_to("Why it is unsafe and what to do", a.url);
            }
            close = ui.button("I understand").clicked();
        });
    if close {
        list.clear();
    }
}

/// File transfer off because the session has no password and no TLS.
fn files_off_notice(ctx: &egui::Context, show: &mut bool) {
    if !*show {
        return;
    }
    egui::Window::new("File transfer is off")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_max_width(360.0);
            ui.label(
                "This connection has no password and no encryption (TLS), so file \
                 transfer is not available. Connect with TLS to use it.",
            );
            if ui.button("OK").clicked() {
                *show = false;
            }
        });
}

/// TLS for the files connection. With TOFU, pins the certificate already accepted
/// for the RFB address (same server, different port).
fn files_tls(mode: Security, arg: &str, rfb_addr: &str) -> anyhow::Result<ClientTls> {
    if mode == Security::Tofu {
        let store = KnownHosts::new(
            KnownHosts::default_path()
                .ok_or_else(|| anyhow::anyhow!("no directory for known_hosts"))?,
        );
        let fp = store
            .get(rfb_addr)?
            .ok_or_else(|| anyhow::anyhow!("host not confirmed yet"))?;
        return Ok(ClientTls {
            trust: Trust::Pinned(fp),
        });
    }
    build_tls(mode, arg, false)?.ok_or_else(|| anyhow::anyhow!("files require TLS"))
}

fn files_panel(ctx: &egui::Context, link: &transfer::FileLink, send_path: &mut String) {
    let Ok(s) = link.shared.lock() else {
        return;
    };
    egui::SidePanel::right("files")
        .resizable(true)
        .default_width(300.0)
        .show(ctx, |ui| {
            ui.heading("Files");
            ui.label(egui::RichText::new(&s.status).small().weak());
            ui.separator();
            ui.add_enabled_ui(s.connected, |ui| {
                ui.label("Upload to the server (or drag files onto the window):");
                ui.horizontal(|ui| {
                    let r = ui.add(
                        egui::TextEdit::singleline(send_path)
                            .hint_text("file path")
                            .desired_width(ui.available_width() - 60.0),
                    );
                    let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if (ui.button("Upload").clicked() || enter) && !send_path.trim().is_empty() {
                        let p = send_path.trim().trim_matches('"').to_string();
                        link.offer(std::path::PathBuf::from(p));
                        send_path.clear();
                    }
                });
            });
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("Received in {}", link.download_dir.display()))
                        .small(),
                );
                if ui.small_button("Open folder").clicked() {
                    let _ = std::fs::create_dir_all(&link.download_dir);
                    open_path(&link.download_dir);
                }
            });
            for (id, name, size) in &s.offers {
                ui.separator();
                ui.label(format!(
                    "The server wants to send {name} ({})",
                    transfer::human(*size)
                ));
                ui.horizontal(|ui| {
                    if ui.button("Accept").clicked() {
                        link.accept(*id);
                    }
                    if ui.button("Decline").clicked() {
                        link.reject(*id);
                    }
                });
            }
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| {
                if s.items.is_empty() {
                    ui.label(egui::RichText::new("No transfers yet.").weak());
                }
                for i in s.items.iter().rev() {
                    let arrow = match i.dir {
                        transfer::Dir::Up => "upload",
                        transfer::Dir::Down => "download",
                    };
                    ui.label(egui::RichText::new(&i.name).strong());
                    let frac = if i.size == 0 {
                        if i.finished {
                            1.0
                        } else {
                            0.0
                        }
                    } else {
                        i.done as f32 / i.size as f32
                    };
                    ui.add(egui::ProgressBar::new(frac).text(format!(
                        "{arrow}: {} of {}",
                        transfer::human(i.done),
                        transfer::human(i.size)
                    )));
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(&i.state).small());
                        if let Some(p) = &i.path {
                            if ui.small_button("Open").clicked() {
                                open_path(p);
                            }
                        }
                    });
                    ui.add_space(4.0);
                }
            });
        });
}

/// Opens a file or folder in the system file manager.
fn open_path(p: &std::path::Path) {
    #[cfg(windows)]
    let r = std::process::Command::new("explorer").arg(p).spawn();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(p).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(p).spawn();
    if let Err(e) = r {
        tracing::warn!("open {}: {e}", p.display());
    }
}

fn sync_texture(ctx: &egui::Context, remote: &mut Remote) {
    let mut guard = remote.session.frame().lock().expect("mutex");
    let f = &mut *guard;
    let Some(fb) = f.fb.as_ref() else { return };
    let opts = egui::TextureOptions::LINEAR;
    let (w, h) = (usize::from(fb.width()), usize::from(fb.height()));
    if remote.texture.is_none() || remote.generation != f.generation {
        let img = egui::ColorImage::from_rgba_unmultiplied([w, h], fb.data());
        remote.texture = Some(ctx.load_texture("remote", img, opts));
        remote.generation = f.generation;
        f.damage.clear();
        return;
    }
    let damage = std::mem::take(&mut f.damage);
    let tex = remote.texture.as_mut().expect("texture");
    for r in damage {
        let r = r.clip_to(fb.width(), fb.height());
        if r.is_empty() {
            continue;
        }
        // partial update: only the changed region is uploaded to the GPU
        let mut px = Vec::with_capacity(r.area() as usize * 4);
        for y in r.y..r.y + r.height {
            let o = usize::from(y) * fb.stride() + usize::from(r.x) * 4;
            px.extend_from_slice(&fb.data()[o..o + usize::from(r.width) * 4]);
        }
        let img = egui::ColorImage::from_rgba_unmultiplied(
            [usize::from(r.width), usize::from(r.height)],
            &px,
        );
        tex.set_partial([usize::from(r.x), usize::from(r.y)], img, opts);
    }
}

/// Fits the window to the remote size `size`, without exceeding 90% of the monitor.
fn fit_window(ctx: &egui::Context, size: egui::Vec2) {
    let (monitor, maximized) = ctx.input(|i| (i.viewport().monitor_size, i.viewport().maximized));
    if maximized == Some(true) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(false));
    }
    // toolbar and tabs
    let chrome = egui::vec2(0.0, 64.0);
    let want = size + chrome;
    let max = monitor.map_or(want, |m| m * 0.9);
    let k = (max.x / want.x).min(max.y / want.y).min(1.0);
    let inner = egui::vec2((size.x * k).max(480.0), (size.y * k).max(320.0)) + chrome;
    ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(inner));
}

/// Virtual mouse (touchpad mode): dragging moves the remote cursor
/// relatively, tap = left click, long press or secondary click =
/// right button, two fingers = scroll.
fn touchpad_input(
    ui: &egui::Ui,
    remote: &mut Remote,
    rect: egui::Rect,
    size: egui::Vec2,
    resp: &egui::Response,
) {
    let send = |remote: &mut Remote, buttons: u8| {
        let (x, y) = remote.last_pos;
        remote
            .session
            .send(Command::Pointer(PointerEvent { buttons, x, y }));
    };
    // movement slack (points) that still counts as a stationary tap, long
    // press time and maximum interval between taps of a double tap
    const SLOP: f32 = 14.0;
    const LONG: f64 = 0.55;
    const DOUBLE: f64 = 0.4;
    let multi = ui.input(|i| i.multi_touch());
    if let Some(m) = multi.filter(|m| m.num_touches >= 2) {
        remote.touch.multi = true;
        let pinch = (m.zoom_delta - 1.0).abs() > 0.02 || remote.view.zoomed();
        if let Some(bit) = scroll_bit(m.translation_delta.y).filter(|_| !pinch) {
            send(remote, bit);
            send(remote, 0);
        }
        return;
    }
    // Does not use resp.clicked()/dragged()/long_touched(): egui picks the target
    // using the previous frame's layout (the first tap after the keyboard
    // closed was lost) and any finger jitter above 6 px became a
    // drag, moving the cursor and breaking the double click. Here the tap is
    // decided by its origin, its duration and the distance traveled.
    let (down, delta, origin, now) = ui.input(|i| {
        (
            i.pointer.primary_down(),
            i.pointer.delta(),
            i.pointer.press_origin(),
            i.time,
        )
    });
    // the touch starts anywhere on the view (black bars included: the
    // movement is relative) and outside menus/windows on top of it
    let visible = resp.rect.union(rect).intersect(ui.clip_rect());
    let on_image = |o: egui::Pos2| {
        visible.contains(o) && ui.ctx().layer_id_at(o).is_none_or(|l| l == ui.layer_id())
    };
    if down {
        let t = &mut remote.touch;
        if t.start.is_none() {
            if !origin.is_some_and(on_image) {
                return;
            }
            *t = Touch {
                start: Some(now),
                hold: now - t.last_tap < DOUBLE,
                last_tap: t.last_tap,
                ..Touch::default()
            };
        }
        if t.multi {
            return;
        }
        let start = t.start.unwrap_or(now);
        t.moved += delta.length();
        let mut step = egui::Vec2::ZERO;
        if t.dragging {
            step = delta;
        } else if !t.long {
            t.pending += delta;
            if t.moved > SLOP {
                t.dragging = true;
                step = std::mem::take(&mut t.pending);
            }
        }
        let (hold, long_due) = (
            t.hold,
            !t.dragging && !t.long && !t.hold && now - start >= LONG,
        );
        if long_due {
            t.long = true;
        }
        let press = t.dragging && hold && !t.pressed;
        if press {
            t.pressed = true;
        }
        let pressed = t.pressed;
        if press {
            send(remote, 1);
        }
        if step != egui::Vec2::ZERO {
            // gain 1.5: crosses the screen without lifting the finger several times
            remote.last_pos = touch_move(remote.last_pos, step, size, rect.width());
            send(remote, if pressed { 1 } else { 0 });
        }
        if long_due {
            send(remote, 4);
            send(remote, 0);
        }
        // the long press fires without a new event: request another frame
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(50));
    } else if remote.touch.start.take().is_some() {
        let t = &mut remote.touch;
        let (pressed, tap) = (t.pressed, !t.dragging && !t.long && !t.multi);
        t.last_tap = if tap { now } else { 0.0 };
        if pressed {
            send(remote, 0);
        } else if tap {
            send(remote, 1);
            send(remote, 0);
        }
    }
    // real mouse with the virtual mouse on: right button
    if resp.secondary_clicked() {
        send(remote, 4);
        send(remote, 0);
    }
}

/// Shift, Ctrl, Alt, Win and AltGr (they do not release the keys latched on the bar).
fn is_modifier(ks: u32) -> bool {
    matches!(ks, 0xffe1..=0xffee | 0xfe03)
}

/// Scale that makes the remote screen `size` fit entirely in `avail`, without distortion.
fn fit_scale(avail: egui::Vec2, size: egui::Vec2) -> f32 {
    (avail.x / size.x).min(avail.y / size.y).max(0.01)
}

/// New virtual cursor position after dragging `delta` (window pixels)
/// on an image of width `shown`; gain 1.5, clamped to the remote screen.
fn touch_move(last: (u16, u16), delta: egui::Vec2, size: egui::Vec2, shown: f32) -> (u16, u16) {
    let d = delta * (1.5 * size.x / shown.max(1.0));
    let nx = (f32::from(last.0) + d.x).clamp(0.0, size.x - 1.0);
    let ny = (f32::from(last.1) + d.y).clamp(0.0, size.y - 1.0);
    (nx as u16, ny as u16)
}

/// Scroll button (RFB: 8 = up, 16 = down) for a two-finger
/// movement; ignores jitter of up to 4 px.
fn scroll_bit(dy: f32) -> Option<u8> {
    (dy.abs() > 4.0).then_some(if dy > 0.0 { 8 } else { 16 })
}

/// Arrow drawn at the remote position when the mouse is virtual.
fn draw_virtual_cursor(ui: &egui::Ui, remote: &Remote, rect: egui::Rect, size: egui::Vec2) {
    let (x, y) = remote.last_pos;
    let p = rect.min
        + egui::vec2(
            f32::from(x) / size.x * rect.width(),
            f32::from(y) / size.y * rect.height(),
        );
    let pts = vec![
        p,
        p + egui::vec2(0.0, 18.0),
        p + egui::vec2(5.0, 14.0),
        p + egui::vec2(12.0, 13.0),
    ];
    ui.painter().add(egui::Shape::convex_polygon(
        pts,
        egui::Color32::WHITE,
        egui::Stroke::new(1.5_f32, egui::Color32::BLACK),
    ));
}

fn handle_input(
    ui: &egui::Ui,
    remote: &mut Remote,
    rect: egui::Rect,
    size: egui::Vec2,
    resp: &egui::Response,
    touchpad: bool,
) {
    let osk = ui
        .ctx()
        .data(|d| d.get_temp::<bool>(egui::Id::new(OSK_ID)).unwrap_or(false));
    // With the phone keyboard on, the remote screen receives what is
    // typed even after tapping the "Keyboard" button.
    if resp.clicked() || resp.drag_started() || (osk && !resp.has_focus()) {
        resp.request_focus();
    }
    let focused = resp.has_focus();
    ui.ctx()
        .data_mut(|d| d.insert_temp(egui::Id::new(REMOTE_FOCUS_ID), focused));
    let events = ui.input(|i| i.events.clone());
    let to_remote = |p: egui::Pos2| -> (u16, u16) {
        let x = ((p.x - rect.min.x) / rect.width() * size.x).clamp(0.0, size.x - 1.0);
        let y = ((p.y - rect.min.y) / rect.height() * size.y).clamp(0.0, size.y - 1.0);
        (x as u16, y as u16)
    };
    let send_ptr = |remote: &mut Remote, buttons: u8| {
        let (x, y) = remote.last_pos;
        remote
            .session
            .send(Command::Pointer(PointerEvent { buttons, x, y }));
    };
    let hovered = resp.hovered();
    // a zoomed image goes beyond the area it is shown in
    let visible = rect.intersect(ui.clip_rect());
    // two fingers are a gesture on the image, not a remote click or drag
    if remote.view.gesture && !touchpad && remote.buttons != 0 {
        remote.buttons = 0;
        send_ptr(remote, 0);
    }
    let pointer = !touchpad && !remote.view.gesture;
    tracing::trace!(focus = resp.has_focus(), n = events.len(), "input");
    for ev in &events {
        match ev {
            egui::Event::PointerMoved(p) if visible.contains(*p) && pointer => {
                remote.last_pos = to_remote(*p);
                send_ptr(remote, remote.buttons);
            }
            egui::Event::PointerButton {
                pos,
                button,
                pressed,
                ..
            } if pointer && (visible.contains(*pos) || remote.buttons != 0) => {
                remote.last_pos = to_remote(*pos);
                let bit = match button {
                    egui::PointerButton::Primary => 1,
                    egui::PointerButton::Middle => 2,
                    egui::PointerButton::Secondary => 4,
                    _ => 0,
                };
                if *pressed {
                    remote.buttons |= bit;
                } else {
                    remote.buttons &= !bit;
                }
                send_ptr(remote, remote.buttons);
            }
            egui::Event::MouseWheel { delta, .. } if hovered && delta.y != 0.0 => {
                let bit = if delta.y > 0.0 { 8 } else { 16 };
                send_ptr(remote, remote.buttons | bit);
                send_ptr(remote, remote.buttons);
            }
            _ => {}
        }
    }
    if resp.has_focus() {
        // keeps Tab/arrows from moving the egui focus
        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                resp.id,
                egui::EventFilter {
                    tab: true,
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    escape: true,
                },
            )
        });
        let mods = ui.input(|i| i.modifiers);
        let keys = remote.keys.translate(&events, mods);
        if !keys.is_empty() {
            tracing::debug!(n = keys.len(), "keys sent");
        }
        let typed = keys.iter().any(|k| k.down && !is_modifier(k.keysym));
        for k in keys {
            remote.session.send(Command::Key(k));
        }
        // Ctrl/Alt/Win latched on the bar apply only to the next key
        if typed {
            for k in keybar::release(&mut remote.latch) {
                remote.session.send(Command::Key(k));
            }
        }
    } else {
        for k in remote.keys.release_all() {
            remote.session.send(Command::Key(k));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnect_reasons_are_readable() {
        assert_eq!(
            disconnect_reason(
                "protocol error: server refused: Nobody is signed in. Use the password.",
                false,
                false
            ),
            "Nobody is signed in. Use the password."
        );
        let eof = "peer closed connection without sending TLS close_notify: https://x";
        assert!(disconnect_reason(eof, false, false).contains("did not approve"));
        assert_eq!(
            disconnect_reason(eof, true, true),
            "The remote computer closed the connection."
        );
        assert!(!disconnect_reason(eof, true, true).contains("http"));
    }

    #[test]
    fn changed_certificate_dialog_fits_small_screens() {
        for size in [[320.0, 568.0], [360.0, 780.0], [780.0, 360.0]] {
            for replaceable in [true, false] {
                let ctx = egui::Context::default();
                ui_style(&ctx);
                let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, size.into());
                let mut c = ChangedCert {
                    old: vec!["aa"; 32].join(":"),
                    new: vec!["bb"; 32].join(":"),
                    label: "a-computer-with-a-really-long-name.example.com".into(),
                    replaceable,
                    ..Default::default()
                };
                for _ in 0..4 {
                    let input = egui::RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    };
                    let _ = ctx.run(input, |ctx| {
                        assert_eq!(changed_dialog(ctx, &mut c), ChangedChoice::None);
                    });
                }
                let r = ctx
                    .memory(|m| m.area_rect(egui::Id::new("certificate_changed")))
                    .unwrap();
                assert!(screen.contains_rect(r), "{r:?} outside {screen:?}");
            }
        }
    }

    #[test]
    fn detects_trust_failures() {
        let r = "tls: unknown host h:5900 (fingerprint AA:BB); verify and accept explicitly";
        assert!(matches!(trust_issue(r), Some(TrustIssue::Unknown(f)) if f == "AA:BB"));
        let r = "tls: unexpected error: CERTIFICATE CHANGED: expected aa:01, got bb:02";
        assert!(matches!(trust_issue(r), Some(TrustIssue::Changed(c))
            if c.old == "aa:01" && c.new == "bb:02" && !c.replaceable));
        // a server cannot open this dialog with its own text
        assert!(trust_issue(&format!("server refused: {r}")).is_none());
        assert!(trust_issue("connection refused").is_none());
    }

    #[test]
    fn fit_fits_window_without_distortion() {
        let screen = egui::vec2(1920.0, 1080.0);
        // phone in portrait: limited by width
        let k = fit_scale(egui::vec2(390.0, 800.0), screen);
        assert!((k - 390.0 / 1920.0).abs() < 1e-6);
        assert!(screen.y * k <= 800.0);
        // window larger than the remote screen: scales up
        assert!((fit_scale(egui::vec2(3840.0, 2160.0), screen) - 2.0).abs() < 1e-6);
        // minimized window does not zero the scale
        assert!(fit_scale(egui::vec2(0.0, 0.0), screen) > 0.0);
    }

    #[test]
    fn virtual_mouse_moves_relative_and_stays_on_screen() {
        let screen = egui::vec2(1920.0, 1080.0);
        // image shown at 390 px: 10 px of finger = 10 * 1.5 * 1920/390
        let p = touch_move((100, 100), egui::vec2(10.0, 0.0), screen, 390.0);
        assert_eq!(p, (100 + (10.0 * 1.5 * 1920.0 / 390.0) as u16, 100));
        assert_eq!(
            touch_move((5, 5), egui::vec2(-500.0, -500.0), screen, 390.0),
            (0, 0)
        );
        assert_eq!(
            touch_move((1900, 1000), egui::vec2(900.0, 900.0), screen, 390.0),
            (1919, 1079)
        );
        assert!(touch_move((7, 7), egui::vec2(1.0, 1.0), screen, 0.0).0 > 7);
    }

    #[test]
    fn two_fingers_scroll_and_ignore_jitter() {
        assert_eq!(scroll_bit(3.0), None);
        assert_eq!(scroll_bit(-4.0), None);
        assert_eq!(scroll_bit(12.0), Some(8));
        assert_eq!(scroll_bit(-12.0), Some(16));
    }
}
