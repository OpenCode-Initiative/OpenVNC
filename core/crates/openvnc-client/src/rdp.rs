//! RDP sessions (IronRDP), driven through the same [`crate::Session`] API,
//! events and shared frame as the RFB and native sessions (ADR 0002).
//!
//! The server certificate goes through the project's trust policy
//! ([`ClientTls`]: pin, TOFU with `known_hosts`, or WebPKI). It is never
//! accepted blindly. NLA (CredSSP) is on; the password is never logged.

use std::net::SocketAddr;
use std::time::Duration;

use ironrdp_connector::{self as connector, ClientConnector, Credentials, DesktopSize, ServerName};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType};
use ironrdp_pdu::input::fast_path::FastPathInputEvent;
use ironrdp_pdu::rdp::capability_sets::{MajorPlatformType, RailSupportLevel};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{FramedWrite as _, TokioFramed};
use openvnc_core::{Error, Rect, Result};
use openvnc_framebuffer::{Framebuffer, DEFAULT_MAX_BYTES};
use openvnc_rfb::ProtocolVersion;
use openvnc_transport::tls::{host_of, server_name_of, ClientTls};
use tokio::sync::mpsc as tmpsc;

use crate::{Command, Ctx, SessionEvent};

/// Default RDP port.
pub const DEFAULT_PORT: u16 = 3389;

/// RDP connection options.
#[derive(Clone)]
pub struct RdpOptions {
    /// `host:port` (the port defaults to [`DEFAULT_PORT`] when missing).
    pub address: String,
    /// User name.
    pub username: String,
    /// Password (never logged).
    pub password: String,
    /// Windows domain, if any.
    pub domain: Option<String>,
    /// Trust policy for the server certificate.
    pub tls: ClientTls,
    /// Desktop size requested from the server.
    pub width: u16,
    /// Desktop size requested from the server.
    pub height: u16,
    /// Timeout of the TCP connection and of the whole handshake.
    pub timeout: Duration,
}

impl std::fmt::Debug for RdpOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpOptions")
            .field("address", &self.address)
            .field("username", &self.username)
            .field("password", &"***")
            .field("domain", &self.domain)
            .field("tls", &self.tls)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl RdpOptions {
    /// Options with a 1280x800 desktop and a 30 s timeout.
    pub fn new(
        address: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
        tls: ClientTls,
    ) -> Self {
        RdpOptions {
            address: address.into(),
            username: username.into(),
            password: password.into(),
            domain: None,
            tls,
            width: 1280,
            height: 800,
            timeout: Duration::from_secs(30),
        }
    }

    /// `host:port`, adding [`DEFAULT_PORT`] when the port is missing.
    pub fn address_with_port(&self) -> String {
        with_default_port(&self.address)
    }
}

fn with_default_port(addr: &str) -> String {
    let has_port = if let Some(rest) = addr.strip_prefix('[') {
        rest.contains("]:")
    } else {
        // a bare IPv6 address has more than one ':'
        addr.matches(':').count() == 1
    };
    if has_port {
        addr.to_string()
    } else if addr.contains(':') && !addr.starts_with('[') {
        format!("[{addr}]:{DEFAULT_PORT}")
    } else {
        format!("{addr}:{DEFAULT_PORT}")
    }
}

fn rerr(what: &str, e: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("rdp: {what}: {e}"))
}

fn config(opts: &RdpOptions) -> connector::Config {
    connector::Config {
        credentials: Credentials::UsernamePassword {
            username: opts.username.clone(),
            password: opts.password.clone(),
        },
        domain: opts.domain.clone(),
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0,
        keyboard_functional_keys_count: 12,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize {
            width: opts.width,
            height: opts.height,
        },
        monitor_layout: None,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        bitmap: None,
        client_build: 0,
        client_name: "OpenVNC".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        connection_type: ConnectionType::NotUsed,
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        platform: platform(),
        hardware_id: None,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        enable_audio_capture: false,
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        compression_type: None,
        // the UI draws the local cursor; the server does not draw it either
        enable_server_pointer: false,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
    }
}

fn platform() -> MajorPlatformType {
    if cfg!(windows) {
        MajorPlatformType::WINDOWS
    } else if cfg!(target_os = "macos") {
        MajorPlatformType::MACINTOSH
    } else if cfg!(target_os = "android") {
        MajorPlatformType::ANDROID
    } else {
        MajorPlatformType::UNIX
    }
}

/// Public key of the server certificate, which CredSSP binds to.
fn server_public_key(cert_der: &[u8]) -> Result<Vec<u8>> {
    use x509_cert::der::Decode as _;
    let cert = x509_cert::Certificate::from_der(cert_der).map_err(|e| rerr("certificate", e))?;
    cert.tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .map(<[u8]>::to_vec)
        .ok_or_else(|| rerr("certificate", "public key is not byte aligned"))
}

/// Runs an RDP session until it ends. Emits `Connected` and frame updates;
/// the caller emits `Disconnected`.
pub(crate) async fn run_rdp(
    opts: RdpOptions,
    mut cmds: tmpsc::UnboundedReceiver<Command>,
    ctx: &Ctx,
) -> Result<()> {
    let addr = opts.address_with_port();
    let connect = tokio::time::timeout(opts.timeout, connect(&opts, &addr));
    let (result, framed) = tokio::select! {
        r = connect => r.map_err(|_| rerr("connect", "timed out"))??,
        _ = crate::wait_close(&mut cmds) => return Ok(()),
    };
    session(result, framed, cmds, ctx, host_of(&addr)).await
}

type Upgraded = TokioFramed<openvnc_transport::tls::ClientTlsStream<tokio::net::TcpStream>>;

async fn connect(opts: &RdpOptions, addr: &str) -> Result<(connector::ConnectionResult, Upgraded)> {
    let tcp = openvnc_transport::connect_tcp(addr, opts.timeout).await?;
    let client_addr: SocketAddr = tcp.local_addr().map_err(|e| rerr("socket", e))?;
    let mut framed = TokioFramed::new(tcp);
    let mut conn = ClientConnector::new(config(opts), client_addr);
    let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut conn)
        .await
        .map_err(|e| rerr("negotiation", e))?;

    // TLS upgrade through the project's trust policy (RDP servers often
    // only speak TLS 1.2, so both versions are allowed here)
    let tcp = framed.into_inner_no_leftover();
    let host = host_of(addr);
    let (cfg, observed) = opts.tls.rustls_config_with_versions(
        addr,
        &[],
        &[&rustls::version::TLS13, &rustls::version::TLS12],
    )?;
    let tls = tokio_rustls::TlsConnector::from(cfg)
        .connect(server_name_of(host)?, tcp)
        .await
        .map_err(|e| rerr("tls handshake failed", e))?;
    opts.tls.commit(addr, &observed)?;
    let cert = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| rerr("tls", "the server sent no certificate"))?;
    let public_key = server_public_key(cert)?;

    let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut conn);
    let mut framed = TokioFramed::new(tls);
    let mut network = ironrdp_tokio::reqwest::ReqwestNetworkClient::new();
    let outcome = ironrdp_tokio::connect_finalize(
        upgraded,
        conn,
        &mut framed,
        &mut network,
        ServerName::new(host),
        public_key,
        None,
    )
    .await
    .map_err(|e| rerr("login", e))?;
    let result = outcome.into_connected().map_err(|e| rerr("login", e))?;
    Ok((result, framed))
}

async fn session(
    result: connector::ConnectionResult,
    framed: Upgraded,
    mut cmds: tmpsc::UnboundedReceiver<Command>,
    ctx: &Ctx,
    host: &str,
) -> Result<()> {
    let (width, height) = (result.desktop_size.width, result.desktop_size.height);
    let mut image = DecodedImage::new(PixelFormat::RgbA32, width, height);
    let mut stage: ActiveStage = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();

    let fb = Framebuffer::new(width, height, DEFAULT_MAX_BYTES)?;
    crate::publish_full(ctx, &fb);
    ctx.emit(SessionEvent::Connected {
        width,
        height,
        name: host.to_string(),
        // placeholder, as in the native session: the UI shows the protocol
        version: ProtocolVersion::V3_8,
        encrypted: true,
        legacy_auth: false,
    });
    ctx.emit(SessionEvent::Updated);

    // a reader task keeps `read_pdu` out of `select!` (it is not cancel safe)
    let (mut reader, mut writer) = ironrdp_tokio::split_tokio_framed(framed);
    let (pdu_tx, mut pdus) = tmpsc::channel(32);
    let read_task = tokio::spawn(async move {
        loop {
            let r = reader.read_pdu().await;
            let end = r.is_err();
            if pdu_tx.send(r).await.is_err() || end {
                return;
            }
        }
    });

    let mut input = Input::default();
    let outcome = loop {
        let outputs = tokio::select! {
            p = pdus.recv() => {
                let Some(p) = p else { break Ok(()) };
                let (action, payload) = p.map_err(|e| rerr("read", e))?;
                stage
                    .process(&mut image, action, &payload, None)
                    .map_err(|e| rerr("session", e))?
            }
            c = cmds.recv() => match c {
                None | Some(Command::Close) => {
                    if let Ok(out) = stage.graceful_shutdown() {
                        for o in out {
                            if let ActiveStageOutput::ResponseFrame(f) = o {
                                let _ = writer.write_all(&f).await;
                            }
                        }
                    }
                    break Ok(());
                }
                Some(Command::Key(k)) => {
                    let ev = input.key(k.keysym, k.down);
                    stage.process_fastpath_input(&mut image, &ev).map_err(|e| rerr("input", e))?
                }
                Some(Command::Pointer(p)) => {
                    let ev = input.pointer(p.x, p.y, p.buttons);
                    stage.process_fastpath_input(&mut image, &ev).map_err(|e| rerr("input", e))?
                }
                // clipboard, audio, game mode and fast mode do not exist here yet
                Some(_) => Vec::new(),
            },
        };
        let mut damage = Vec::new();
        for o in outputs {
            match o {
                ActiveStageOutput::ResponseFrame(f) => {
                    writer.write_all(&f).await.map_err(|e| rerr("write", e))?
                }
                ActiveStageOutput::GraphicsUpdate(r) => damage.push(Rect::new(
                    r.left,
                    r.top,
                    r.right.saturating_sub(r.left).saturating_add(1),
                    r.bottom.saturating_sub(r.top).saturating_add(1),
                )),
                ActiveStageOutput::Terminate(reason) => {
                    tracing::info!(%reason, "rdp: the server ended the session");
                    return finish(read_task, Ok(()));
                }
                _ => {}
            }
        }
        if !damage.is_empty() {
            publish(ctx, &image, damage);
        }
    };
    finish(read_task, outcome)
}

fn finish(task: tokio::task::JoinHandle<()>, r: Result<()>) -> Result<()> {
    task.abort();
    r
}

/// Copies the damaged regions of the decoded image into the shared frame.
fn publish(ctx: &Ctx, image: &DecodedImage, damage: Vec<Rect>) {
    let (w, h) = (image.width(), image.height());
    let stride = usize::from(w) * 4;
    let data = image.data();
    let mut f = ctx.frame.lock().expect("mutex");
    let Some(fb) = f.fb.as_mut() else { return };
    if fb.width() != w || fb.height() != h {
        return;
    }
    let mut row: Vec<[u8; 4]> = Vec::new();
    let mut applied = Vec::with_capacity(damage.len());
    for r in damage {
        let r = r.clip_to(w, h);
        if r.is_empty() {
            continue;
        }
        for y in r.y..r.y + r.height {
            let start = usize::from(y) * stride + usize::from(r.x) * 4;
            let src = &data[start..start + usize::from(r.width) * 4];
            row.clear();
            row.extend(src.chunks_exact(4).map(|p| [p[0], p[1], p[2], 255]));
            fb.put_rgba_row(r.x, y, &row);
        }
        applied.push(r);
    }
    fb.take_damage();
    f.damage.extend(applied);
    if f.damage.len() > 256 {
        let bb = f.damage.iter().fold(Rect::default(), |a, d| a.union(d));
        f.damage = vec![bb];
    }
    drop(f);
    ctx.emit(SessionEvent::Updated);
}

/// Turns the UI's X11 keysyms and VNC button masks into RDP input.
#[derive(Default)]
struct Input {
    db: Database,
    buttons: u8,
}

impl Input {
    fn key(&mut self, keysym: u32, down: bool) -> Vec<FastPathInputEvent> {
        let op = match (keysym_to_scancode(keysym), keysym_to_char(keysym)) {
            (Some(sc), _) if down => Operation::KeyPressed(sc),
            (Some(sc), _) => Operation::KeyReleased(sc),
            (None, Some(ch)) if down => Operation::UnicodeKeyPressed(ch),
            (None, Some(ch)) => Operation::UnicodeKeyReleased(ch),
            (None, None) => return Vec::new(),
        };
        self.db.apply([op]).into_vec()
    }

    fn pointer(&mut self, x: u16, y: u16, buttons: u8) -> Vec<FastPathInputEvent> {
        let mut ops = vec![Operation::MouseMove(MousePosition { x, y })];
        let changed = self.buttons ^ buttons;
        for (bit, b) in [
            (0, MouseButton::Left),
            (1, MouseButton::Middle),
            (2, MouseButton::Right),
        ] {
            if changed & (1 << bit) != 0 {
                ops.push(if buttons & (1 << bit) != 0 {
                    Operation::MouseButtonPressed(b)
                } else {
                    Operation::MouseButtonReleased(b)
                });
            }
        }
        // the wheel comes as a press of bit 3 (up) or bit 4 (down)
        for (bit, units) in [(3, 120i16), (4, -120)] {
            if buttons & (1 << bit) != 0 && self.buttons & (1 << bit) == 0 {
                ops.push(Operation::WheelRotations(WheelRotations {
                    is_vertical: true,
                    rotation_units: units,
                }));
            }
        }
        self.buttons = buttons;
        self.db.apply(ops).into_vec()
    }
}

/// Character for keysyms with no scancode (Latin-1 and Unicode keysyms).
fn keysym_to_char(keysym: u32) -> Option<char> {
    match keysym {
        0x20..=0x7e | 0xa0..=0xff => char::from_u32(keysym),
        0x0100_0000..=0x0110_ffff => char::from_u32(keysym - 0x0100_0000),
        _ => None,
    }
}

/// US layout scancode (set 1) for keysyms that have a physical key.
fn keysym_to_scancode(keysym: u32) -> Option<Scancode> {
    let (ext, code): (bool, u8) = match keysym {
        // printable ASCII: the shifted and unshifted symbol share a key
        0x20..=0x7e => (false, ascii_scancode(keysym as u8)?),
        0xff08 => (false, 0x0e),                  // BackSpace
        0xff09 => (false, 0x0f),                  // Tab
        0xff0d => (false, 0x1c),                  // Return
        0xff1b => (false, 0x01),                  // Escape
        0xff14 => (false, 0x46),                  // Scroll_Lock
        0xff7f => (false, 0x45),                  // Num_Lock
        0xffe5 => (false, 0x3a),                  // Caps_Lock
        0xffe1 => (false, 0x2a),                  // Shift_L
        0xffe2 => (false, 0x36),                  // Shift_R
        0xffe3 => (false, 0x1d),                  // Control_L
        0xffe4 => (true, 0x1d),                   // Control_R
        0xffe9 | 0xffe7 => (false, 0x38),         // Alt_L, Meta_L
        0xffea | 0xffe8 | 0xfe03 => (true, 0x38), // Alt_R, Meta_R, AltGr
        0xffeb => (true, 0x5b),                   // Super_L
        0xffec => (true, 0x5c),                   // Super_R
        0xff67 => (true, 0x5d),                   // Menu
        0xff50 => (true, 0x47),                   // Home
        0xff51 => (true, 0x4b),                   // Left
        0xff52 => (true, 0x48),                   // Up
        0xff53 => (true, 0x4d),                   // Right
        0xff54 => (true, 0x50),                   // Down
        0xff55 => (true, 0x49),                   // Page_Up
        0xff56 => (true, 0x51),                   // Page_Down
        0xff57 => (true, 0x4f),                   // End
        0xff63 => (true, 0x52),                   // Insert
        0xffff => (true, 0x53),                   // Delete
        0xff8d => (true, 0x1c),                   // KP_Enter
        0xff61 => (true, 0x37),                   // Print
        0xff13 => (false, 0x45),                  // Pause (approximation)
        0xffbe..=0xffc7 => (false, 0x3b + (keysym - 0xffbe) as u8), // F1..F10
        0xffc8 => (false, 0x57),                  // F11
        0xffc9 => (false, 0x58),                  // F12
        _ => return None,
    };
    Some(Scancode::from_u8(ext, code))
}

fn ascii_scancode(c: u8) -> Option<u8> {
    const LETTERS: &[u8; 26] = &[
        0x1e, 0x30, 0x2e, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31, 0x18,
        0x19, 0x10, 0x13, 0x1f, 0x14, 0x16, 0x2f, 0x11, 0x2d, 0x15, 0x2c,
    ];
    Some(match c {
        b'a'..=b'z' => LETTERS[usize::from(c - b'a')],
        b'A'..=b'Z' => LETTERS[usize::from(c - b'A')],
        b'1'..=b'9' => 0x02 + (c - b'1'),
        b'0' | b')' => 0x0b,
        b'!' => 0x02,
        b'@' => 0x03,
        b'#' => 0x04,
        b'$' => 0x05,
        b'%' => 0x06,
        b'^' => 0x07,
        b'&' => 0x08,
        b'*' => 0x09,
        b'(' => 0x0a,
        b'-' | b'_' => 0x0c,
        b'=' | b'+' => 0x0d,
        b'[' | b'{' => 0x1a,
        b']' | b'}' => 0x1b,
        b';' | b':' => 0x27,
        b'\'' | b'"' => 0x28,
        b'`' | b'~' => 0x29,
        b'\\' | b'|' => 0x2b,
        b',' | b'<' => 0x33,
        b'.' | b'>' => 0x34,
        b'/' | b'?' => 0x35,
        b' ' => 0x39,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_port_is_added_only_when_missing() {
        assert_eq!(with_default_port("host"), "host:3389");
        assert_eq!(with_default_port("host:4000"), "host:4000");
        assert_eq!(with_default_port("10.0.0.1"), "10.0.0.1:3389");
        assert_eq!(with_default_port("::1"), "[::1]:3389");
        assert_eq!(with_default_port("[::1]"), "[::1]:3389");
        assert_eq!(with_default_port("[::1]:4000"), "[::1]:4000");
    }

    #[test]
    fn keysyms_map_to_us_scancodes() {
        let sc = |k| keysym_to_scancode(k).map(Scancode::as_u16);
        assert_eq!(sc(u32::from(b'a')), Some(0x1e));
        assert_eq!(sc(u32::from(b'A')), Some(0x1e));
        assert_eq!(sc(u32::from(b'!')), Some(0x02));
        assert_eq!(sc(0xff0d), Some(0x1c));
        assert_eq!(sc(0xffe4), Some(0xe01d));
        assert_eq!(sc(0xffff), Some(0xe053));
        assert_eq!(sc(0xffbe), Some(0x3b));
        assert_eq!(sc(0xffc9), Some(0x58));
        assert_eq!(sc(0xe9), None);
        assert_eq!(keysym_to_char(0xe9), Some('é'));
        assert_eq!(keysym_to_char(0x0100_20ac), Some('€'));
    }

    #[test]
    fn button_changes_become_press_and_release() {
        let mut i = Input::default();
        assert_eq!(i.pointer(10, 10, 0b001).len(), 2); // move + press
        assert_eq!(i.pointer(11, 10, 0b001).len(), 1); // move only
        assert_eq!(i.pointer(11, 10, 0b001).len(), 0); // nothing changed
        assert_eq!(i.pointer(11, 10, 0).len(), 1); // release
        assert_eq!(i.pointer(11, 10, 0b1000).len(), 1); // wheel
    }

    #[test]
    fn debug_hides_the_password() {
        let o = RdpOptions::new("h", "u", "secret", ClientTls::default());
        assert!(!format!("{o:?}").contains("secret"));
    }
}
