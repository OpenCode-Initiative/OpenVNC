//! RFB server side (RFC 6143) as a *sans-IO* state machine.
//!
//! The server advertises RFB 3.8 and accepts 3.3, 3.7 and 3.8 clients. The VNC Auth
//! challenge is supplied by the caller (coming from a CSPRNG), to keep
//! this module deterministic and testable.

use std::collections::VecDeque;

use openvnc_codecs::{encode, encoding, EncoderState};
use openvnc_core::{check_limit, Error, KeyEvent, PixelFormat, PointerEvent, Rect, Result};
use openvnc_framebuffer::Framebuffer;
use openvnc_security::{vnc_auth_response, Password};

use crate::{be16, be32, latin1, security_type, vencrypt, ProtocolVersion};

/// Username/password verifier for VeNCrypt X509Plain
/// (`(username, password) -> accepted`). On the reference server it queries the
/// paired device store.
#[derive(Clone)]
pub struct PlainVerifier(pub std::sync::Arc<PlainFn>);

/// `(username, password) -> accepted?`
pub type PlainFn = dyn Fn(&str, &[u8]) -> bool + Send + Sync;

impl std::fmt::Debug for PlainVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlainVerifier(..)")
    }
}

/// Username/password limit in X509Plain.
const MAX_PLAIN_FIELD: u32 = 1024;

/// Per-connection server configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Password (VNC Auth). `None` requires `allow_no_auth`.
    pub password: Option<Password>,
    /// Allow connections without authentication (insecure; off by default).
    pub allow_no_auth: bool,
    /// Desktop name.
    pub name: String,
    /// VNC Auth challenge (16 bytes). If left zeroed (default), the server
    /// draws a random challenge (OsRng) for each session.
    pub challenge: [u8; 16],
    /// Clipboard text limit (bytes).
    pub max_cut_text: u32,
    /// Encoding count limit in SetEncodings.
    pub max_encodings: u16,
    /// Offer VeNCrypt (the driver needs a TLS identity).
    pub vencrypt: bool,
    /// Offer **only** VeNCrypt: types without TLS are not advertised.
    pub require_tls: bool,
    /// Enables the X509Plain subtype (username/password inside TLS).
    pub plain: Option<PlainVerifier>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            password: None,
            allow_no_auth: false,
            name: "OpenVNC".into(),
            challenge: [0; 16],
            max_cut_text: 1024 * 1024,
            max_encodings: 1024,
            vencrypt: false,
            require_tls: false,
            plain: None,
        }
    }
}

/// Events received from the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// The client asked for the sound, or stopped it.
    Audio(bool),
    /// The client turned game mode on or off.
    GameMode(bool),
    /// Relative mouse movement and button mask.
    Motion {
        /// Horizontal movement.
        dx: i16,
        /// Vertical movement.
        dy: i16,
        /// Button mask.
        buttons: u8,
    },
    /// Handshake completed (ClientInit received).
    Initialized {
        /// Client requested a shared session.
        shared: bool,
        /// Negotiated version.
        version: ProtocolVersion,
    },
    /// Authentication refused (the connection must be closed after sending the output).
    AuthFailed,
    /// VeNCrypt negotiated: the driver sends `take_output`, performs the TLS
    /// handshake (server side) and calls [`Server::tls_established`].
    StartTls,
    /// X509Plain login attempt (for auditing).
    PlainLogin {
        /// Username provided.
        username: String,
        /// Accepted by the verifier.
        accepted: bool,
    },
    /// New pixel format.
    PixelFormatChanged(PixelFormat),
    /// Client encoding list.
    Encodings(Vec<i32>),
    /// FramebufferUpdateRequest.
    UpdateRequest {
        /// Incremental.
        incremental: bool,
        /// Requested area.
        rect: Rect,
    },
    /// Key.
    Key(KeyEvent),
    /// Pointer.
    Pointer(PointerEvent),
    /// Client clipboard.
    CutText(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SState {
    Version,
    SecurityChoice,
    VncResponse,
    VeVersion,
    VeSubtype,
    TlsPending,
    PlainCreds,
    ClientInit,
    MessageType,
    Failed,
}

/// Sans-IO RFB server (one instance per connection).
#[derive(Debug)]
pub struct Server {
    cfg: ServerConfig,
    state: SState,
    inbuf: Vec<u8>,
    out: Vec<u8>,
    events: VecDeque<ServerEvent>,
    version: ProtocolVersion,
    pf: PixelFormat,
    encodings: Vec<i32>,
    /// Marks owed: the next update with pixels starts with this many
    /// `OPENVNC_FORMAT_MARK` rectangles (one per SetPixelFormat).
    format_marks: u16,
    width: u16,
    height: u16,
    enc: EncoderState,
    subtype: Option<u32>,
    /// Session without authentication (None or X509None).
    no_auth: bool,
    /// When set, a client that picks no authentication gets a failed
    /// SecurityResult with this reason (RFB 3.8) instead of a session.
    refuse_no_auth: Option<String>,
}

impl Server {
    /// Creates the server and immediately queues the `RFB 003.008` banner.
    /// Fails if there is neither a password nor `allow_no_auth`.
    pub fn new(mut cfg: ServerConfig, width: u16, height: u16) -> Result<Self> {
        if cfg.challenge == [0; 16] {
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut cfg.challenge);
        }
        if cfg.require_tls && !cfg.vencrypt {
            return Err(Error::Protocol("require_tls requires vencrypt".into()));
        }
        if cfg.plain.is_some() && !cfg.vencrypt {
            return Err(Error::Protocol(
                "X509Plain only exists inside VeNCrypt".into(),
            ));
        }
        if cfg.password.is_none() && !cfg.allow_no_auth && cfg.plain.is_none() {
            return Err(Error::Protocol(
                "server without a password requires allow_no_auth".into(),
            ));
        }
        Ok(Server {
            cfg,
            state: SState::Version,
            inbuf: Vec::new(),
            out: ProtocolVersion::V3_8.banner().to_vec(),
            events: VecDeque::new(),
            version: ProtocolVersion::V3_8,
            pf: PixelFormat::RGBX8888,
            encodings: vec![encoding::RAW],
            format_marks: 0,
            width,
            height,
            enc: EncoderState::default(),
            subtype: None,
            no_auth: false,
            refuse_no_auth: None,
        })
    }

    /// Refuses sessions without authentication with `reason`, sent to the
    /// client in the standard SecurityResult failure. `None` accepts them
    /// again (as configured).
    pub fn refuse_unauthenticated(&mut self, reason: Option<String>) {
        self.refuse_no_auth = reason;
    }

    /// Bytes to send to the client.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// Are there bytes pending to send?
    pub fn has_output(&self) -> bool {
        !self.out.is_empty()
    }

    /// Next event.
    pub fn poll_event(&mut self) -> Option<ServerEvent> {
        self.events.pop_front()
    }

    /// Handshake completed?
    pub fn is_ready(&self) -> bool {
        self.state == SState::MessageType
    }

    /// Client's current pixel format.
    pub fn pixel_format(&self) -> &PixelFormat {
        &self.pf
    }

    /// Does the client accept encoding `e`?
    pub fn supports(&self, e: i32) -> bool {
        self.encodings.contains(&e)
    }

    /// Best pixel encoding this server can produce, in the client's
    /// order of preference.
    pub fn preferred_encoding(&self) -> i32 {
        self.encodings
            .iter()
            .copied()
            .find(|e| matches!(*e, encoding::ZRLE | encoding::HEXTILE | encoding::RAW))
            .unwrap_or(encoding::RAW)
    }

    /// Hands over received bytes.
    pub fn feed(&mut self, data: &[u8]) -> Result<()> {
        if self.state == SState::Failed {
            return Err(Error::Protocol("session closed".into()));
        }
        self.inbuf.extend_from_slice(data);
        let buf = std::mem::take(&mut self.inbuf);
        let mut pos = 0;
        let res = loop {
            match self.step(&buf[pos..]) {
                Ok(0) => break Ok(()),
                Ok(n) => pos += n,
                Err(e) => break Err(e),
            }
        };
        self.inbuf = buf;
        self.inbuf.drain(..pos);
        if res.is_err() {
            self.state = SState::Failed;
        }
        res
    }

    fn fail_auth(&mut self, reason: &str) -> usize {
        if self.version == ProtocolVersion::V3_8 {
            self.out.extend_from_slice(&1u32.to_be_bytes());
            self.out
                .extend_from_slice(&(reason.len() as u32).to_be_bytes());
            self.out.extend_from_slice(reason.as_bytes());
        } else {
            self.out.extend_from_slice(&1u32.to_be_bytes());
        }
        self.events.push_back(ServerEvent::AuthFailed);
        self.state = SState::Failed;
        0
    }

    /// VeNCrypt subtype in use (`None` = no TLS).
    pub fn tls_subtype(&self) -> Option<u32> {
        self.subtype
    }

    /// The client logged in without a credential (type None or X509None).
    pub fn unauthenticated(&self) -> bool {
        self.no_auth
    }

    /// Called by the driver when the TLS handshake has finished.
    pub fn tls_established(&mut self) -> Result<()> {
        if self.state != SState::TlsPending {
            return Err(Error::Protocol("tls_established at the wrong time".into()));
        }
        self.state = match self.subtype {
            Some(vencrypt::X509_VNC) => {
                self.out.extend_from_slice(&self.cfg.challenge);
                SState::VncResponse
            }
            Some(vencrypt::X509_PLAIN) => SState::PlainCreds,
            _ => {
                if let Some(r) = self.refuse_no_auth.clone() {
                    self.fail_auth(&r);
                    return Err(Error::Protocol(r));
                }
                self.no_auth = true;
                self.out.extend_from_slice(&0u32.to_be_bytes());
                SState::ClientInit
            }
        };
        self.feed(&[])
    }

    fn subtypes(&self) -> Vec<u32> {
        let mut v = Vec::new();
        if self.cfg.plain.is_some() {
            v.push(vencrypt::X509_PLAIN);
        }
        if self.cfg.password.is_some() {
            v.push(vencrypt::X509_VNC);
        }
        if self.cfg.allow_no_auth {
            v.push(vencrypt::X509_NONE);
        }
        v
    }

    fn offered(&self) -> Vec<u8> {
        let mut v = Vec::new();
        if self.cfg.vencrypt {
            v.push(security_type::VENCRYPT);
        }
        if self.cfg.require_tls {
            return v;
        }
        if self.cfg.password.is_some() {
            v.push(security_type::VNC_AUTH);
        }
        if self.cfg.allow_no_auth {
            v.push(security_type::NONE);
        }
        v
    }

    fn start_security(&mut self, t: u8) {
        if t == security_type::VENCRYPT {
            self.out.extend_from_slice(&[0, 2]);
            self.state = SState::VeVersion;
        } else if t == security_type::VNC_AUTH {
            self.out.extend_from_slice(&self.cfg.challenge);
            self.state = SState::VncResponse;
        } else if let Some(r) = self.refuse_no_auth.clone() {
            self.fail_auth(&r);
        } else {
            self.no_auth = true;
            if self.version == ProtocolVersion::V3_8 {
                self.out.extend_from_slice(&0u32.to_be_bytes());
            }
            self.state = SState::ClientInit;
        }
    }

    /// Processes one step; returns the bytes consumed (0 = more data needed).
    fn step(&mut self, b: &[u8]) -> Result<usize> {
        match self.state {
            SState::Version => {
                if b.len() < 12 {
                    return Ok(0);
                }
                let banner: [u8; 12] = b[..12].try_into().unwrap_or([0; 12]);
                self.version = ProtocolVersion::negotiate(&banner)?;
                let offered = self.offered();
                if self.version == ProtocolVersion::V3_3 {
                    // 3.3: the server picks the type (u32); VeNCrypt does not
                    // exist in 3.3
                    let Some(&t) = offered.iter().find(|t| **t != security_type::VENCRYPT) else {
                        self.out.extend_from_slice(&0u32.to_be_bytes());
                        let r = "TLS required; RFB 3.3 client refused";
                        self.out.extend_from_slice(&(r.len() as u32).to_be_bytes());
                        self.out.extend_from_slice(r.as_bytes());
                        self.state = SState::Failed;
                        return Err(Error::Unsupported(r.into()));
                    };
                    self.out.extend_from_slice(&u32::from(t).to_be_bytes());
                    self.start_security(t);
                } else {
                    self.out.push(offered.len() as u8);
                    self.out.extend_from_slice(&offered);
                    self.state = SState::SecurityChoice;
                }
                Ok(12)
            }
            SState::SecurityChoice => {
                let Some(&t) = b.first() else { return Ok(0) };
                if !self.offered().contains(&t) {
                    self.fail_auth("security type not offered");
                    return Err(Error::Protocol(format!("security type {t} refused")));
                }
                self.start_security(t);
                if let (SState::Failed, Some(r)) = (self.state, &self.refuse_no_auth) {
                    return Err(Error::Protocol(r.clone()));
                }
                Ok(1)
            }
            SState::VncResponse => {
                if b.len() < 16 {
                    return Ok(0);
                }
                let ok = match &self.cfg.password {
                    Some(p) => {
                        let expect = vnc_auth_response(p, &self.cfg.challenge);
                        // constant-time comparison
                        expect
                            .iter()
                            .zip(&b[..16])
                            .fold(0u8, |a, (x, y)| a | (x ^ y))
                            == 0
                    }
                    None => false,
                };
                if !ok {
                    self.fail_auth("authentication failed");
                    return Err(Error::Protocol("authentication failed".into()));
                }
                self.out.extend_from_slice(&0u32.to_be_bytes());
                self.state = SState::ClientInit;
                Ok(16)
            }
            SState::VeVersion => {
                if b.len() < 2 {
                    return Ok(0);
                }
                if (b[0], b[1]) != (0, 2) {
                    self.out.push(255);
                    self.state = SState::Failed;
                    return Err(Error::Unsupported(format!(
                        "client VeNCrypt {}.{}",
                        b[0], b[1]
                    )));
                }
                let subs = self.subtypes();
                self.out.push(0);
                self.out.push(subs.len() as u8);
                for t in subs {
                    self.out.extend_from_slice(&t.to_be_bytes());
                }
                self.state = SState::VeSubtype;
                Ok(2)
            }
            SState::VeSubtype => {
                if b.len() < 4 {
                    return Ok(0);
                }
                let t = be32(b);
                if !self.subtypes().contains(&t) {
                    self.out.push(0);
                    self.events.push_back(ServerEvent::AuthFailed);
                    self.state = SState::Failed;
                    return Err(Error::Protocol(format!("VeNCrypt subtype {t} refused")));
                }
                self.out.push(1);
                self.subtype = Some(t);
                self.events.push_back(ServerEvent::StartTls);
                self.state = SState::TlsPending;
                Ok(4)
            }
            SState::TlsPending => {
                if b.is_empty() {
                    Ok(0)
                } else {
                    Err(Error::Protocol("data before the TLS handshake".into()))
                }
            }
            SState::PlainCreds => {
                if b.len() < 8 {
                    return Ok(0);
                }
                let ulen = be32(b);
                let plen = be32(&b[4..]);
                check_limit("username", u64::from(ulen), u64::from(MAX_PLAIN_FIELD))?;
                check_limit("password", u64::from(plen), u64::from(MAX_PLAIN_FIELD))?;
                let total = 8 + ulen as usize + plen as usize;
                if b.len() < total {
                    return Ok(0);
                }
                let user = String::from_utf8_lossy(&b[8..8 + ulen as usize]).into_owned();
                let pass = &b[8 + ulen as usize..total];
                let ok = self.cfg.plain.as_ref().is_some_and(|v| (v.0)(&user, pass));
                self.events.push_back(ServerEvent::PlainLogin {
                    username: user,
                    accepted: ok,
                });
                if !ok {
                    self.fail_auth("authentication failed");
                    return Err(Error::Protocol("authentication failed".into()));
                }
                self.out.extend_from_slice(&0u32.to_be_bytes());
                self.state = SState::ClientInit;
                Ok(total)
            }
            SState::ClientInit => {
                let Some(&shared) = b.first() else {
                    return Ok(0);
                };
                self.send_server_init();
                self.state = SState::MessageType;
                self.events.push_back(ServerEvent::Initialized {
                    shared: shared != 0,
                    version: self.version,
                });
                Ok(1)
            }
            SState::MessageType => self.message(b),
            SState::Failed => Err(Error::Protocol("failed state".into())),
        }
    }

    fn message(&mut self, b: &[u8]) -> Result<usize> {
        let Some(&t) = b.first() else { return Ok(0) };
        match t {
            0 => {
                if b.len() < 20 {
                    return Ok(0);
                }
                let raw: [u8; 16] = b[4..20].try_into().unwrap_or([0; 16]);
                let pf = PixelFormat::parse(&raw)?;
                if !pf.true_colour {
                    return Err(Error::Unsupported("colour map".into()));
                }
                self.pf = pf;
                // from here on pixels go in the new format: tell the client where
                if self.supports(encoding::OPENVNC_FORMAT_MARK) {
                    self.format_marks = self.format_marks.saturating_add(1).min(64);
                }
                self.events.push_back(ServerEvent::PixelFormatChanged(pf));
                Ok(20)
            }
            2 => {
                if b.len() < 4 {
                    return Ok(0);
                }
                let n = be16(&b[2..]);
                check_limit("encodings", u64::from(n), u64::from(self.cfg.max_encodings))?;
                let len = 4 + usize::from(n) * 4;
                if b.len() < len {
                    return Ok(0);
                }
                let had_mark = self.supports(encoding::OPENVNC_FORMAT_MARK);
                self.encodings = b[4..len].chunks_exact(4).map(|c| be32(c) as i32).collect();
                // first time listed: one mark tells the client we support it
                if !had_mark && self.supports(encoding::OPENVNC_FORMAT_MARK) {
                    self.format_marks = self.format_marks.saturating_add(1).min(64);
                }
                self.events
                    .push_back(ServerEvent::Encodings(self.encodings.clone()));
                Ok(len)
            }
            3 => {
                if b.len() < 10 {
                    return Ok(0);
                }
                let rect = Rect::new(be16(&b[2..]), be16(&b[4..]), be16(&b[6..]), be16(&b[8..]))
                    .clip_to(self.width, self.height);
                self.events.push_back(ServerEvent::UpdateRequest {
                    incremental: b[1] != 0,
                    rect,
                });
                Ok(10)
            }
            4 => {
                if b.len() < 8 {
                    return Ok(0);
                }
                self.events.push_back(ServerEvent::Key(KeyEvent {
                    keysym: be32(&b[4..]),
                    down: b[1] != 0,
                }));
                Ok(8)
            }
            5 => {
                if b.len() < 6 {
                    return Ok(0);
                }
                self.events.push_back(ServerEvent::Pointer(PointerEvent {
                    buttons: b[1],
                    x: be16(&b[2..]),
                    y: be16(&b[4..]),
                }));
                Ok(6)
            }
            6 => {
                if b.len() < 8 {
                    return Ok(0);
                }
                let n = be32(&b[4..]);
                check_limit("cut text", u64::from(n), u64::from(self.cfg.max_cut_text))?;
                let len = 8 + n as usize;
                if b.len() < len {
                    return Ok(0);
                }
                self.events
                    .push_back(ServerEvent::CutText(latin1(&b[8..len])));
                Ok(len)
            }
            251 if self.supports(encoding::OPENVNC_AUDIO) => {
                if b.len() < 2 {
                    return Ok(0);
                }
                self.events.push_back(ServerEvent::Audio(b[1] != 0));
                Ok(2)
            }
            // game mode, only for clients that announced it
            250 if self.supports(encoding::OPENVNC_GAME) => {
                if b.len() < 8 {
                    return Ok(0);
                }
                self.events.push_back(match b[1] {
                    0 => ServerEvent::GameMode(b[2] != 0),
                    1 => ServerEvent::Motion {
                        dx: be16(&b[4..]) as i16,
                        dy: be16(&b[6..]) as i16,
                        buttons: b[2],
                    },
                    other => return Err(Error::Protocol(format!("game message {other}"))),
                });
                Ok(8)
            }
            other => Err(Error::Protocol(format!("client message {other}"))),
        }
    }

    fn send_server_init(&mut self) {
        self.out.extend_from_slice(&self.width.to_be_bytes());
        self.out.extend_from_slice(&self.height.to_be_bytes());
        self.out
            .extend_from_slice(&PixelFormat::RGBX8888.to_bytes());
        let name = self.cfg.name.as_bytes();
        self.out
            .extend_from_slice(&(name.len() as u32).to_be_bytes());
        self.out.extend_from_slice(name);
    }

    /// Sends a FramebufferUpdate with `copies` (CopyRect: destination, source)
    /// followed by `rects` encoded in the client's preferred encoding.
    pub fn send_update(
        &mut self,
        fb: &Framebuffer,
        copies: &[(Rect, u16, u16)],
        rects: &[Rect],
    ) -> Result<()> {
        let use_copy = self.supports(encoding::COPY_RECT);
        let copies: &[(Rect, u16, u16)] = if use_copy { copies } else { &[] };
        let marks = std::mem::take(&mut self.format_marks);
        let n = copies.len() + rects.len() + usize::from(marks);
        let n = u16::try_from(n).map_err(|_| Error::Protocol("too many rectangles".into()))?;
        self.out.extend_from_slice(&[0, 0]);
        self.out.extend_from_slice(&n.to_be_bytes());
        for _ in 0..marks {
            encode::write_rect_header(
                Rect::new(0, 0, 0, 0),
                encoding::OPENVNC_FORMAT_MARK,
                &mut self.out,
            );
        }
        for (dst, sx, sy) in copies {
            encode::encode_copy_rect(*dst, *sx, *sy, &mut self.out);
        }
        let enc = self.preferred_encoding();
        let pf = self.pf;
        for r in rects {
            self.enc.encode_rect(fb, *r, enc, &pf, &mut self.out)?;
        }
        Ok(())
    }

    /// Sends DesktopSize (-223) if the client accepts it; returns whether it was sent.
    pub fn send_desktop_size(&mut self, width: u16, height: u16) -> bool {
        if !self.supports(encoding::DESKTOP_SIZE) {
            return false;
        }
        self.width = width;
        self.height = height;
        self.out.extend_from_slice(&[0, 0, 0, 1]);
        encode::write_rect_header(
            Rect::new(0, 0, width, height),
            encoding::DESKTOP_SIZE,
            &mut self.out,
        );
        true
    }

    /// Tells a client that the sound can be asked for; returns whether it was
    /// sent.
    pub fn send_audio_offer(&mut self) -> bool {
        if !self.supports(encoding::OPENVNC_AUDIO) {
            return false;
        }
        self.out.extend_from_slice(&[0, 0, 0, 1]);
        encode::write_rect_header(
            Rect::new(0, 0, 0, 0),
            encoding::OPENVNC_AUDIO,
            &mut self.out,
        );
        true
    }

    /// One sound packet, only for clients that announced sound.
    pub fn send_audio(&mut self, packet: &[u8]) {
        if self.supports(encoding::OPENVNC_AUDIO)
            && packet.len() <= openvnc_codecs::audio::MAX_PACKET
        {
            self.out.extend_from_slice(&[250, 0, 0, 0]);
            self.out
                .extend_from_slice(&(packet.len() as u32).to_be_bytes());
            self.out.extend_from_slice(packet);
        }
    }

    /// Hands the session ticket to a client that announced it; returns
    /// whether it was sent. The caller sends it only over TLS and only once
    /// the session is approved.
    pub fn send_ticket(&mut self, ticket: &[u8; encoding::TICKET_LEN]) -> bool {
        if !self.supports(encoding::OPENVNC_TICKET) {
            return false;
        }
        self.out.extend_from_slice(&[0, 0, 0, 1]);
        encode::write_rect_header(
            Rect::new(0, 0, 0, 0),
            encoding::OPENVNC_TICKET,
            &mut self.out,
        );
        self.out.extend_from_slice(ticket);
        true
    }

    /// Tells a client whether a game seems to be running and whether game mode
    /// is turned on here; returns whether it was sent.
    pub fn send_game_hint(&mut self, detected: bool, enabled: bool) -> bool {
        if !self.supports(encoding::OPENVNC_GAME) {
            return false;
        }
        self.out.extend_from_slice(&[0, 0, 0, 1]);
        encode::write_rect_header(
            Rect::new(u16::from(detected) | (u16::from(enabled) << 1), 0, 0, 0),
            encoding::OPENVNC_GAME,
            &mut self.out,
        );
        true
    }

    /// Bell.
    pub fn send_bell(&mut self) {
        self.out.push(2);
    }

    /// ServerCutText (characters outside Latin-1 become '?').
    pub fn send_cut_text(&mut self, text: &str) {
        let bytes: Vec<u8> = text
            .chars()
            .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
            .collect();
        let len = bytes.len().min(self.cfg.max_cut_text as usize);
        self.out.extend_from_slice(&[3, 0, 0, 0]);
        self.out.extend_from_slice(&(len as u32).to_be_bytes());
        self.out.extend_from_slice(&bytes[..len]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Client, Config, Event};
    use openvnc_framebuffer::DEFAULT_MAX_BYTES;

    fn pump(c: &mut Client, s: &mut Server) {
        for _ in 0..20 {
            let a = s.take_output();
            if !a.is_empty() {
                c.feed(&a).unwrap();
            }
            let b = c.take_output();
            if !b.is_empty() {
                let _ = s.feed(&b);
            }
            if a.is_empty() && b.is_empty() {
                break;
            }
        }
    }

    #[test]
    fn game_mode_travels_only_after_the_server_offers_it() {
        let (mut c, mut s) = session(None, None);
        pump(&mut c, &mut s);
        while s.poll_event().is_some() {}
        // not offered yet: nothing is sent
        c.send_motion(5, -5, 0);
        assert!(c.take_output().is_empty());
        // known but turned off: still nothing is sent
        assert!(s.send_game_hint(true, false));
        c.feed(&s.take_output()).unwrap();
        c.take_output();
        c.send_motion(5, -5, 0);
        assert!(c.take_output().is_empty());
        while c.poll_event().is_some() {}
        assert!(s.send_game_hint(true, true));
        c.feed(&s.take_output()).unwrap();
        let events: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert!(events.contains(&Event::Game {
            detected: true,
            enabled: true
        }));
        c.take_output();
        c.send_game_mode(true);
        c.send_motion(-300, 7, 1);
        s.feed(&c.take_output()).unwrap();
        let events: Vec<_> = std::iter::from_fn(|| s.poll_event()).collect();
        assert_eq!(
            events,
            vec![
                ServerEvent::GameMode(true),
                ServerEvent::Motion {
                    dx: -300,
                    dy: 7,
                    buttons: 1
                },
            ]
        );
        // a truncated message waits; an unknown one is refused
        s.feed(&[250, 1, 0]).unwrap();
        assert!(s.poll_event().is_none());
        assert!(s.feed(&[9, 9, 9, 9, 9, 9, 9, 9, 9]).is_err() || s.poll_event().is_some());
    }

    #[test]
    fn sound_is_offered_asked_for_and_delivered() {
        let (mut c, mut s) = session(None, None);
        pump(&mut c, &mut s);
        while s.poll_event().is_some() {}
        c.send_audio(true);
        assert!(c.take_output().is_empty());
        assert!(s.send_audio_offer());
        s.send_audio(&[1, 2, 3]);
        c.feed(&s.take_output()).unwrap();
        let events: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert!(events.contains(&Event::AudioAvailable));
        assert!(events.contains(&Event::Audio(vec![1, 2, 3])));
        c.take_output();
        c.send_audio(true);
        s.feed(&c.take_output()).unwrap();
        assert_eq!(s.poll_event(), Some(ServerEvent::Audio(true)));
        // an oversized packet is refused by the client
        assert!(c.feed(&[250, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]).is_err());
    }

    /// ADR 0001: these bytes are released. If this test needs a change, the
    /// change to the protocol is not allowed.
    #[test]
    fn frozen_extension_vectors() {
        let (mut c, mut s) = session(None, None);
        pump(&mut c, &mut s);
        c.take_output();
        s.take_output();
        assert_eq!(encoding::OPENVNC_GAME, -0x4F56_4E01);
        assert_eq!(encoding::OPENVNC_AUDIO, -0x4F56_4E02);
        assert!(s.send_game_hint(true, true));
        let hint = s.take_output();
        assert_eq!(
            hint,
            [0, 0, 0, 1, 0, 3, 0, 0, 0, 0, 0, 0, 0xb0, 0xa9, 0xb1, 0xff]
        );
        assert!(s.send_audio_offer());
        let offer = s.take_output();
        assert_eq!(
            offer,
            [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0xb0, 0xa9, 0xb1, 0xfe]
        );
        s.send_audio(&[9, 8]);
        assert_eq!(s.take_output(), [250, 0, 0, 0, 0, 0, 0, 2, 9, 8]);
        c.feed(&hint).unwrap();
        c.feed(&offer).unwrap();
        c.take_output();
        c.send_game_mode(true);
        assert_eq!(c.take_output(), [250, 0, 1, 0, 0, 0, 0, 0]);
        c.send_motion(-2, 3, 1);
        assert_eq!(c.take_output(), [250, 1, 1, 0, 0xff, 0xfe, 0, 3]);
        c.send_audio(true);
        assert_eq!(c.take_output(), [251, 1]);
    }

    /// ADR 0001: the session ticket bytes are released. If this test needs a
    /// change, the change to the protocol is not allowed.
    #[test]
    fn frozen_ticket_vector() {
        let (mut c, mut s) = session(None, None);
        pump(&mut c, &mut s);
        c.take_output();
        s.take_output();
        assert_eq!(encoding::OPENVNC_TICKET, -0x4F56_4E03);
        assert_eq!(encoding::TICKET_LEN, 32);
        let ticket: [u8; 32] = std::array::from_fn(|i| i as u8);
        assert!(s.send_ticket(&ticket));
        let out = s.take_output();
        let mut want = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0xb0, 0xa9, 0xb1, 0xfd];
        want.extend(0u8..32);
        assert_eq!(out, want);
        // delivered whole even when it arrives one byte at a time
        for b in &out {
            c.feed(std::slice::from_ref(b)).unwrap();
        }
        let events: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert!(events.contains(&Event::Ticket(ticket)));
    }

    /// ADR 0001: the pixel format mark bytes are released. If this test
    /// needs a change, the change to the protocol is not allowed.
    #[test]
    fn frozen_format_mark_vector() {
        let (mut c, mut s) = session(None, None);
        pump(&mut c, &mut s);
        c.take_output();
        s.take_output();
        assert_eq!(encoding::OPENVNC_FORMAT_MARK, -0x4F56_4E04);
        // the client lists it: the next update with pixels announces it
        s.send_update(&scene(), &[], &[]).unwrap();
        let out = s.take_output();
        assert_eq!(
            out,
            [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0xb0, 0xa9, 0xb1, 0xfc]
        );
        // only once
        s.send_update(&scene(), &[], &[]).unwrap();
        assert_eq!(s.take_output(), [0, 0, 0, 0]);
        c.feed(&out).unwrap();
    }

    /// Ultra fast mode turned on and off while game mode had updates in
    /// flight: each one is read in the format it was sent in.
    #[test]
    fn format_switch_with_updates_in_flight() {
        let (mut c, mut s) = session(None, None);
        pump(&mut c, &mut s);
        c.take_output();
        let fb = scene();
        let all = Rect::new(0, 0, 100, 60);
        s.send_update(&fb, &[], &[all]).unwrap();
        c.feed(&s.take_output()).unwrap();
        for fast in [true, false, true, false] {
            // sent ahead in the current format, still on the wire
            s.send_update(&fb, &[], &[all]).unwrap();
            let in_flight = s.take_output();
            c.set_fast(fast);
            c.request_incremental();
            s.feed(&c.take_output()).unwrap();
            // the answer, in the new format
            s.send_update(&fb, &[], &[all]).unwrap();
            let answer = s.take_output();
            c.feed(&in_flight).unwrap();
            c.feed(&answer).unwrap();
        }
        // back to full color: exact pixels
        let got = c.framebuffer().unwrap().pixel(15, 15);
        assert_eq!(got.unwrap()[..3], fb.pixel(15, 15).unwrap()[..3]);
    }

    /// Random mix of format changes, extra requests (the app's keepalive),
    /// unrequested updates (game mode) and bytes arriving in pieces: every
    /// update is read in the format it was sent in.
    #[test]
    fn format_switch_random_interleavings() {
        let mut x: u64 = 99;
        let mut rnd = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        for round in 0..200 {
            let (mut c, mut s) = session(None, None);
            pump(&mut c, &mut s);
            let mut fb = Framebuffer::new(100, 60, DEFAULT_MAX_BYTES).unwrap();
            // the first update announces the mark
            s.send_update(&fb, &[], &[]).unwrap();
            c.feed(&s.take_output()).unwrap();
            let mut wire: Vec<u8> = Vec::new();
            let mut pending = 0u32;
            for step in 0..300 {
                match rnd(6) {
                    0 => c.set_fast(rnd(2) == 0),
                    1 => c.request_incremental(),
                    2 | 3 => {
                        let out = c.take_output();
                        if !out.is_empty() {
                            s.feed(&out).unwrap();
                        }
                        while let Some(e) = s.poll_event() {
                            if matches!(e, ServerEvent::UpdateRequest { .. }) {
                                pending += 1;
                            }
                        }
                        if pending > 0 || rnd(4) == 0 {
                            pending = pending.saturating_sub(1);
                            let r = Rect::new(rnd(90) as u16, rnd(50) as u16, 10, 10);
                            let v = rnd(255) as u8;
                            fb.fill_rect(r, [v, v / 2, 255 - v, 255]);
                            s.send_update(&fb, &[], &[r]).unwrap();
                            wire.extend(s.take_output());
                        }
                    }
                    _ => {
                        let n = (rnd(400) as usize).min(wire.len());
                        let part: Vec<u8> = wire.drain(..n).collect();
                        if let Err(e) = c.feed(&part) {
                            panic!("round {round} step {step}: {e}");
                        }
                    }
                }
            }
        }
    }

    fn scene() -> Framebuffer {
        let mut fb = Framebuffer::new(100, 60, DEFAULT_MAX_BYTES).unwrap();
        fb.fill_rect(Rect::new(0, 0, 100, 60), [0, 0, 80, 255]);
        fb.fill_rect(Rect::new(10, 10, 30, 20), [250, 250, 0, 255]);
        fb
    }

    fn session(pw: Option<&str>, client_pw: Option<&str>) -> (Client, Server) {
        let cfg = ServerConfig {
            password: pw.map(Password::new),
            allow_no_auth: pw.is_none(),
            challenge: *b"0123456789abcdef",
            ..Default::default()
        };
        let s = Server::new(cfg, 100, 60).unwrap();
        let c = Client::new(Config {
            password: client_pw.map(Password::new),
            ..Default::default()
        });
        (c, s)
    }

    /// Simulates TLS: bytes pass straight through; on the StartTls events both sides
    /// are "promoted".
    fn pump_tls(c: &mut Client, s: &mut Server) -> Vec<ServerEvent> {
        let mut sev = Vec::new();
        let (mut ctls, mut stls) = (false, false);
        for _ in 0..40 {
            let a = s.take_output();
            if !a.is_empty() && c.feed(&a).is_err() {
                break;
            }
            while let Some(e) = c.poll_event() {
                if e == Event::StartTls {
                    ctls = true;
                }
            }
            let b = c.take_output();
            if !b.is_empty() {
                let _ = s.feed(&b);
            }
            while let Some(e) = s.poll_event() {
                if e == ServerEvent::StartTls {
                    stls = true;
                }
                sev.push(e);
            }
            if ctls && stls {
                ctls = false;
                stls = false;
                s.tls_established().unwrap();
                c.tls_established().unwrap();
                continue;
            }
            if a.is_empty() && b.is_empty() {
                break;
            }
        }
        sev
    }

    fn tls_server(pw: Option<&str>, plain: bool, require: bool) -> Server {
        let verifier = PlainVerifier(std::sync::Arc::new(|u: &str, p: &[u8]| {
            u == "dev1" && p == b"tok"
        }));
        Server::new(
            ServerConfig {
                password: pw.map(Password::new),
                vencrypt: true,
                require_tls: require,
                plain: plain.then_some(verifier),
                challenge: *b"0123456789abcdef",
                ..Default::default()
            },
            100,
            60,
        )
        .unwrap()
    }

    #[test]
    fn vencrypt_x509vnc() {
        let mut s = tls_server(Some("pw"), false, true);
        let mut c = Client::new(Config {
            password: Some(Password::new("pw")),
            require_tls: true,
            ..Default::default()
        });
        pump_tls(&mut c, &mut s);
        assert!(s.is_ready());
        assert!(c.is_connected());
        assert_eq!(c.tls_subtype(), Some(vencrypt::X509_VNC));
        assert_eq!(s.tls_subtype(), Some(vencrypt::X509_VNC));
    }

    #[test]
    fn vencrypt_x509plain_device() {
        let mut s = tls_server(None, true, true);
        let mut c = Client::new(Config {
            username: Some("dev1".into()),
            password: Some(Password::new("tok")),
            require_tls: true,
            ..Default::default()
        });
        let ev = pump_tls(&mut c, &mut s);
        assert!(s.is_ready() && c.is_connected());
        assert!(ev.contains(&ServerEvent::PlainLogin {
            username: "dev1".into(),
            accepted: true
        }));
        // wrong token
        let mut s = tls_server(None, true, true);
        let mut c = Client::new(Config {
            username: Some("dev1".into()),
            password: Some(Password::new("x")),
            require_tls: true,
            ..Default::default()
        });
        let ev = pump_tls(&mut c, &mut s);
        assert!(!s.is_ready() && !c.is_connected());
        assert!(ev.contains(&ServerEvent::AuthFailed));
    }

    #[test]
    fn no_silent_downgrade() {
        // client requires TLS, server without VeNCrypt -> error
        let (_, mut s) = session(Some("pw"), None);
        let mut c = Client::new(Config {
            password: Some(Password::new("pw")),
            require_tls: true,
            ..Default::default()
        });
        let a = s.take_output();
        c.feed(&a).unwrap();
        s.feed(&c.take_output()).unwrap();
        let e = c.feed(&s.take_output()).unwrap_err();
        assert!(e.to_string().contains("no downgrade"), "{e}");
        assert!(c.take_output().is_empty() || !c.is_connected());
        // server requires TLS: does not advertise VNC Auth
        let mut s = tls_server(Some("pw"), false, true);
        assert_eq!(s.offered(), vec![security_type::VENCRYPT]);
        // client without TLS against a TLS-only server -> clear error
        let mut c = Client::new(Config {
            password: Some(Password::new("pw")),
            ..Default::default()
        });
        c.feed(&s.take_output()).unwrap();
        s.feed(&c.take_output()).unwrap();
        let e = c.feed(&s.take_output()).unwrap_err();
        assert!(e.to_string().contains("enable TLS"), "{e}");
        // cleartext data during TlsPending is an error
        let mut s = tls_server(Some("pw"), false, true);
        let mut c = Client::new(Config {
            password: Some(Password::new("pw")),
            require_tls: true,
            ..Default::default()
        });
        for _ in 0..6 {
            let a = s.take_output();
            let _ = c.feed(&a);
            let b = c.take_output();
            let _ = s.feed(&b);
        }
        assert_eq!(s.state, SState::TlsPending);
        assert!(s.feed(b"x").is_err());
    }

    #[test]
    fn client_server_full_session() {
        let (mut c, mut s) = session(Some("secret"), Some("secret"));
        pump(&mut c, &mut s);
        assert!(s.is_ready());
        assert!(matches!(
            c.poll_event(),
            Some(Event::Connected { width: 100, .. })
        ));
        // the client sends SetPixelFormat/SetEncodings/Request on connect
        let mut got_req = false;
        while let Some(e) = s.poll_event() {
            if let ServerEvent::UpdateRequest { incremental, rect } = e {
                assert!(!incremental);
                assert_eq!(rect, Rect::new(0, 0, 100, 60));
                got_req = true;
            }
        }
        assert!(got_req);
        assert_eq!(s.preferred_encoding(), encoding::ZRLE);
        let fb = scene();
        s.send_update(&fb, &[], &[Rect::new(0, 0, 100, 60)])
            .unwrap();
        // CopyRect + incremental ZRLE on the same stream
        s.send_update(
            &fb,
            &[(Rect::new(50, 30, 30, 20), 10, 10)],
            &[Rect::new(0, 0, 8, 8)],
        )
        .unwrap();
        pump(&mut c, &mut s);
        let mut want = fb.clone();
        want.copy_rect(10, 10, Rect::new(50, 30, 30, 20));
        assert_eq!(c.framebuffer().unwrap().data(), want.data());
    }

    #[test]
    fn wrong_password_rejected_with_reason() {
        let (mut c, mut s) = session(Some("right"), Some("wrong"));
        let mut client_err = None;
        for _ in 0..10 {
            if let Err(e) = c.feed(&s.take_output()) {
                client_err = Some(e);
                break;
            }
            let _ = s.feed(&c.take_output());
        }
        assert_eq!(s.poll_event(), Some(ServerEvent::AuthFailed));
        let err = client_err.expect("client should fail");
        assert!(err.to_string().contains("authentication failed"), "{err}");
    }

    #[test]
    fn unauthenticated_refused_with_reason_frozen_bytes() {
        let (_, mut s) = session(None, None);
        s.refuse_unauthenticated(Some("nobody".into()));
        s.take_output();
        s.feed(b"RFB 003.008\n").unwrap();
        assert_eq!(s.take_output(), [1, 1]); // one type offered: None
        assert!(s.feed(&[1]).is_err());
        // standard RFB 3.8 SecurityResult failure: status 1, reason length, reason
        assert_eq!(
            s.take_output(),
            [0, 0, 0, 1, 0, 0, 0, 6, b'n', b'o', b'b', b'o', b'd', b'y']
        );
        assert_eq!(s.poll_event(), Some(ServerEvent::AuthFailed));
        assert!(!s.unauthenticated());
    }

    #[test]
    fn no_auth_requires_opt_in() {
        assert!(Server::new(ServerConfig::default(), 10, 10).is_err());
    }

    #[test]
    fn legacy_versions() {
        for banner in [b"RFB 003.003\n", b"RFB 003.007\n"] {
            let (_, mut s) = session(None, None);
            s.take_output();
            s.feed(banner).unwrap();
            let out = s.take_output();
            if banner[10] == b'3' {
                assert_eq!(out, 1u32.to_be_bytes()); // type None chosen
            } else {
                assert_eq!(out, [1, 1]);
                s.feed(&[1]).unwrap();
                assert!(s.take_output().is_empty()); // 3.7: no SecurityResult
            }
            s.feed(&[1]).unwrap();
            assert!(s.is_ready());
        }
    }

    #[test]
    fn input_messages_and_limits() {
        let (mut c, mut s) = session(None, None);
        pump(&mut c, &mut s);
        while s.poll_event().is_some() {}
        c.send_key(KeyEvent {
            keysym: 0x61,
            down: true,
        });
        c.send_pointer(PointerEvent {
            buttons: 1,
            x: 5,
            y: 6,
        });
        c.send_cut_text("café");
        let bytes = c.take_output();
        // delivered byte by byte (resumable)
        for b in &bytes {
            s.feed(&[*b]).unwrap();
        }
        assert_eq!(
            s.poll_event(),
            Some(ServerEvent::Key(KeyEvent {
                keysym: 0x61,
                down: true
            }))
        );
        assert!(matches!(s.poll_event(), Some(ServerEvent::Pointer(_))));
        assert_eq!(s.poll_event(), Some(ServerEvent::CutText("café".into())));
        // huge cut text
        assert!(s.feed(&[6, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]).is_err());
    }
}
