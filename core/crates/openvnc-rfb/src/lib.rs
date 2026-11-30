//! RFB 3.3/3.7/3.8 client (RFC 6143) as a *sans-IO* state machine.
//!
//! The caller hands over received bytes with [`Client::feed`], sends the bytes
//! from [`Client::take_output`] and consumes events with [`Client::poll_event`].
//! No I/O, thread or clock is used here, which makes the parser
//! deterministic, testable with fixtures and fuzzable.

use std::collections::VecDeque;

use openvnc_codecs::{encoding, CodecState, RectDecoder};
use openvnc_core::{check_limit, Error, KeyEvent, PixelFormat, PointerEvent, Rect, Result};
use openvnc_framebuffer::Framebuffer;
pub use openvnc_security::Password;

pub mod server;
pub use server::{PlainVerifier, Server, ServerConfig, ServerEvent};

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Negotiated protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProtocolVersion {
    /// RFB 003.003
    V3_3,
    /// RFB 003.007
    V3_7,
    /// RFB 003.008
    V3_8,
}

impl ProtocolVersion {
    fn banner(self) -> &'static [u8; 12] {
        match self {
            ProtocolVersion::V3_3 => b"RFB 003.003\n",
            ProtocolVersion::V3_7 => b"RFB 003.007\n",
            ProtocolVersion::V3_8 => b"RFB 003.008\n",
        }
    }

    /// Picks the version to reply with given the server banner.
    pub fn negotiate(banner: &[u8; 12]) -> Result<Self> {
        let bad = || Error::Protocol("invalid RFB banner".into());
        if &banner[..4] != b"RFB " || banner[7] != b'.' || banner[11] != b'\n' {
            return Err(bad());
        }
        let num = |s: &[u8]| -> Result<u32> {
            if !s.iter().all(u8::is_ascii_digit) {
                return Err(bad());
            }
            Ok(s.iter().fold(0, |a, d| a * 10 + u32::from(d - b'0')))
        };
        let major = num(&banner[4..7])?;
        let minor = num(&banner[8..11])?;
        Ok(match (major, minor) {
            (0..=2, _) => return Err(Error::Unsupported(format!("RFB {major}.{minor}"))),
            (3, 0..=6) => ProtocolVersion::V3_3,
            (3, 7) => ProtocolVersion::V3_7,
            _ => ProtocolVersion::V3_8,
        })
    }
}

/// RFB security types.
pub mod security_type {
    /// Invalid / failure.
    pub const INVALID: u8 = 0;
    /// No authentication.
    pub const NONE: u8 = 1;
    /// VNC Authentication (DES, insecure).
    pub const VNC_AUTH: u8 = 2;
    /// VeNCrypt (TLS + authentication subtype).
    pub const VENCRYPT: u8 = 19;
}

/// VeNCrypt subtypes. Only the `X509*` ones are supported: the `TLS*` ones use
/// anonymous Diffie-Hellman (no server authentication, vulnerable to MITM)
/// and rustls deliberately does not implement them.
pub mod vencrypt {
    /// Username/password without TLS (rejected).
    pub const PLAIN: u32 = 256;
    /// Anonymous TLS, no auth (rejected).
    pub const TLS_NONE: u32 = 257;
    /// Anonymous TLS + VNC Auth (rejected).
    pub const TLS_VNC: u32 = 258;
    /// Anonymous TLS + username/password (rejected).
    pub const TLS_PLAIN: u32 = 259;
    /// TLS with certificate, no auth.
    pub const X509_NONE: u32 = 260;
    /// TLS with certificate + VNC Auth.
    pub const X509_VNC: u32 = 261;
    /// TLS with certificate + username/password.
    pub const X509_PLAIN: u32 = 262;
}

/// Client configuration and limits.
#[derive(Debug, Clone)]
pub struct Config {
    /// Password for VNC Auth (or VeNCrypt X509Vnc/X509Plain).
    pub password: Option<Password>,
    /// Username for VeNCrypt X509Plain (with `password`). On the reference
    /// server it is the paired device id.
    pub username: Option<String>,
    /// Require VeNCrypt (TLS). If the server does not offer it, the connection fails:
    /// there is **never** a fallback to an unencrypted type.
    pub require_tls: bool,
    /// Request a shared session in ClientInit.
    pub shared: bool,
    /// Desktop name limit (bytes).
    pub max_name_len: u32,
    /// Clipboard text limit (bytes).
    pub max_cut_text: u32,
    /// Framebuffer side limit.
    pub max_dimension: u16,
    /// Framebuffer memory limit.
    pub max_fb_bytes: u64,
    /// Failure reason limit (bytes).
    pub max_reason_len: u32,
    /// Ultra fast mode: requests 8-bit color ([`PixelFormat::BGR233`]).
    pub fast: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            password: None,
            username: None,
            require_tls: false,
            shared: true,
            max_name_len: 4096,
            max_cut_text: 1024 * 1024,
            max_dimension: 16384,
            max_fb_bytes: openvnc_framebuffer::DEFAULT_MAX_BYTES,
            max_reason_len: 4096,
            fast: false,
        }
    }
}

/// Events for the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Handshake completed.
    Connected {
        /// Width.
        width: u16,
        /// Height.
        height: u16,
        /// Desktop name.
        name: String,
        /// Negotiated version.
        version: ProtocolVersion,
        /// Authentication used.
        security: u8,
    },
    /// VeNCrypt negotiated: the driver must perform the TLS handshake over the
    /// socket (after sending `take_output`) and call
    /// [`Client::tls_established`]. Nothing can be read before that.
    StartTls,
    /// A complete FramebufferUpdate was applied.
    UpdateComplete,
    /// Bell.
    Bell,
    /// The server knows game mode.
    Game {
        /// A full screen game was detected.
        detected: bool,
        /// Game mode is turned on there.
        enabled: bool,
    },
    /// The server shares its sound (see [`Client::send_audio`]).
    AudioAvailable,
    /// Single-use ticket for the native channel of this session.
    Ticket([u8; encoding::TICKET_LEN]),
    /// One sound packet (`openvnc_codecs::audio`).
    Audio(Vec<u8>),
    /// Server clipboard (converted from Latin-1).
    CutText(String),
    /// The server changed the screen size (DesktopSize/ExtendedDesktopSize).
    /// The framebuffer was recreated and a full update was requested.
    Resized {
        /// New width.
        width: u16,
        /// New height.
        height: u16,
    },
    /// Cursor shape (Cursor pseudo-encoding). `rgba` has
    /// `width * height * 4` bytes; alpha 0 where the mask is transparent.
    Cursor {
        /// Hotspot x.
        hot_x: u16,
        /// Hotspot y.
        hot_y: u16,
        /// Width.
        width: u16,
        /// Height.
        height: u16,
        /// RGBA pixels.
        rgba: Vec<u8>,
    },
}

/// Advertised encodings: only the fully implemented ones.
pub const ANNOUNCED_ENCODINGS: [i32; 13] = [
    encoding::ZRLE,
    encoding::TIGHT,
    encoding::HEXTILE,
    encoding::COPY_RECT,
    encoding::RAW,
    encoding::CURSOR,
    encoding::EXTENDED_DESKTOP_SIZE,
    encoding::DESKTOP_SIZE,
    encoding::JPEG_QUALITY_8,
    encoding::OPENVNC_GAME,
    encoding::OPENVNC_AUDIO,
    encoding::OPENVNC_TICKET,
    encoding::OPENVNC_FORMAT_MARK,
];

/// Largest accepted cursor (side).
const MAX_CURSOR: u16 = 256;

#[derive(Debug)]
enum State {
    Version,
    SecurityTypes33,
    SecurityTypes,
    FailureReason,
    VeVersion,
    VeAck,
    VeSubtypes,
    VeSubAck,
    TlsPending,
    VncChallenge,
    SecurityResult,
    ServerInit,
    MessageType,
    UpdateHeader,
    RectHeader {
        remaining: u16,
    },
    RectData {
        remaining: u16,
        dec: RectDecoder,
    },
    Pseudo {
        remaining: u16,
        rect: Rect,
        enc: i32,
    },
    ColourMap,
    CutText,
    Audio,
    Failed,
}

/// Sans-IO RFB client.
#[derive(Debug)]
pub struct Client {
    cfg: Config,
    state: State,
    inbuf: Vec<u8>,
    out: Vec<u8>,
    events: VecDeque<Event>,
    version: ProtocolVersion,
    security: u8,
    subtype: Option<u32>,
    pf: PixelFormat,
    fb: Option<Framebuffer>,
    codecs: CodecState,
    /// Format to apply on the next update request (see [`Client::set_fast`]).
    pending_pf: Option<PixelFormat>,
    /// The server marks where a new pixel format starts (`OPENVNC_FORMAT_MARK`).
    format_mark: bool,
    /// Formats already sent, in order; each server mark applies the next one.
    awaiting_pf: VecDeque<PixelFormat>,
    /// The server accepts the game mode messages.
    game: bool,
    /// The server accepts the sound message.
    audio: bool,
}

fn pixel_format(fast: bool) -> PixelFormat {
    if fast {
        PixelFormat::BGR233
    } else {
        PixelFormat::RGBX8888
    }
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

impl Client {
    /// Creates a client waiting for the server banner.
    pub fn new(cfg: Config) -> Self {
        let pf = pixel_format(cfg.fast);
        Client {
            cfg,
            state: State::Version,
            inbuf: Vec::new(),
            out: Vec::new(),
            events: VecDeque::new(),
            version: ProtocolVersion::V3_8,
            security: 0,
            subtype: None,
            pf,
            fb: None,
            codecs: CodecState::default(),
            pending_pf: None,
            format_mark: false,
            awaiting_pf: VecDeque::new(),
            game: false,
            audio: false,
        }
    }

    /// Bytes to send to the server (drains the buffer).
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// Next pending event.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Framebuffer (after ServerInit).
    pub fn framebuffer(&self) -> Option<&Framebuffer> {
        self.fb.as_ref()
    }

    /// Mutable framebuffer (e.g. for `take_damage`).
    pub fn framebuffer_mut(&mut self) -> Option<&mut Framebuffer> {
        self.fb.as_mut()
    }

    /// VeNCrypt subtype in use (`None` = no TLS).
    pub fn tls_subtype(&self) -> Option<u32> {
        self.subtype
    }

    /// Called by the driver when the TLS handshake has finished. From here on
    /// all bytes of `feed`/`take_output` go through TLS.
    pub fn tls_established(&mut self) -> Result<()> {
        if !matches!(self.state, State::TlsPending) {
            return Err(Error::Protocol("tls_established at the wrong time".into()));
        }
        self.state = match self.subtype {
            Some(vencrypt::X509_VNC) => State::VncChallenge,
            Some(vencrypt::X509_PLAIN) => {
                let user = self.cfg.username.clone().unwrap_or_default();
                let pw = self.cfg.password.clone().unwrap_or_default();
                self.out
                    .extend_from_slice(&(user.len() as u32).to_be_bytes());
                self.out
                    .extend_from_slice(&(pw.expose().len() as u32).to_be_bytes());
                self.out.extend_from_slice(user.as_bytes());
                self.out.extend_from_slice(pw.expose().as_bytes());
                State::SecurityResult
            }
            _ => State::SecurityResult,
        };
        self.feed(&[])
    }

    /// Handshake completed?
    pub fn is_connected(&self) -> bool {
        self.fb.is_some() && !matches!(self.state, State::Failed)
    }

    /// Processes received bytes. After an error the client becomes unusable.
    pub fn feed(&mut self, data: &[u8]) -> Result<()> {
        if matches!(self.state, State::Failed) {
            return Err(Error::Protocol("session closed by a previous error".into()));
        }
        let mut buf = std::mem::take(&mut self.inbuf);
        buf.extend_from_slice(data);
        let mut pos = 0;
        let res = loop {
            match self.step(&buf[pos..]) {
                Ok(Some(n)) => pos += n,
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        buf.drain(..pos);
        self.inbuf = buf;
        if res.is_err() {
            self.state = State::Failed;
        }
        res
    }

    fn need(&self, buf: &[u8], n: usize) -> bool {
        buf.len() >= n
    }

    /// One step of the state machine. `Some(n)` = consumed n bytes and
    /// can continue; `None` = needs more data.
    fn step(&mut self, buf: &[u8]) -> Result<Option<usize>> {
        let state = std::mem::replace(&mut self.state, State::Failed);
        let (next, used) = self.transition(state, buf)?;
        self.state = next;
        Ok(used)
    }

    fn transition(&mut self, state: State, b: &[u8]) -> Result<(State, Option<usize>)> {
        macro_rules! wait {
            ($s:expr) => {
                return Ok(($s, None))
            };
        }
        match state {
            State::Version => {
                if !self.need(b, 12) {
                    wait!(State::Version);
                }
                let banner: [u8; 12] = b[..12].try_into().expect("12 bytes");
                self.version = ProtocolVersion::negotiate(&banner)?;
                self.out.extend_from_slice(self.version.banner());
                tracing::debug!(version = ?self.version, "negotiated version");
                let next = if self.version == ProtocolVersion::V3_3 {
                    State::SecurityTypes33
                } else {
                    State::SecurityTypes
                };
                Ok((next, Some(12)))
            }
            State::SecurityTypes33 => {
                if !self.need(b, 4) {
                    wait!(State::SecurityTypes33);
                }
                let t = be32(b);
                if self.cfg.require_tls && t != 0 {
                    return Err(Error::Unsupported(
                        "RFB 3.3 server does not support VeNCrypt; TLS required, connection refused"
                            .into(),
                    ));
                }
                match t {
                    0 => Ok((State::FailureReason, Some(4))),
                    1 | 2 => {
                        let t = t as u8;
                        self.check_choice(t)?;
                        self.security = t;
                        Ok((self.after_security_chosen(), Some(4)))
                    }
                    other => Err(Error::Unsupported(format!("security type {other}"))),
                }
            }
            State::SecurityTypes => {
                if !self.need(b, 1) {
                    wait!(State::SecurityTypes);
                }
                let n = usize::from(b[0]);
                if n == 0 {
                    return Ok((State::FailureReason, Some(1)));
                }
                if !self.need(b, 1 + n) {
                    wait!(State::SecurityTypes);
                }
                let types = &b[1..1 + n];
                let chosen = if self.cfg.require_tls {
                    if !types.contains(&security_type::VENCRYPT) {
                        return Err(Error::Unsupported(format!(
                            "TLS required but server does not offer VeNCrypt (types {types:?}); \
                             no downgrade"
                        )));
                    }
                    security_type::VENCRYPT
                } else if types.contains(&security_type::NONE) {
                    security_type::NONE
                } else if types.contains(&security_type::VNC_AUTH) {
                    security_type::VNC_AUTH
                } else if types.contains(&security_type::VENCRYPT) {
                    return Err(Error::Unsupported(
                        "server only accepts VeNCrypt (TLS); enable TLS on the client".into(),
                    ));
                } else {
                    return Err(Error::Unsupported(format!(
                        "no supported security type: {types:?}"
                    )));
                };
                self.check_choice(chosen)?;
                self.security = chosen;
                self.out.push(chosen);
                Ok((self.after_security_chosen(), Some(1 + n)))
            }
            State::FailureReason => {
                if !self.need(b, 4) {
                    wait!(State::FailureReason);
                }
                let len = be32(b);
                check_limit(
                    "reason length",
                    u64::from(len),
                    u64::from(self.cfg.max_reason_len),
                )?;
                let len = len as usize;
                if !self.need(b, 4 + len) {
                    wait!(State::FailureReason);
                }
                let reason = String::from_utf8_lossy(&b[4..4 + len]).into_owned();
                Err(Error::Protocol(format!("server refused: {reason}")))
            }
            State::VeVersion => {
                if !self.need(b, 2) {
                    wait!(State::VeVersion);
                }
                if (b[0], b[1]) < (0, 2) {
                    return Err(Error::Unsupported(format!(
                        "VeNCrypt {}.{} (minimum 0.2)",
                        b[0], b[1]
                    )));
                }
                self.out.extend_from_slice(&[0, 2]);
                Ok((State::VeAck, Some(2)))
            }
            State::VeAck => {
                if !self.need(b, 1) {
                    wait!(State::VeAck);
                }
                if b[0] != 0 {
                    return Err(Error::Protocol("server refused VeNCrypt 0.2".into()));
                }
                Ok((State::VeSubtypes, Some(1)))
            }
            State::VeSubtypes => {
                if !self.need(b, 1) {
                    wait!(State::VeSubtypes);
                }
                let n = usize::from(b[0]);
                if !self.need(b, 1 + 4 * n) {
                    wait!(State::VeSubtypes);
                }
                let subs: Vec<u32> = (0..n).map(|i| be32(&b[1 + 4 * i..])).collect();
                let want: &[u32] = match (&self.cfg.username, &self.cfg.password) {
                    (Some(_), Some(_)) => &[vencrypt::X509_PLAIN],
                    (None, Some(_)) => &[vencrypt::X509_VNC, vencrypt::X509_PLAIN],
                    _ => &[vencrypt::X509_NONE],
                };
                let chosen = want.iter().copied().find(|t| subs.contains(t));
                let Some(chosen) = chosen else {
                    return Err(Error::Unsupported(format!(
                        "no VeNCrypt subtype with a certificate compatible with the \
                         given credentials (server offers {subs:?})"
                    )));
                };
                if chosen == vencrypt::X509_PLAIN && self.cfg.username.is_none() {
                    // password only: default username of the remote access password
                    self.cfg.username = Some("openvnc".into());
                }
                self.subtype = Some(chosen);
                self.out.extend_from_slice(&chosen.to_be_bytes());
                Ok((State::VeSubAck, Some(1 + 4 * n)))
            }
            State::VeSubAck => {
                if !self.need(b, 1) {
                    wait!(State::VeSubAck);
                }
                if b[0] != 1 {
                    return Err(Error::Protocol(
                        "server refused the VeNCrypt subtype".into(),
                    ));
                }
                self.events.push_back(Event::StartTls);
                Ok((State::TlsPending, Some(1)))
            }
            State::TlsPending => {
                if !b.is_empty() {
                    return Err(Error::Protocol(
                        "data received before the TLS handshake".into(),
                    ));
                }
                wait!(State::TlsPending);
            }
            State::VncChallenge => {
                if !self.need(b, 16) {
                    wait!(State::VncChallenge);
                }
                let ch: [u8; 16] = b[..16].try_into().expect("16 bytes");
                let pw = self.cfg.password.as_ref().expect("checked in check_choice");
                self.out
                    .extend_from_slice(&openvnc_security::vnc_auth_response(pw, &ch));
                Ok((State::SecurityResult, Some(16)))
            }
            State::SecurityResult => {
                if !self.need(b, 4) {
                    wait!(State::SecurityResult);
                }
                match be32(b) {
                    0 => {
                        self.send_client_init();
                        Ok((State::ServerInit, Some(4)))
                    }
                    _ if self.version == ProtocolVersion::V3_8 => {
                        Ok((State::FailureReason, Some(4)))
                    }
                    _ => Err(Error::Protocol("authentication failed".into())),
                }
            }
            State::ServerInit => {
                if !self.need(b, 24) {
                    wait!(State::ServerInit);
                }
                let w = be16(&b[0..]);
                let h = be16(&b[2..]);
                let max = u64::from(self.cfg.max_dimension);
                check_limit("framebuffer width", u64::from(w), max)?;
                check_limit("framebuffer height", u64::from(h), max)?;
                // validates the server format even though we request another one
                PixelFormat::parse(b[4..20].try_into().expect("16 bytes"))?;
                let name_len = be32(&b[20..]);
                check_limit(
                    "desktop name",
                    u64::from(name_len),
                    u64::from(self.cfg.max_name_len),
                )?;
                let total = 24 + name_len as usize;
                if !self.need(b, total) {
                    wait!(State::ServerInit);
                }
                let name = String::from_utf8_lossy(&b[24..total]).into_owned();
                self.fb = Some(Framebuffer::new(w, h, self.cfg.max_fb_bytes)?);
                self.send_set_pixel_format();
                self.send_set_encodings();
                self.request_update(false, Rect::new(0, 0, w, h));
                self.events.push_back(Event::Connected {
                    width: w,
                    height: h,
                    name,
                    version: self.version,
                    security: self.security,
                });
                Ok((State::MessageType, Some(total)))
            }
            State::MessageType => {
                if !self.need(b, 1) {
                    wait!(State::MessageType);
                }
                match b[0] {
                    0 => Ok((State::UpdateHeader, Some(1))),
                    1 => Ok((State::ColourMap, Some(1))),
                    2 => {
                        self.events.push_back(Event::Bell);
                        Ok((State::MessageType, Some(1)))
                    }
                    3 => Ok((State::CutText, Some(1))),
                    // sound, only for whoever was offered it
                    250 if self.audio => Ok((State::Audio, Some(1))),
                    t => Err(Error::Protocol(format!("unknown server message {t}"))),
                }
            }
            State::UpdateHeader => {
                if !self.need(b, 3) {
                    wait!(State::UpdateHeader);
                }
                let n = be16(&b[1..]);
                if n == 0 {
                    self.events.push_back(Event::UpdateComplete);
                    return Ok((State::MessageType, Some(3)));
                }
                Ok((State::RectHeader { remaining: n }, Some(3)))
            }
            State::RectHeader { remaining } => {
                if !self.need(b, 12) {
                    wait!(State::RectHeader { remaining });
                }
                let r = Rect::new(be16(b), be16(&b[2..]), be16(&b[4..]), be16(&b[6..]));
                let enc = be32(&b[8..]) as i32;
                tracing::trace!(?r, enc, "rectangle");
                if !ANNOUNCED_ENCODINGS.contains(&enc) {
                    return Err(Error::Protocol(format!("encoding not advertised {enc}")));
                }
                if enc < 0 {
                    return Ok((
                        State::Pseudo {
                            remaining,
                            rect: r,
                            enc,
                        },
                        Some(12),
                    ));
                }
                let fb = self.fb.as_ref().expect("fb exists after ServerInit");
                if r.clip_to(fb.width(), fb.height()) != r {
                    return Err(Error::Protocol(format!(
                        "rectangle outside the screen {r:?}"
                    )));
                }
                let dec = RectDecoder::new(r, enc)?;
                Ok((State::RectData { remaining, dec }, Some(12)))
            }
            State::Pseudo {
                remaining,
                rect,
                enc,
            } => {
                let used = match enc {
                    encoding::CURSOR => {
                        let Some(n) = self.cursor(rect, b)? else {
                            wait!(State::Pseudo {
                                remaining,
                                rect,
                                enc
                            });
                        };
                        n
                    }
                    encoding::DESKTOP_SIZE => {
                        self.resize(rect.width, rect.height)?;
                        0
                    }
                    encoding::OPENVNC_AUDIO => {
                        self.audio = true;
                        self.events.push_back(Event::AudioAvailable);
                        0
                    }
                    encoding::OPENVNC_TICKET => {
                        if !self.need(b, encoding::TICKET_LEN) {
                            wait!(State::Pseudo {
                                remaining,
                                rect,
                                enc
                            });
                        }
                        let mut t = [0u8; encoding::TICKET_LEN];
                        t.copy_from_slice(&b[..encoding::TICKET_LEN]);
                        self.events.push_back(Event::Ticket(t));
                        encoding::TICKET_LEN
                    }
                    encoding::OPENVNC_FORMAT_MARK => {
                        self.format_mark = true;
                        // the pixels after this mark are in the format we sent
                        if let Some(pf) = self.awaiting_pf.pop_front() {
                            self.pf = pf;
                        }
                        0
                    }
                    encoding::OPENVNC_GAME => {
                        self.game = rect.x & 2 != 0;
                        self.events.push_back(Event::Game {
                            detected: rect.x & 1 != 0,
                            enabled: self.game,
                        });
                        0
                    }
                    _ => {
                        // ExtendedDesktopSize: n screens, 3 of padding, 16*n
                        if !self.need(b, 4) {
                            wait!(State::Pseudo {
                                remaining,
                                rect,
                                enc
                            });
                        }
                        let total = 4 + 16 * usize::from(b[0]);
                        if !self.need(b, total) {
                            wait!(State::Pseudo {
                                remaining,
                                rect,
                                enc
                            });
                        }
                        // y = status code; != 0 means one of our requests was refused
                        if rect.y == 0 {
                            self.resize(rect.width, rect.height)?;
                        } else {
                            tracing::debug!(status = rect.y, "ExtendedDesktopSize refused");
                        }
                        total
                    }
                };
                Ok((self.rect_done(remaining), Some(used)))
            }
            State::RectData { remaining, mut dec } => {
                let fb = self.fb.as_mut().expect("fb exists after ServerInit");
                let p = dec.decode(b, &self.pf, fb, &mut self.codecs)?;
                if !p.done {
                    let used = (p.consumed > 0).then_some(p.consumed);
                    return Ok((State::RectData { remaining, dec }, used));
                }
                Ok((self.rect_done(remaining), Some(p.consumed)))
            }
            State::ColourMap => {
                if !self.need(b, 5) {
                    wait!(State::ColourMap);
                }
                let total = 5 + usize::from(be16(&b[3..])) * 6;
                if !self.need(b, total) {
                    wait!(State::ColourMap);
                }
                // We request true-colour; the map is read and ignored.
                Ok((State::MessageType, Some(total)))
            }
            State::CutText => {
                if !self.need(b, 7) {
                    wait!(State::CutText);
                }
                let len = be32(&b[3..]);
                check_limit("cut text", u64::from(len), u64::from(self.cfg.max_cut_text))?;
                let total = 7 + len as usize;
                if !self.need(b, total) {
                    wait!(State::CutText);
                }
                self.events.push_back(Event::CutText(latin1(&b[7..total])));
                Ok((State::MessageType, Some(total)))
            }
            State::Audio => {
                // 3 bytes of padding, u32 length, packet
                if !self.need(b, 7) {
                    wait!(State::Audio);
                }
                let len = be32(&b[3..]);
                check_limit(
                    "sound packet",
                    u64::from(len),
                    openvnc_codecs::audio::MAX_PACKET as u64,
                )?;
                let total = 7 + len as usize;
                if !self.need(b, total) {
                    wait!(State::Audio);
                }
                self.events.push_back(Event::Audio(b[7..total].to_vec()));
                Ok((State::MessageType, Some(total)))
            }
            State::Failed => Err(Error::Protocol("failed state".into())),
        }
    }

    fn check_choice(&self, t: u8) -> Result<()> {
        if t == security_type::VNC_AUTH && self.cfg.password.is_none() {
            return Err(Error::Protocol(
                "server requires a password (VNC Auth)".into(),
            ));
        }
        Ok(())
    }

    fn after_security_chosen(&mut self) -> State {
        if self.security == security_type::VENCRYPT {
            State::VeVersion
        } else if self.security == security_type::VNC_AUTH {
            State::VncChallenge
        } else if self.version == ProtocolVersion::V3_8 {
            State::SecurityResult
        } else {
            self.send_client_init();
            State::ServerInit
        }
    }

    fn send_client_init(&mut self) {
        self.out.push(u8::from(self.cfg.shared));
    }

    fn send_set_pixel_format(&mut self) {
        let pf = self.pf;
        self.send_pixel_format(&pf);
    }

    fn send_pixel_format(&mut self, pf: &PixelFormat) {
        self.out.extend_from_slice(&[0, 0, 0, 0]);
        self.out.extend_from_slice(&pf.to_bytes());
    }

    fn rect_done(&mut self, remaining: u16) -> State {
        let left = remaining - 1;
        if left == 0 {
            self.events.push_back(Event::UpdateComplete);
            State::MessageType
        } else {
            State::RectHeader { remaining: left }
        }
    }

    fn resize(&mut self, w: u16, h: u16) -> Result<()> {
        let max = u64::from(self.cfg.max_dimension);
        check_limit("framebuffer width", u64::from(w), max)?;
        check_limit("framebuffer height", u64::from(h), max)?;
        if self
            .fb
            .as_ref()
            .is_some_and(|f| (f.width(), f.height()) == (w, h))
        {
            return Ok(());
        }
        self.fb = Some(Framebuffer::new(w, h, self.cfg.max_fb_bytes)?);
        self.events.push_back(Event::Resized {
            width: w,
            height: h,
        });
        self.request_update(false, Rect::new(0, 0, w, h));
        Ok(())
    }

    /// Decodes the Cursor pseudo-rectangle; `None` if bytes are missing.
    fn cursor(&mut self, r: Rect, b: &[u8]) -> Result<Option<usize>> {
        check_limit("cursor width", u64::from(r.width), u64::from(MAX_CURSOR))?;
        check_limit("cursor height", u64::from(r.height), u64::from(MAX_CURSOR))?;
        let (w, h) = (usize::from(r.width), usize::from(r.height));
        let bpp = usize::from(self.pf.bits_per_pixel / 8);
        let mask_row = w.div_ceil(8);
        let total = w * h * bpp + mask_row * h;
        if !self.need(b, total) {
            return Ok(None);
        }
        let (px, mask) = b[..total].split_at(w * h * bpp);
        let mut rgba = Vec::with_capacity(w * h * 4);
        for y in 0..h {
            for x in 0..w {
                let i = (y * w + x) * bpp;
                let mut c = self.pf.to_rgba(self.pf.read_pixel(&px[i..i + bpp]));
                c[3] = if mask[y * mask_row + x / 8] & (0x80 >> (x % 8)) != 0 {
                    255
                } else {
                    0
                };
                rgba.extend(c);
            }
        }
        self.events.push_back(Event::Cursor {
            hot_x: r.x,
            hot_y: r.y,
            width: r.width,
            height: r.height,
            rgba,
        });
        Ok(Some(total))
    }

    fn send_set_encodings(&mut self) {
        self.out.extend_from_slice(&[2, 0]);
        self.out
            .extend_from_slice(&(ANNOUNCED_ENCODINGS.len() as u16).to_be_bytes());
        for e in ANNOUNCED_ENCODINGS {
            self.out.extend_from_slice(&e.to_be_bytes());
        }
    }

    /// FramebufferUpdateRequest.
    pub fn request_update(&mut self, incremental: bool, r: Rect) {
        self.out.extend_from_slice(&[3, u8::from(incremental)]);
        for v in [r.x, r.y, r.width, r.height] {
            self.out.extend_from_slice(&v.to_be_bytes());
        }
    }

    /// Incremental request for the whole framebuffer. If a format change is
    /// pending, it goes first: called at the end of an update, there is no other
    /// in flight, so the next one already arrives in the new format.
    pub fn request_incremental(&mut self) {
        let Some((w, h)) = self.fb.as_ref().map(|f| (f.width(), f.height())) else {
            return;
        };
        let r = Rect::new(0, 0, w, h);
        if let Some(pf) = self.pending_pf.take() {
            if self.format_mark {
                // updates may still be in flight in the old format (game
                // mode sends ahead): switch only at the server's mark
                self.send_pixel_format(&pf);
                self.awaiting_pf.push_back(pf);
            } else {
                self.pf = pf;
                self.send_set_pixel_format();
            }
            self.request_update(false, r);
        } else {
            self.request_update(true, r);
        }
    }

    /// Turns the ultra fast mode (8-bit color) on or off. The change is
    /// sent on the next [`Client::request_incremental`].
    pub fn set_fast(&mut self, fast: bool) {
        self.cfg.fast = fast;
        let pf = pixel_format(fast);
        // compared with the format in use or the one already on its way
        let target = self.awaiting_pf.back().copied().unwrap_or(self.pf);
        self.pending_pf = (pf != target).then_some(pf);
    }

    /// Asks for the server's sound, or stops it. Ignored by servers without.
    pub fn send_audio(&mut self, on: bool) {
        if self.audio {
            self.out.extend_from_slice(&[251, u8::from(on)]);
        }
    }

    /// Turns game mode on or off. Ignored by servers without it.
    pub fn send_game_mode(&mut self, on: bool) {
        if self.game {
            self.out
                .extend_from_slice(&[250, 0, u8::from(on), 0, 0, 0, 0, 0]);
        }
    }

    /// Relative mouse movement with the button mask (game mode).
    pub fn send_motion(&mut self, dx: i16, dy: i16, buttons: u8) {
        if self.game {
            self.out.extend_from_slice(&[250, 1, buttons, 0]);
            self.out.extend_from_slice(&dx.to_be_bytes());
            self.out.extend_from_slice(&dy.to_be_bytes());
        }
    }

    /// KeyEvent.
    pub fn send_key(&mut self, k: KeyEvent) {
        self.out.extend_from_slice(&[4, u8::from(k.down), 0, 0]);
        self.out.extend_from_slice(&k.keysym.to_be_bytes());
    }

    /// PointerEvent.
    pub fn send_pointer(&mut self, p: PointerEvent) {
        self.out.extend_from_slice(&[5, p.buttons]);
        self.out.extend_from_slice(&p.x.to_be_bytes());
        self.out.extend_from_slice(&p.y.to_be_bytes());
    }

    /// ClientCutText (characters outside Latin-1 become '?').
    pub fn send_cut_text(&mut self, text: &str) {
        let bytes: Vec<u8> = text
            .chars()
            .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
            .collect();
        let len = bytes.len().min(self.cfg.max_cut_text as usize);
        self.out.extend_from_slice(&[6, 0, 0, 0]);
        self.out.extend_from_slice(&(len as u32).to_be_bytes());
        self.out.extend_from_slice(&bytes[..len]);
    }
}

#[cfg(test)]
mod tests;
