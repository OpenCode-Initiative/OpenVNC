//! OpenVNC native protocol: framing, messages and capabilities.
//!
//! Implements the specification `docs/RFC/0001-native-protocol.md`
//! (draft 0). The core is **sans-IO**: [`encode`] serializes a
//! [`Message`] and the [`Decoder`] takes bytes in any amount and
//! returns complete messages, always validating limits before allocating.
//! The async I/O helpers live in [`io`].
//!
//! Format of each frame (big endian):
//!
//! ```text
//! Version u16 | Type u16 | Flags u16 | Length u32 | Payload[Length]
//! ```

pub mod io;

mod fsops;
pub use fsops::{FsEntry, FsOp, FsReply, MAX_FS_ENTRIES, MAX_FS_ROOTS};

use openvnc_core::{check_limit, Error, Result};

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Implemented protocol version (draft 0, unstable).
pub const PROTOCOL_VERSION: u16 = 0;

/// Header size in bytes.
pub const HEADER_LEN: usize = 10;

/// Default maximum payload size (16 MiB).
pub const DEFAULT_MAX_PAYLOAD: u32 = 16 * 1024 * 1024;

/// Maximum size of any protocol string (UTF-8 bytes).
pub const MAX_STRING: usize = 4096;

/// Maximum size of the authentication secret (OIDC ID tokens with groups
/// exceed 4 KiB).
pub const MAX_SECRET: usize = 32 * 1024;

/// Maximum number of capabilities in a HELLO message.
pub const MAX_CAPABILITIES: usize = 64;

/// Maximum number of rectangles in a FRAME_UPDATE.
pub const MAX_RECTS: usize = 4096;

/// Maximum clipboard text size (1 MiB).
pub const MAX_CLIPBOARD: usize = 1024 * 1024;

/// Maximum size of a file chunk (1 MiB).
pub const MAX_FILE_CHUNK: usize = 1024 * 1024;

/// Mask of the reserved flag bits: every bit is reserved and must be `0`.
pub const FLAG_RESERVED_MASK: u16 = 0xffff;

/// Message type codes.
pub mod msg_type {
    #![allow(missing_docs)]
    pub const CLIENT_HELLO: u16 = 0x0001;
    pub const SERVER_HELLO: u16 = 0x0002;
    pub const AUTH_REQUEST: u16 = 0x0003;
    pub const AUTH_RESULT: u16 = 0x0004;
    pub const OIDC_CONFIG: u16 = 0x0005;
    pub const DISPLAY_INFO: u16 = 0x0010;
    pub const FRAME_UPDATE: u16 = 0x0011;
    pub const FRAME_ACK: u16 = 0x0012;
    pub const INPUT_EVENT: u16 = 0x0020;
    pub const CURSOR_UPDATE: u16 = 0x0021;
    pub const CLIPBOARD: u16 = 0x0030;
    pub const FILE_OFFER: u16 = 0x0040;
    pub const FILE_ACCEPT: u16 = 0x0041;
    pub const FILE_CHUNK: u16 = 0x0042;
    pub const FILE_END: u16 = 0x0043;
    // file explorer and input lock (fsops module)
    pub const FS_REQUEST: u16 = 0x0050;
    pub const FS_RESPONSE: u16 = 0x0051;
    pub const INPUT_LOCK: u16 = 0x0060;
    pub const INPUT_LOCK_STATE: u16 = 0x0061;
    // multiple monitors on the server
    pub const SCREEN_SELECT: u16 = 0x0070;
    pub const SCREEN_INFO: u16 = 0x0071;
    // server notice to the operator (e.g. Ctrl+Alt+Del refused)
    pub const NOTICE: u16 = 0x0080;
    pub const PING: u16 = 0x00F0;
    pub const PONG: u16 = 0x00F1;
    pub const CLOSE: u16 = 0x00FF;
}

/// Negotiable capabilities. The server replies with the intersection.
pub mod capability {
    #![allow(missing_docs)]
    /// Uncompressed tiles (mandatory).
    pub const TILE_RAW: u32 = 0x0001;
    /// Tiles compressed with zlib (lossless, good for text).
    pub const TILE_ZLIB: u32 = 0x0002;
    /// Cursor separate from the image.
    pub const CURSOR: u32 = 0x0010;
    /// Text clipboard.
    pub const CLIPBOARD_TEXT: u32 = 0x0020;
    /// Basic file transfer.
    pub const FILE_TRANSFER: u32 = 0x0030;
    /// Remote file explorer (FS_REQUEST/FS_RESPONSE).
    pub const FS_EXPLORER: u32 = 0x0031;
    /// Lock of the server's local mouse and keyboard (INPUT_LOCK).
    pub const INPUT_LOCK: u32 = 0x0040;
    /// Choice of the captured monitor (SCREEN_SELECT/SCREEN_INFO).
    pub const SCREEN_SELECT: u32 = 0x0050;
    /// Server notices to the operator ([`super::Message::Notice`]).
    pub const NOTICE: u32 = 0x0060;
    /// H.264 video: full screen `encoding::H264` rectangles, continuous stream.
    pub const VIDEO_H264: u32 = 0x0100;
    /// AV1 video (reserved; not implemented yet).
    pub const VIDEO_AV1: u32 = 0x0101;
    /// SSO login through OIDC: the server sends [`super::Message::OidcConfig`]
    /// right after the `ServerHello`.
    pub const AUTH_OIDC: u32 = 0x0200;
}

/// Authentication methods.
pub mod auth_method {
    #![allow(missing_docs)]
    /// No authentication (only with explicit permission on the server).
    pub const NONE: u8 = 0;
    /// Shared password.
    pub const PASSWORD: u8 = 1;
    /// Paired device (id + token).
    pub const DEVICE: u8 = 2;
    /// SSO: `secret` is the ID token (JWT) issued by the OIDC provider.
    pub const OIDC: u8 = 3;
    /// Session ticket: `secret` is the 32-byte single-use ticket the server
    /// handed over the RFB session of the same client (pseudo-encoding
    /// `OPENVNC_TICKET`) once it was approved. Opens this channel with the
    /// approval already given; used only when the server offers it.
    pub const TICKET: u8 = 4;
}

/// Rectangle encodings in FRAME_UPDATE.
pub mod encoding {
    #![allow(missing_docs)]
    pub const RAW: u16 = 0;
    pub const ZLIB: u16 = 1;
    /// Full screen H.264 frame (Annex B); requires `capability::VIDEO_H264`.
    pub const H264: u16 = 2;
}

/// CLOSE codes.
pub mod close_code {
    #![allow(missing_docs)]
    pub const NORMAL: u16 = 0;
    pub const PROTOCOL_ERROR: u16 = 1;
    pub const AUTH_FAILED: u16 = 2;
    pub const UNSUPPORTED_VERSION: u16 = 3;
    pub const LIMIT_EXCEEDED: u16 = 4;
    pub const SERVER_SHUTDOWN: u16 = 5;
}

/// An image rectangle in FRAME_UPDATE. `data` is in the given
/// encoding; pixels are always RGBA8 after decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameRect {
    /// X.
    pub x: u16,
    /// Y.
    pub y: u16,
    /// Width.
    pub width: u16,
    /// Height.
    pub height: u16,
    /// Encoding ([`encoding`]).
    pub encoding: u16,
    /// Encoded data.
    pub data: Vec<u8>,
}

/// Input event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// Pointer: position and button mask.
    Pointer {
        /// X.
        x: u16,
        /// Y.
        y: u16,
        /// Button mask (same convention as RFB).
        buttons: u8,
    },
    /// Key (X11 keysym).
    Key {
        /// Keysym.
        keysym: u32,
        /// Pressed.
        down: bool,
    },
}

/// Protocol messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Client starts: version range, capabilities and name.
    ClientHello {
        /// Lowest accepted version.
        min_version: u16,
        /// Highest accepted version.
        max_version: u16,
        /// Offered capabilities.
        capabilities: Vec<u32>,
        /// Client name (informational).
        name: String,
    },
    /// Server replies: chosen version, accepted capabilities and allowed
    /// authentication methods.
    ServerHello {
        /// Chosen version.
        version: u16,
        /// Intersection of capabilities.
        capabilities: Vec<u32>,
        /// Accepted authentication methods.
        auth_methods: Vec<u8>,
        /// Server name.
        name: String,
    },
    /// Credentials.
    AuthRequest {
        /// Method ([`auth_method`]).
        method: u8,
        /// User or device id (empty for password).
        user: String,
        /// Secret (password or token). Never log it.
        secret: Vec<u8>,
    },
    /// OIDC provider data for the client to log in with the device
    /// authorization grant (RFC 8628). Only sent if `capability::AUTH_OIDC` was
    /// negotiated.
    OidcConfig {
        /// Issuer (`iss`), base of the `.well-known/openid-configuration` discovery.
        issuer: String,
        /// Public client id registered with the provider.
        client_id: String,
        /// Requested scopes (space separated).
        scope: String,
    },
    /// Authentication result.
    AuthResult {
        /// Accepted.
        ok: bool,
        /// Reason in case of failure.
        reason: String,
    },
    /// Remote display size (sent at the start and on every change).
    DisplayInfo {
        /// Width.
        width: u16,
        /// Height.
        height: u16,
        /// Display name.
        name: String,
    },
    /// Screen update.
    FrameUpdate {
        /// Increasing sequence.
        seq: u64,
        /// Rectangles.
        rects: Vec<FrameRect>,
    },
    /// Client acknowledgment (flow control).
    FrameAck {
        /// Last applied sequence.
        seq: u64,
    },
    /// Client input.
    InputEvent(Input),
    /// RGBA cursor with hotspot.
    CursorUpdate {
        /// Hotspot X.
        hot_x: u16,
        /// Hotspot Y.
        hot_y: u16,
        /// Width.
        width: u16,
        /// Height.
        height: u16,
        /// Pixels RGBA8 (`width * height * 4`).
        rgba: Vec<u8>,
    },
    /// Text clipboard (both directions).
    Clipboard {
        /// UTF-8 text.
        text: String,
    },
    /// File offer.
    FileOffer {
        /// Transfer id, chosen by the sender.
        id: u32,
        /// Name (without directories).
        name: String,
        /// Total size.
        size: u64,
    },
    /// Acceptance or refusal of the offer.
    FileAccept {
        /// Id.
        id: u32,
        /// Accepted.
        accept: bool,
    },
    /// File chunk.
    FileChunk {
        /// Id.
        id: u32,
        /// Offset.
        offset: u64,
        /// Data.
        data: Vec<u8>,
    },
    /// End of file with the SHA-256 of the content.
    FileEnd {
        /// Id.
        id: u32,
        /// SHA-256.
        sha256: [u8; 32],
    },
    /// Request to the file explorer.
    FsRequest {
        /// Id echoed in the reply.
        id: u32,
        /// Operation.
        op: FsOp,
    },
    /// File explorer reply.
    FsResponse {
        /// Request id.
        id: u32,
        /// Result.
        reply: FsReply,
    },
    /// Client asks to lock (or unlock) the physical mouse and keyboard
    /// of the remote computer.
    InputLock {
        /// Turn the lock on.
        on: bool,
    },
    /// Lock state reported by the server.
    InputLockState {
        /// Lock active.
        on: bool,
        /// Reason (error or remark); empty if there is nothing to say.
        reason: String,
    },
    /// Client asks for another server monitor. `index` 255 = the next one.
    ScreenSelect {
        /// Requested monitor (0 = first) or 255 for the next one.
        index: u8,
    },
    /// Current monitor and how many the server has.
    ScreenInfo {
        /// Monitor captured now.
        index: u8,
        /// Total monitors.
        count: u8,
    },
    /// Server notice to the operator (only with the `NOTICE` capability).
    Notice {
        /// Short text to show the user.
        text: String,
    },
    /// Keepalive.
    Ping {
        /// Echoed value.
        nonce: u64,
    },
    /// Keepalive reply.
    Pong {
        /// Received value.
        nonce: u64,
    },
    /// Shutdown.
    Close {
        /// Code ([`close_code`]).
        code: u16,
        /// Reason.
        reason: String,
    },
}

impl Message {
    /// Type code.
    pub fn type_code(&self) -> u16 {
        use msg_type::*;
        match self {
            Message::ClientHello { .. } => CLIENT_HELLO,
            Message::ServerHello { .. } => SERVER_HELLO,
            Message::AuthRequest { .. } => AUTH_REQUEST,
            Message::AuthResult { .. } => AUTH_RESULT,
            Message::OidcConfig { .. } => OIDC_CONFIG,
            Message::DisplayInfo { .. } => DISPLAY_INFO,
            Message::FrameUpdate { .. } => FRAME_UPDATE,
            Message::FrameAck { .. } => FRAME_ACK,
            Message::InputEvent(_) => INPUT_EVENT,
            Message::CursorUpdate { .. } => CURSOR_UPDATE,
            Message::Clipboard { .. } => CLIPBOARD,
            Message::FileOffer { .. } => FILE_OFFER,
            Message::FileAccept { .. } => FILE_ACCEPT,
            Message::FileChunk { .. } => FILE_CHUNK,
            Message::FileEnd { .. } => FILE_END,
            Message::FsRequest { .. } => FS_REQUEST,
            Message::FsResponse { .. } => FS_RESPONSE,
            Message::InputLock { .. } => INPUT_LOCK,
            Message::InputLockState { .. } => INPUT_LOCK_STATE,
            Message::ScreenSelect { .. } => SCREEN_SELECT,
            Message::ScreenInfo { .. } => SCREEN_INFO,
            Message::Notice { .. } => NOTICE,
            Message::Ping { .. } => PING,
            Message::Pong { .. } => PONG,
            Message::Close { .. } => CLOSE,
        }
    }
}

// ---------------------------------------------------------------- writing

struct W(Vec<u8>);

impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes16(&mut self, b: &[u8]) -> Result<()> {
        self.bytes16_max(b, MAX_STRING)
    }
    fn bytes16_max(&mut self, b: &[u8], max: usize) -> Result<()> {
        check_limit("string", b.len() as u64, max as u64)?;
        self.u16(b.len() as u16);
        self.0.extend_from_slice(b);
        Ok(())
    }
    fn str(&mut self, s: &str) -> Result<()> {
        self.bytes16(s.as_bytes())
    }
    fn bytes32(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
    }
}

fn encode_payload(m: &Message) -> Result<Vec<u8>> {
    let mut w = W(Vec::new());
    match m {
        Message::ClientHello {
            min_version,
            max_version,
            capabilities,
            name,
        } => {
            if min_version > max_version {
                return Err(Error::Protocol("inverted version range".into()));
            }
            w.u16(*min_version);
            w.u16(*max_version);
            check_limit(
                "capabilities",
                capabilities.len() as u64,
                MAX_CAPABILITIES as u64,
            )?;
            w.u16(capabilities.len() as u16);
            for c in capabilities {
                w.u32(*c);
            }
            w.str(name)?;
        }
        Message::ServerHello {
            version,
            capabilities,
            auth_methods,
            name,
        } => {
            w.u16(*version);
            check_limit(
                "capabilities",
                capabilities.len() as u64,
                MAX_CAPABILITIES as u64,
            )?;
            w.u16(capabilities.len() as u16);
            for c in capabilities {
                w.u32(*c);
            }
            check_limit("auth methods", auth_methods.len() as u64, 16)?;
            w.u8(auth_methods.len() as u8);
            for a in auth_methods {
                w.u8(*a);
            }
            w.str(name)?;
        }
        Message::AuthRequest {
            method,
            user,
            secret,
        } => {
            w.u8(*method);
            w.str(user)?;
            w.bytes16_max(secret, MAX_SECRET)?;
        }
        Message::AuthResult { ok, reason } => {
            w.u8(u8::from(*ok));
            w.str(reason)?;
        }
        Message::OidcConfig {
            issuer,
            client_id,
            scope,
        } => {
            w.str(issuer)?;
            w.str(client_id)?;
            w.str(scope)?;
        }
        Message::DisplayInfo {
            width,
            height,
            name,
        } => {
            w.u16(*width);
            w.u16(*height);
            w.str(name)?;
        }
        Message::FrameUpdate { seq, rects } => {
            w.u64(*seq);
            check_limit("rects", rects.len() as u64, MAX_RECTS as u64)?;
            w.u16(rects.len() as u16);
            for r in rects {
                w.u16(r.x);
                w.u16(r.y);
                w.u16(r.width);
                w.u16(r.height);
                w.u16(r.encoding);
                w.bytes32(&r.data);
            }
        }
        Message::FrameAck { seq } => w.u64(*seq),
        Message::InputEvent(Input::Pointer { x, y, buttons }) => {
            w.u8(0);
            w.u16(*x);
            w.u16(*y);
            w.u8(*buttons);
        }
        Message::InputEvent(Input::Key { keysym, down }) => {
            w.u8(1);
            w.u32(*keysym);
            w.u8(u8::from(*down));
        }
        Message::CursorUpdate {
            hot_x,
            hot_y,
            width,
            height,
            rgba,
        } => {
            let need = u64::from(*width) * u64::from(*height) * 4;
            if rgba.len() as u64 != need {
                return Err(Error::Protocol("cursor: rgba size".into()));
            }
            check_limit("cursor", u64::from((*width).max(*height)), 256)?;
            w.u16(*hot_x);
            w.u16(*hot_y);
            w.u16(*width);
            w.u16(*height);
            w.0.extend_from_slice(rgba);
        }
        Message::Clipboard { text } => {
            check_limit("clipboard", text.len() as u64, MAX_CLIPBOARD as u64)?;
            w.bytes32(text.as_bytes());
        }
        Message::FileOffer { id, name, size } => {
            sanitize_file_name(name)?;
            w.u32(*id);
            w.str(name)?;
            w.u64(*size);
        }
        Message::FileAccept { id, accept } => {
            w.u32(*id);
            w.u8(u8::from(*accept));
        }
        Message::FileChunk { id, offset, data } => {
            check_limit("file chunk", data.len() as u64, MAX_FILE_CHUNK as u64)?;
            w.u32(*id);
            w.u64(*offset);
            w.bytes32(data);
        }
        Message::FileEnd { id, sha256 } => {
            w.u32(*id);
            w.0.extend_from_slice(sha256);
        }
        Message::FsRequest { id, op } => {
            w.u32(*id);
            fsops::encode_op(&mut w, op)?;
        }
        Message::FsResponse { id, reply } => {
            w.u32(*id);
            fsops::encode_reply(&mut w, reply)?;
        }
        Message::InputLock { on } => w.u8(u8::from(*on)),
        Message::ScreenSelect { index } => w.u8(*index),
        Message::ScreenInfo { index, count } => {
            w.u8(*index);
            w.u8(*count);
        }
        Message::InputLockState { on, reason } => {
            w.u8(u8::from(*on));
            w.str(reason)?;
        }
        Message::Notice { text } => w.str(text)?,
        Message::Ping { nonce } | Message::Pong { nonce } => w.u64(*nonce),
        Message::Close { code, reason } => {
            w.u16(*code);
            w.str(reason)?;
        }
    }
    Ok(w.0)
}

/// Serializes a message with a header, honoring `max_payload`.
pub fn encode_with_limit(m: &Message, max_payload: u32) -> Result<Vec<u8>> {
    let payload = encode_payload(m)?;
    check_limit("payload", payload.len() as u64, u64::from(max_payload))?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(&m.type_code().to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Serializes a message with the default limit.
pub fn encode(m: &Message) -> Result<Vec<u8>> {
    encode_with_limit(m, DEFAULT_MAX_PAYLOAD)
}

// ---------------------------------------------------------------- reading

struct R<'a> {
    b: &'a [u8],
}

fn short() -> Error {
    Error::Protocol("short payload".into())
}

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(short());
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_be_bytes(a))
    }
    fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(Error::Protocol(format!("invalid boolean: {v}"))),
        }
    }
    fn bytes16(&mut self) -> Result<Vec<u8>> {
        self.bytes16_max(MAX_STRING)
    }
    fn bytes16_max(&mut self, max: usize) -> Result<Vec<u8>> {
        let n = usize::from(self.u16()?);
        check_limit("string", n as u64, max as u64)?;
        Ok(self.take(n)?.to_vec())
    }
    fn str(&mut self) -> Result<String> {
        String::from_utf8(self.bytes16()?).map_err(|_| Error::Protocol("invalid UTF-8".into()))
    }
    fn bytes32(&mut self, max: usize) -> Result<Vec<u8>> {
        let n = self.u32()? as usize;
        check_limit("bytes", n as u64, max as u64)?;
        Ok(self.take(n)?.to_vec())
    }
    fn done(&self) -> Result<()> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(Error::Protocol("trailing bytes in payload".into()))
        }
    }
}

/// Decodes a payload already split from the header.
pub fn decode_payload(ty: u16, payload: &[u8]) -> Result<Message> {
    use msg_type::*;
    let mut r = R { b: payload };
    let m = match ty {
        CLIENT_HELLO => {
            let min_version = r.u16()?;
            let max_version = r.u16()?;
            let n = usize::from(r.u16()?);
            check_limit("capabilities", n as u64, MAX_CAPABILITIES as u64)?;
            let mut capabilities = Vec::with_capacity(n);
            for _ in 0..n {
                capabilities.push(r.u32()?);
            }
            let name = r.str()?;
            if min_version > max_version {
                return Err(Error::Protocol("inverted version range".into()));
            }
            Message::ClientHello {
                min_version,
                max_version,
                capabilities,
                name,
            }
        }
        SERVER_HELLO => {
            let version = r.u16()?;
            let n = usize::from(r.u16()?);
            check_limit("capabilities", n as u64, MAX_CAPABILITIES as u64)?;
            let mut capabilities = Vec::with_capacity(n);
            for _ in 0..n {
                capabilities.push(r.u32()?);
            }
            let na = usize::from(r.u8()?);
            check_limit("auth methods", na as u64, 16)?;
            let auth_methods = r.take(na)?.to_vec();
            let name = r.str()?;
            Message::ServerHello {
                version,
                capabilities,
                auth_methods,
                name,
            }
        }
        AUTH_REQUEST => Message::AuthRequest {
            method: r.u8()?,
            user: r.str()?,
            secret: r.bytes16_max(MAX_SECRET)?,
        },
        AUTH_RESULT => Message::AuthResult {
            ok: r.bool()?,
            reason: r.str()?,
        },
        OIDC_CONFIG => Message::OidcConfig {
            issuer: r.str()?,
            client_id: r.str()?,
            scope: r.str()?,
        },
        DISPLAY_INFO => Message::DisplayInfo {
            width: r.u16()?,
            height: r.u16()?,
            name: r.str()?,
        },
        FRAME_UPDATE => {
            let seq = r.u64()?;
            let n = usize::from(r.u16()?);
            check_limit("rects", n as u64, MAX_RECTS as u64)?;
            let mut rects = Vec::with_capacity(n.min(256));
            for _ in 0..n {
                let x = r.u16()?;
                let y = r.u16()?;
                let width = r.u16()?;
                let height = r.u16()?;
                let encoding = r.u16()?;
                let data = r.bytes32(DEFAULT_MAX_PAYLOAD as usize)?;
                rects.push(FrameRect {
                    x,
                    y,
                    width,
                    height,
                    encoding,
                    data,
                });
            }
            Message::FrameUpdate { seq, rects }
        }
        FRAME_ACK => Message::FrameAck { seq: r.u64()? },
        INPUT_EVENT => match r.u8()? {
            0 => Message::InputEvent(Input::Pointer {
                x: r.u16()?,
                y: r.u16()?,
                buttons: r.u8()?,
            }),
            1 => Message::InputEvent(Input::Key {
                keysym: r.u32()?,
                down: r.bool()?,
            }),
            k => return Err(Error::Protocol(format!("unknown input type: {k}"))),
        },
        CURSOR_UPDATE => {
            let hot_x = r.u16()?;
            let hot_y = r.u16()?;
            let width = r.u16()?;
            let height = r.u16()?;
            check_limit("cursor", u64::from(width.max(height)), 256)?;
            let n = usize::from(width) * usize::from(height) * 4;
            Message::CursorUpdate {
                hot_x,
                hot_y,
                width,
                height,
                rgba: r.take(n)?.to_vec(),
            }
        }
        CLIPBOARD => {
            let b = r.bytes32(MAX_CLIPBOARD)?;
            Message::Clipboard {
                text: String::from_utf8(b)
                    .map_err(|_| Error::Protocol("clipboard: invalid UTF-8".into()))?,
            }
        }
        FILE_OFFER => {
            let id = r.u32()?;
            let name = r.str()?;
            let size = r.u64()?;
            Message::FileOffer {
                id,
                name: sanitize_file_name(&name)?,
                size,
            }
        }
        FILE_ACCEPT => Message::FileAccept {
            id: r.u32()?,
            accept: r.bool()?,
        },
        FILE_CHUNK => Message::FileChunk {
            id: r.u32()?,
            offset: r.u64()?,
            data: r.bytes32(MAX_FILE_CHUNK)?,
        },
        FILE_END => {
            let id = r.u32()?;
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(r.take(32)?);
            Message::FileEnd { id, sha256 }
        }
        FS_REQUEST => Message::FsRequest {
            id: r.u32()?,
            op: fsops::decode_op(&mut r)?,
        },
        FS_RESPONSE => Message::FsResponse {
            id: r.u32()?,
            reply: fsops::decode_reply(&mut r)?,
        },
        INPUT_LOCK => Message::InputLock { on: r.bool()? },
        SCREEN_SELECT => Message::ScreenSelect { index: r.u8()? },
        SCREEN_INFO => Message::ScreenInfo {
            index: r.u8()?,
            count: r.u8()?,
        },
        INPUT_LOCK_STATE => Message::InputLockState {
            on: r.bool()?,
            reason: r.str()?,
        },
        NOTICE => Message::Notice { text: r.str()? },
        PING => Message::Ping { nonce: r.u64()? },
        PONG => Message::Pong { nonce: r.u64()? },
        CLOSE => Message::Close {
            code: r.u16()?,
            reason: r.str()?,
        },
        t => return Err(Error::Protocol(format!("unknown message type: {t:#06x}"))),
    };
    r.done()?;
    Ok(m)
}

/// Rejects file names with directories, `..`, empty or with control characters.
/// Also rejects, on any platform, names that Windows treats
/// specially: reserved devices (`CON`, `NUL`, `COM1`, `LPT1`...,
/// with or without an extension), names ending in `.` or a space and the characters
/// `<>"|?*`.
pub fn sanitize_file_name(name: &str) -> Result<String> {
    let bad = name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
        || name.chars().any(char::is_control)
        || name.ends_with(['.', ' '])
        || is_windows_reserved(name);
    if bad {
        return Err(Error::Protocol("invalid file name".into()));
    }
    Ok(name.to_string())
}

/// Reserved Windows device name (ignores case, extension and
/// spaces before the dot, as Windows itself does).
fn is_windows_reserved(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let up = stem.to_uppercase();
    if matches!(
        up.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let mut it = up.chars();
    let prefix: String = it.by_ref().take(3).collect();
    if prefix != "COM" && prefix != "LPT" {
        return false;
    }
    let rest: Vec<char> = it.collect();
    matches!(rest.as_slice(), [c] if c.is_ascii_digit() || matches!(c, '\u{b9}' | '\u{b2}' | '\u{b3}'))
}

/// Incremental decoder (sans-IO).
#[derive(Debug)]
pub struct Decoder {
    buf: Vec<u8>,
    /// Start of the unread bytes in `buf` (consumed bytes are dropped in
    /// bulk, so many buffered messages decode in linear time).
    pos: usize,
    max_payload: u32,
}

impl Default for Decoder {
    fn default() -> Self {
        Decoder::new(DEFAULT_MAX_PAYLOAD)
    }
}

/// Decoded header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Version.
    pub version: u16,
    /// Type.
    pub ty: u16,
    /// Flags (must be zero in v0).
    pub flags: u16,
    /// Payload size.
    pub length: u32,
}

/// Reads and validates a header.
pub fn parse_header(b: &[u8; HEADER_LEN], max_payload: u32) -> Result<Header> {
    let h = Header {
        version: u16::from_be_bytes([b[0], b[1]]),
        ty: u16::from_be_bytes([b[2], b[3]]),
        flags: u16::from_be_bytes([b[4], b[5]]),
        length: u32::from_be_bytes([b[6], b[7], b[8], b[9]]),
    };
    if h.version != PROTOCOL_VERSION {
        return Err(Error::Unsupported(format!(
            "protocol version {} (expected {PROTOCOL_VERSION})",
            h.version
        )));
    }
    if h.flags & FLAG_RESERVED_MASK != 0 {
        return Err(Error::Protocol(format!("reserved flags: {:#06x}", h.flags)));
    }
    check_limit("payload", u64::from(h.length), u64::from(max_payload))?;
    Ok(h)
}

impl Decoder {
    /// Creates with a payload limit.
    pub fn new(max_payload: u32) -> Self {
        Decoder {
            buf: Vec::new(),
            pos: 0,
            max_payload,
        }
    }

    /// Appends received bytes.
    pub fn feed(&mut self, data: &[u8]) {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(data);
    }

    /// Bytes not consumed yet.
    pub fn buffered(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Next complete message, if any. Errors are fatal for the
    /// connection: the caller must send CLOSE and disconnect.
    pub fn next_message(&mut self) -> Result<Option<Message>> {
        let rest = &self.buf[self.pos..];
        if rest.len() < HEADER_LEN {
            return Ok(None);
        }
        let mut hb = [0u8; HEADER_LEN];
        hb.copy_from_slice(&rest[..HEADER_LEN]);
        let h = parse_header(&hb, self.max_payload)?;
        let total = HEADER_LEN + h.length as usize;
        if rest.len() < total {
            return Ok(None);
        }
        let m = decode_payload(h.ty, &rest[HEADER_LEN..total]);
        self.pos += total;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        m.map(Some)
    }
}

/// Intersection of capabilities preserving the client's order.
pub fn negotiate_capabilities(client: &[u32], server: &[u32]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    for c in client {
        if server.contains(c) && !out.contains(c) {
            out.push(*c);
        }
    }
    out
}

/// Chooses the version: the highest in common, or `None`.
pub fn negotiate_version(min: u16, max: u16) -> Option<u16> {
    (min..=max)
        .contains(&PROTOCOL_VERSION)
        .then_some(PROTOCOL_VERSION)
}

#[cfg(test)]
mod tests;
