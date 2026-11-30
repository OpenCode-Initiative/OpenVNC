//! OpenVNC native protocol (RFC 0001) over QUIC, with a TCP+TLS fallback
//! on the same port.
//!
//! On QUIC each logical channel is its own stream (control, input,
//! graphics); on TCP+TLS all messages share the stream. Both transports
//! feed the same session: readers push messages into an input queue and
//! writers drain the output queues.

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::{bail, Context as _};
use openvnc_core::{KeyEvent, PointerEvent, Rect};
use openvnc_framebuffer::Framebuffer;
use openvnc_protocol::io::{read_message, write_message};
use openvnc_protocol::{
    auth_method, capability, close_code, encoding, FrameRect, Input as NInput, Message,
    DEFAULT_MAX_PAYLOAD, MAX_RECTS, PROTOCOL_VERSION,
};
use openvnc_security::pairing::Verdict;
use openvnc_transport::quic;
use openvnc_transport::tls::TlsAcceptor;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::{diff, Frame, Input, Shared};

/// Frames sent without acknowledgment (flow control).
const WINDOW: u64 = 2;
/// Tile side for the full frame.
const TILE: u16 = 64;
/// Maximum time for hello + authentication.
/// With no changes for this long after video, the screen is resent lossless.
const REFINE_AFTER: std::time::Duration = std::time::Duration::from_millis(300);
/// Percentage of the screen that must change to use video.
#[cfg(feature = "h264")]
const VIDEO_THRESHOLD_PCT: u64 = 25;
/// H.264 target bitrate in bit/s.
#[cfg(feature = "h264")]
const VIDEO_BITRATE: u32 = 8_000_000;

/// H.264 video state of a session.
struct Video {
    #[cfg_attr(not(feature = "h264"), allow(dead_code))]
    enabled: bool,
    /// The client has a lossy image not yet refined.
    lossy: bool,
    #[cfg(feature = "h264")]
    enc: Option<openvnc_codecs::video::H264Encoder>,
}

impl Video {
    fn new(enabled: bool) -> Self {
        Video {
            enabled: enabled && cfg!(feature = "h264"),
            lossy: false,
            #[cfg(feature = "h264")]
            enc: None,
        }
    }

    /// Decides whether the change goes as video. Returns the full-screen H.264
    /// rectangle, or `None` to continue with lossless tiles.
    #[cfg(feature = "h264")]
    fn frame(
        &mut self,
        fb: &Framebuffer,
        rects: &[Rect],
        resized: bool,
    ) -> anyhow::Result<Option<FrameRect>> {
        use openvnc_codecs::video::{supported, H264Encoder};
        if resized {
            self.enc = None;
        }
        if !self.enabled || resized || rects.is_empty() {
            return Ok(None);
        }
        let (w, h) = (fb.width(), fb.height());
        let dirty: u64 = rects
            .iter()
            .map(|r| u64::from(r.width) * u64::from(r.height))
            .sum();
        let total = u64::from(w) * u64::from(h);
        if !supported(w, h) || dirty * 100 < total * VIDEO_THRESHOLD_PCT {
            return Ok(None);
        }
        let enc = match &mut self.enc {
            Some(e) if e.size() == (w, h) => e,
            slot => slot.insert(H264Encoder::new(w, h, VIDEO_BITRATE)?),
        };
        let (data, _key) = enc.encode(&extract(fb, Rect::new(0, 0, w, h)))?;
        self.lossy = true;
        Ok(Some(FrameRect {
            x: 0,
            y: 0,
            width: w,
            height: h,
            encoding: encoding::H264,
            data,
        }))
    }

    #[cfg(not(feature = "h264"))]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    fn frame(&mut self, _: &Framebuffer, _: &[Rect], _: bool) -> anyhow::Result<Option<FrameRect>> {
        Ok(None)
    }
}

/// Maximum payload accepted before authentication (limits memory of
/// anonymous clients).
const PREAUTH_MAX_PAYLOAD: u32 = 64 * 1024;

/// Turns on the normal payload limit after authentication.
type AuthFlag = Arc<std::sync::atomic::AtomicBool>;

/// Native listeners already bound.
pub struct Listeners {
    endpoint: quinn::Endpoint,
    tcp: TcpListener,
    acceptor: TlsAcceptor,
}

impl Listeners {
    /// Effective address (UDP and TCP use the same port).
    pub fn local_addr(&self) -> anyhow::Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }
}

/// Binds QUIC (UDP) on `addr` and TCP+TLS on the same port.
pub async fn bind(addr: SocketAddr, cfg: &crate::Config) -> anyhow::Result<Listeners> {
    let id = crate::identity(cfg)?;
    let endpoint = quic::server_endpoint(addr, &id).context("binding QUIC")?;
    let real = endpoint.local_addr()?;
    let tcp = TcpListener::bind(real)
        .await
        .with_context(|| format!("binding native TCP+TLS on {real}"))?;
    tracing::info!(addr = %real, fingerprint = %id.fingerprint(), "native protocol (QUIC + TCP/TLS)");
    Ok(Listeners {
        endpoint,
        tcp,
        acceptor: id.acceptor()?,
    })
}

/// Accepts connections on both transports until the endpoint closes.
pub async fn serve(l: Listeners, sh: Arc<Shared>) {
    let Listeners {
        endpoint,
        tcp,
        acceptor,
    } = l;
    let sh2 = sh.clone();
    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok((sock, peer)) = tcp.accept().await else {
                continue;
            };
            if !sh2.cfg.peer_allowed(peer.ip()) {
                tracing::warn!(%peer, "outside the local network; refused (native)");
                sh2.audit.record(
                    "rejected",
                    &[("peer", &peer.to_string()), ("reason", "lan_only")],
                );
                continue;
            }
            if sh2
                .lockout
                .blocked(peer.ip(), std::time::Instant::now())
                .is_some()
            {
                sh2.audit.record(
                    "rejected",
                    &[("peer", &peer.to_string()), ("reason", "lockout")],
                );
                continue;
            }
            let _ = sock.set_nodelay(true);
            let acc = acceptor.clone();
            let sh = sh2.clone();
            tokio::spawn(async move {
                // single deadline: TLS + handshake + authentication
                let deadline = tokio::time::Instant::now() + crate::AUTH_TIMEOUT;
                let Some(_slot) = Slot::take(&sh, &peer.to_string(), peer.ip()) else {
                    return;
                };
                let tls = match tokio::time::timeout_at(deadline, acc.accept(sock)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::info!(%peer, "native TLS failed: {e}");
                        return;
                    }
                    Err(_) => {
                        tracing::info!(%peer, "native TLS: timeout");
                        return;
                    }
                };
                let (r, w) = tokio::io::split(tls);
                let (in_tx, in_rx) = mpsc::channel(256);
                let (out_tx, out_rx) = mpsc::channel(64);
                let authed = AuthFlag::default();
                tokio::spawn(reader(r, in_tx, authed.clone()));
                let wt = tokio::spawn(writer(w, out_rx));
                run_session(
                    &sh,
                    &peer.to_string(),
                    "tcp-tls",
                    deadline,
                    &authed,
                    in_rx,
                    out_tx.clone(),
                    out_tx,
                )
                .await;
                let _ = wt.await;
            });
        }
    });
    loop {
        let s = match quic::accept(&endpoint).await {
            Ok(Some(s)) => s,
            Ok(None) => break,
            Err(e) => {
                tracing::info!("QUIC: connection refused: {e}");
                continue;
            }
        };
        let sh = sh.clone();
        tokio::spawn(async move {
            let addr = s.connection.remote_address();
            let peer = addr.to_string();
            if !sh.cfg.peer_allowed(addr.ip()) {
                tracing::warn!(%peer, "outside the local network; refused (quic)");
                sh.audit
                    .record("rejected", &[("peer", &peer), ("reason", "lan_only")]);
                s.connection
                    .close(5u32.into(), b"outside the local network");
                return;
            }
            if sh
                .lockout
                .blocked(addr.ip(), std::time::Instant::now())
                .is_some()
            {
                sh.audit
                    .record("rejected", &[("peer", &peer), ("reason", "lockout")]);
                s.connection.close(5u32.into(), b"temporarily blocked");
                return;
            }
            let deadline = tokio::time::Instant::now() + crate::AUTH_TIMEOUT;
            let Some(_slot) = Slot::take(&sh, &peer, addr.ip()) else {
                s.connection.close(4u32.into(), b"client limit");
                return;
            };
            let (in_tx, in_rx) = mpsc::channel(256);
            let (ctrl_tx, ctrl_rx) = mpsc::channel(16);
            let (gfx_tx, gfx_rx) = mpsc::channel(8);
            let authed = AuthFlag::default();
            tokio::spawn(reader(s.control.recv, in_tx.clone(), authed.clone()));
            tokio::spawn(reader(s.input.recv, in_tx.clone(), authed.clone()));
            tokio::spawn(reader(s.graphics.recv, in_tx, authed.clone()));
            let wc = tokio::spawn(writer(s.control.send, ctrl_rx));
            let wg = tokio::spawn(writer(s.graphics.send, gfx_rx));
            run_session(
                &sh, &peer, "quic", deadline, &authed, in_rx, ctrl_tx, gfx_tx,
            )
            .await;
            let _ = wc.await;
            let _ = wg.await;
            s.connection.close(0u32.into(), b"end");
        });
    }
    tcp_task.abort();
}

/// Reserves a slot in the client limit and in the per-IP limit; releases it
/// on drop.
struct Slot<'a>(&'a Shared, #[allow(dead_code)] crate::IpSlot);

impl<'a> Slot<'a> {
    fn take(sh: &'a Shared, peer: &str, ip: std::net::IpAddr) -> Option<Self> {
        let Some(ip_slot) = sh.per_ip.take(ip) else {
            tracing::warn!(%peer, "per-IP connection limit; refused (native)");
            sh.audit
                .record("rejected", &[("peer", peer), ("reason", "max_per_ip")]);
            return None;
        };
        if sh.clients.fetch_add(1, Ordering::SeqCst) >= sh.cfg.max_clients {
            sh.clients.fetch_sub(1, Ordering::SeqCst);
            tracing::warn!(%peer, "client limit; refused (native)");
            sh.audit
                .record("rejected", &[("peer", peer), ("reason", "max_clients")]);
            return None;
        }
        crate::tray::CLIENTS.fetch_add(1, Ordering::Relaxed);
        Some(Slot(sh, ip_slot))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.clients.fetch_sub(1, Ordering::SeqCst);
        crate::tray::CLIENTS.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn reader<R: AsyncRead + Unpin>(r: R, tx: mpsc::Sender<Message>, authed: AuthFlag) {
    use tokio::io::AsyncBufReadExt as _;
    let mut r = tokio::io::BufReader::new(r);
    loop {
        // waits for data to arrive before picking the limit: the frame that
        // comes right after the AuthResult already uses the normal limit
        match r.fill_buf().await {
            Ok([]) | Err(_) => break,
            Ok(_) => {}
        }
        // before authenticating, only accepts small frames
        let max = if authed.load(Ordering::Acquire) {
            DEFAULT_MAX_PAYLOAD
        } else {
            PREAUTH_MAX_PAYLOAD
        };
        let Ok(m) = read_message(&mut r, max).await else {
            break;
        };
        if tx.send(m).await.is_err() {
            break;
        }
    }
}

async fn writer<W: AsyncWrite + Unpin>(mut w: W, mut rx: mpsc::Receiver<Message>) {
    while let Some(m) = rx.recv().await {
        if write_message(&mut w, &m, DEFAULT_MAX_PAYLOAD)
            .await
            .is_err()
        {
            break;
        }
    }
    let _ = tokio::io::AsyncWriteExt::shutdown(&mut w).await;
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    sh: &Shared,
    peer: &str,
    transport: &str,
    deadline: tokio::time::Instant,
    authed: &AuthFlag,
    inbox: mpsc::Receiver<Message>,
    ctrl: mpsc::Sender<Message>,
    gfx: mpsc::Sender<Message>,
) {
    tracing::info!(%peer, transport, "native: connected");
    sh.audit
        .record("connect", &[("peer", peer), ("transport", transport)]);
    match session(sh, peer, deadline, authed, inbox, &ctrl, &gfx).await {
        Ok(()) => {
            tracing::info!(%peer, "native: disconnected");
            sh.audit.record("disconnect", &[("peer", peer)]);
        }
        Err(e) => {
            tracing::info!(%peer, "native: disconnected: {e:#}");
            sh.audit.record(
                "disconnect",
                &[("peer", peer), ("error", &format!("{e:#}"))],
            );
        }
    }
}

/// Authentication methods offered by the configuration.
fn methods(sh: &Shared) -> Vec<u8> {
    let mut m = Vec::new();
    // require_central: only the central server ticket
    if sh.cfg.require_central {
        if sh.oidc.is_some() {
            m.push(auth_method::OIDC);
        }
        return m;
    }
    if sh.password.is_some() || sh.cfg.password_hash.is_some() || sh.cfg.ext_auth().is_some() {
        m.push(auth_method::PASSWORD);
    }
    if sh.devices.is_some() {
        m.push(auth_method::DEVICE);
    }
    if sh.oidc.is_some() {
        m.push(auth_method::OIDC);
    }
    if sh.cfg.allow_no_auth || sh.cfg.allow_attended {
        m.push(auth_method::NONE);
    }
    // the second channel of a session approved over RFB
    if sh.cfg.allow_attended {
        m.push(auth_method::TICKET);
    }
    m
}

/// Constant-time comparison for the given length.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Session permissions coming from the central server ticket. Without a
/// central ticket (`perms: None`), everything the local configuration
/// allows applies.
#[derive(Debug, Clone, Default)]
struct SessionPerms {
    perms: Option<Vec<String>>,
    ask: Option<bool>,
}

impl SessionPerms {
    fn has(&self, p: &str) -> bool {
        self.perms.as_ref().is_none_or(|v| v.iter().any(|x| x == p))
    }

    fn label(&self) -> String {
        match &self.perms {
            Some(v) => v.join(","),
            None => "local".into(),
        }
    }
}

/// Checks the credentials and returns the effective user. `Err` carries the
/// reason (without the secret).
fn check_auth(
    sh: &Shared,
    peer: &str,
    method: u8,
    user: &str,
    secret: &[u8],
) -> Result<(String, SessionPerms), String> {
    if !methods(sh).contains(&method) {
        if sh.cfg.require_central {
            sh.audit.record(
                "rejected",
                &[
                    ("peer", peer),
                    ("reason", "require_central"),
                    ("method", &method.to_string()),
                ],
            );
            return Err("method not allowed: require_central only accepts a central ticket".into());
        }
        return Err("method not allowed".into());
    }
    if method == auth_method::OIDC {
        let Some(v) = &sh.oidc else {
            return Err("SSO disabled".into());
        };
        return match v.verify(secret) {
            Ok(id) => {
                sh.audit
                    .record("oidc_auth", &[("peer", peer), ("user", &id.user)]);
                // with central_machine_id the ticket must carry permissions
                let perms = match (&sh.cfg.central_machine_id, id.perms) {
                    (Some(_), None) => return Err("ticket without permissions".into()),
                    (_, p) => p,
                };
                Ok((id.user, SessionPerms { perms, ask: id.ask }))
            }
            Err(e) => {
                let why = e.to_string();
                sh.audit
                    .record("oidc_auth_failed", &[("peer", peer), ("reason", &why)]);
                Err(format!("SSO refused: {why}"))
            }
        };
    }
    check_local(sh, peer, method, user, secret).map(|()| (user.to_owned(), SessionPerms::default()))
}

fn check_local(
    sh: &Shared,
    peer: &str,
    method: u8,
    user: &str,
    secret: &[u8],
) -> Result<(), String> {
    match method {
        auth_method::NONE => Ok(()),
        auth_method::PASSWORD if !user.is_empty() && user != crate::config::REMOTE_USER => {
            let Some(cmd) = sh.cfg.ext_auth() else {
                return Err("user accounts disabled (no auth_command)".into());
            };
            let t = std::time::Duration::from_secs(sh.cfg.auth_timeout_secs);
            let r = crate::extauth::check(cmd, t, user, peer, secret);
            match &r {
                Ok(()) => sh
                    .audit
                    .record("user_auth", &[("peer", peer), ("user", user)]),
                Err(why) => sh.audit.record(
                    "user_auth_failed",
                    &[("peer", peer), ("user", user), ("reason", why)],
                ),
            }
            r
        }
        auth_method::PASSWORD => {
            let ok = match (&sh.cfg.password_hash, &sh.password) {
                (Some(h), _) => openvnc_security::passhash::verify(secret, h),
                (None, Some(pw)) => ct_eq(pw.as_bytes(), secret),
                (None, None) => false,
            };
            if ok {
                Ok(())
            } else {
                Err("wrong password".into())
            }
        }
        auth_method::DEVICE => {
            let Some(st) = &sh.devices else {
                return Err("pairing disabled".into());
            };
            match st.verify(user, secret) {
                Verdict::Ok => Ok(()),
                v => {
                    sh.audit.record(
                        "device_auth_failed",
                        &[("peer", peer), ("device", user), ("reason", v.as_str())],
                    );
                    Err(format!("device refused: {}", v.as_str()))
                }
            }
        }
        _ => Err("unknown method".into()),
    }
}

async fn close(ctrl: &mpsc::Sender<Message>, code: u16, reason: &str) {
    let _ = ctrl
        .send(Message::Close {
            code,
            reason: reason.into(),
        })
        .await;
}

/// Hello + authentication. Returns whether the client accepts ZLIB.
async fn handshake(
    sh: &Shared,
    peer: &str,
    inbox: &mut mpsc::Receiver<Message>,
    ctrl: &mpsc::Sender<Message>,
    authed: &AuthFlag,
) -> anyhow::Result<(
    Vec<u32>,
    bool,
    String,
    SessionPerms,
    Option<crate::tray::Approval>,
)> {
    let Some(Message::ClientHello {
        min_version,
        max_version,
        capabilities,
        name,
    }) = inbox.recv().await
    else {
        close(ctrl, close_code::PROTOCOL_ERROR, "expected CLIENT_HELLO").await;
        bail!("expected CLIENT_HELLO");
    };
    if !(min_version..=max_version).contains(&PROTOCOL_VERSION) {
        close(ctrl, close_code::UNSUPPORTED_VERSION, "unsupported version").await;
        bail!("version {min_version}..={max_version} not supported");
    }
    let mut ours = vec![capability::TILE_RAW, capability::TILE_ZLIB];
    if cfg!(feature = "h264") {
        ours.push(capability::VIDEO_H264);
    }
    if sh.cfg.files_send || sh.cfg.files_receive {
        ours.push(capability::FILE_TRANSFER);
    }
    if sh.oidc.is_some() {
        ours.push(capability::AUTH_OIDC);
    }
    if sh.cfg.files_send || sh.cfg.files_receive {
        ours.push(capability::FS_EXPLORER);
    }
    if sh.input.is_some() {
        ours.push(capability::INPUT_LOCK);
        ours.push(capability::SCREEN_SELECT);
        // notices about input (e.g. Ctrl+Alt+Del refused)
        ours.push(capability::NOTICE);
    }
    let caps: Vec<u32> = capabilities
        .iter()
        .copied()
        .filter(|c| ours.contains(c))
        .collect();
    tracing::debug!(%peer, client = %name, ?caps, "CLIENT_HELLO");
    ctrl.send(Message::ServerHello {
        version: PROTOCOL_VERSION,
        capabilities: caps.clone(),
        auth_methods: methods(sh),
        name: sh.cfg.name.clone(),
    })
    .await?;
    if caps.contains(&capability::AUTH_OIDC) {
        if let (Some(issuer), Some(client_id)) = (&sh.cfg.oidc_issuer, &sh.cfg.oidc_client_id) {
            ctrl.send(Message::OidcConfig {
                issuer: issuer.clone(),
                client_id: client_id.clone(),
                scope: match &sh.cfg.central_machine_id {
                    Some(m) => format!(
                        "{} {}{m}",
                        sh.cfg.oidc_scope,
                        openvnc_security::oidc::SCOPE_MACHINE
                    ),
                    None => sh.cfg.oidc_scope.clone(),
                },
            })
            .await?;
        }
    }
    let Some(Message::AuthRequest {
        method,
        user,
        secret,
    }) = inbox.recv().await
    else {
        close(ctrl, close_code::PROTOCOL_ERROR, "expected AUTH_REQUEST").await;
        bail!("expected AUTH_REQUEST");
    };
    // session ticket: the approval given on the RFB channel of this client
    let mut ticket = None;
    let (method, user) = if method == auth_method::TICKET && methods(sh).contains(&method) {
        ticket =
            crate::lockout::peer_ip(peer).and_then(|ip| crate::tray::redeem_ticket(ip, &secret));
        if ticket.is_none() {
            sh.audit.record(
                "auth_failed",
                &[("peer", peer), ("reason", "invalid ticket")],
            );
            // not counted for the lockout: a ticket has 256 random bits, so
            // it cannot be guessed, and a slow but honest client whose ticket
            // expired must not block its own address
            ctrl.send(Message::AuthResult {
                ok: false,
                reason: "invalid or expired session ticket".into(),
            })
            .await?;
            close(ctrl, close_code::AUTH_FAILED, "invalid session ticket").await;
            bail!("authentication: invalid session ticket");
        }
        // same rights as the unauthenticated session it came from
        (auth_method::NONE, String::new())
    } else {
        (method, user)
    };
    let checked = if method == auth_method::OIDC || sh.cfg.ext_auth().is_some() {
        // may do network calls or run a program: off the runtime threads
        tokio::task::block_in_place(|| check_auth(sh, peer, method, &user, &secret))
    } else {
        check_auth(sh, peer, method, &user, &secret)
    };
    let (user, perms) = match checked {
        Ok(u) => u,
        Err(reason) => {
            sh.audit
                .record("auth_failed", &[("peer", peer), ("reason", &reason)]);
            crate::lock_fail(sh, peer);
            ctrl.send(Message::AuthResult {
                ok: false,
                reason: reason.clone(),
            })
            .await?;
            close(ctrl, close_code::AUTH_FAILED, &reason).await;
            bail!("authentication: {reason}");
        }
    };
    sh.audit
        .record("auth_ok", &[("peer", peer), ("user", &user)]);
    // allows large frames before the client learns of the success
    authed.store(true, Ordering::Release);
    if let Some(ip) = crate::lockout::peer_ip(peer) {
        sh.lockout.success(ip);
    }
    ctrl.send(Message::AuthResult {
        ok: true,
        reason: String::new(),
    })
    .await?;
    Ok((caps, method == auth_method::NONE, user, perms, ticket))
}

async fn session(
    sh: &Shared,
    peer: &str,
    deadline: tokio::time::Instant,
    authed: &AuthFlag,
    mut inbox: mpsc::Receiver<Message>,
    ctrl: &mpsc::Sender<Message>,
    gfx: &mpsc::Sender<Message>,
) -> anyhow::Result<()> {
    let (caps, no_auth, user, perms, ticket) =
        tokio::time::timeout_at(deadline, handshake(sh, peer, &mut inbox, ctrl, authed))
            .await
            .map_err(|_| anyhow::anyhow!("handshake timeout"))??;
    // no credential, only with local authorization (allow_attended)
    if !perms.has("view") {
        sh.audit.record(
            "rejected",
            &[("peer", peer), ("reason", "no_view_permission")],
        );
        close(
            ctrl,
            close_code::AUTH_FAILED,
            "no permission to view the screen",
        )
        .await;
        bail!("ticket without view permission");
    }
    let control = perms.has("control");
    let mut input_denied = false;
    sh.audit.record(
        "session_perms",
        &[("peer", peer), ("user", &user), ("perms", &perms.label())],
    );
    // the central server may require or waive local approval
    let ask = match perms.ask {
        Some(a) => a,
        None => sh.cfg.ask_before_accept,
    } || (no_auth && !sh.cfg.allow_no_auth);
    let by_ticket = ticket.is_some();
    let approval = if by_ticket {
        // already approved on the RFB channel: no second prompt
        sh.audit
            .record("approved", &[("peer", peer), ("by", "session_ticket")]);
        ticket
    } else if ask {
        crate::tray::ask_once(&user, peer, !no_auth).await
    } else {
        None
    };
    if ask && approval.is_none() {
        sh.audit
            .record("rejected", &[("peer", peer), ("reason", "local_user")]);
        close(ctrl, close_code::AUTH_FAILED, "refused by the local user").await;
        bail!("refused by the local user");
    }
    if ask && !by_ticket {
        sh.audit
            .record("approved", &[("peer", peer), ("by", "local_user")]);
    }
    let _calm = (!sh.cfg.game_mode
        && sh.cfg.quality != crate::config::Quality::Client
        && sh.cfg.capture == crate::config::CaptureKind::Native)
        .then(crate::effects::hold);
    // in the SYSTEM helper, files only as the logged-on user (no user:
    // refused); outside it, the process token
    let file_user = crate::userctx::FileUser::for_connection();
    let files_ok = caps.contains(&capability::FILE_TRANSFER) && perms.has("files");
    let mut inbound = (files_ok && sh.cfg.files_receive).then(|| {
        openvnc_client::files::Inbound::new(
            crate::userctx::inbound_dir(
                sh.cfg.files_dir.as_deref(),
                file_user.profile(),
                sh.cfg.files_dir(),
            ),
            sh.cfg.files_max_mb.saturating_mul(1024 * 1024),
        )
    });
    let mut outbound = crate::files::Outbound::default();
    let mut offers = (files_ok && sh.cfg.files_send).then(crate::files::subscribe);
    let fsx = crate::fsexplorer::Explorer::new(
        &sh.cfg,
        caps.contains(&capability::FS_EXPLORER) && perms.has("files") && file_user.available(),
        file_user.profile(),
    );
    let lock_ok = control && sh.input.is_some() && caps.contains(&capability::INPUT_LOCK);
    // only whoever controls gets notices (they are about the input it sent)
    let mut notices =
        (control && caps.contains(&capability::NOTICE)).then(crate::notice::subscribe);
    let mut lock: Option<Locked> = None;
    let mut last_seen = std::time::Instant::now();
    let mut idle = crate::idle::Idle::new(peer, sh.cfg.idle_timeout_secs);
    let mut gate = crate::control::Gate::new(Some(user.clone()));
    let mut screens = caps
        .contains(&capability::SCREEN_SELECT)
        .then(|| sh.screens.info.clone());
    // announced after the first DISPLAY_INFO: clients expect it right after
    // AUTH_RESULT
    let mut announced = false;
    let zlib = caps.contains(&capability::TILE_ZLIB);
    let mut video = Video::new(caps.contains(&capability::VIDEO_H264));
    let mut frames = sh.frames.clone();
    let mut sent: Option<Frame> = None;
    let (mut seq, mut acked) = (0u64, 0u64);
    loop {
        if approval
            .as_ref()
            .is_some_and(crate::tray::Approval::revoked)
        {
            sh.audit
                .record("rejected", &[("peer", peer), ("reason", "local_user")]);
            close(ctrl, close_code::AUTH_FAILED, "refused by the local user").await;
            bail!("refused by the local user");
        }
        if seq - acked < WINDOW {
            let cur = frames.borrow_and_update().clone();
            if sent.as_ref().map(|s| s.gen) != Some(cur.gen) {
                let size = (cur.fb.width(), cur.fb.height());
                let resized = sent
                    .as_ref()
                    .is_none_or(|s| (s.fb.width(), s.fb.height()) != size);
                if resized {
                    ctrl.send(Message::DisplayInfo {
                        width: size.0,
                        height: size.1,
                        name: sh.cfg.name.clone(),
                    })
                    .await?;
                    if let Some(rx) = screens.as_mut().filter(|_| !announced) {
                        let (index, count) = *rx.borrow_and_update();
                        ctrl.send(Message::ScreenInfo { index, count }).await?;
                        announced = true;
                    }
                }
                let rects = match (&sent, resized) {
                    (Some(old), false) => diff::dirty_tiles(&old.fb, &cur.fb),
                    _ => grid(size.0, size.1),
                };
                if let Some(r) = video.frame(&cur.fb, &rects, resized)? {
                    seq += 1;
                    gfx.send(Message::FrameUpdate {
                        seq,
                        rects: vec![r],
                    })
                    .await?;
                } else if !rects.is_empty() {
                    for chunk in rects.chunks(MAX_RECTS) {
                        seq += 1;
                        let rects = chunk
                            .iter()
                            .map(|r| encode_rect(&cur.fb, *r, zlib))
                            .collect::<anyhow::Result<_>>()?;
                        gfx.send(Message::FrameUpdate { seq, rects }).await?;
                    }
                }
                sent = Some(cur);
            }
        }
        tokio::select! {
            m = inbox.recv() => { last_seen = std::time::Instant::now();
                // user action (frame acks and keepalives do not count)
                if !matches!(
                    m,
                    None | Some(Message::FrameAck { .. } | Message::Ping { .. } | Message::Pong { .. })
                ) {
                    idle.touch();
                }
                match m {
                None => return Ok(()),
                Some(Message::FrameAck { seq: s }) => {
                    if s > seq {
                        bail!("FRAME_ACK for a frame not sent");
                    }
                    acked = acked.max(s);
                }
                Some(Message::InputEvent(ev)) => {
                    // no control permission: view only
                    if control {
                        forward(sh, ev);
                    } else if !input_denied {
                        input_denied = true;
                        sh.audit.record("input_denied", &[("peer", peer), ("user", &user)]);
                    }
                }
                Some(Message::Ping { nonce }) => ctrl.send(Message::Pong { nonce }).await?,
                Some(Message::Pong { .. }) => {}
                Some(Message::Close { .. }) => return Ok(()),
                Some(Message::FileOffer { id, name, size }) => {
                    let r = match &mut inbound {
                        Some(i) => file_user.run(|| i.offer(id, &name, size)).and_then(|r| r),
                        None => Err("receiving files is disabled".into()),
                    };
                    match &r {
                        Ok(dest) => tracing::info!(%peer, "receiving {name} ({size} bytes) into {}", dest.display()),
                        Err(e) => tracing::info!(%peer, "refused {name}: {e}"),
                    }
                    ctrl.send(Message::FileAccept { id, accept: r.is_ok() }).await?;
                }
                Some(Message::FileChunk { id, offset, data }) => {
                    let Some(i) = &mut inbound else { bail!("FILE_CHUNK without a transfer") };
                    if let Err(e) = file_user.run(|| i.chunk(id, offset, &data)).and_then(|r| r) {
                        tracing::warn!(%peer, "file {id} discarded: {e}");
                    }
                }
                Some(Message::FileEnd { id, sha256 }) => {
                    let Some(i) = &mut inbound else { bail!("FILE_END without a transfer") };
                    match file_user.run(|| i.end(id, &sha256)).and_then(|r| r) {
                        Ok(f) => {
                            let path = f.path.display().to_string();
                            tracing::info!(%peer, "file received: {path}");
                            sh.audit.record("file_received", &[("peer", peer), ("path", &path), ("size", &f.size.to_string())]);
                        }
                        Err(e) => tracing::warn!(%peer, "file {id} discarded: {e}"),
                    }
                }
                Some(Message::FileAccept { id, accept }) => outbound.answer(id, accept, ctrl.clone()),
                Some(Message::FsRequest { id, op }) => {
                    // synchronous and on the same thread: the impersonation
                    // does not cross any await
                    let reply = tokio::task::block_in_place(|| file_user.run(|| fsx.handle(&op)))
                        .unwrap_or_else(|message| openvnc_protocol::FsReply::Error { message });
                    crate::fsexplorer::audit(&sh.audit, peer, &user, &op, &reply);
                    ctrl.send(Message::FsResponse { id, reply }).await?;
                }
                Some(Message::ScreenSelect { index }) => {
                    if control {
                        sh.screens.select(index);
                    }
                }
                Some(Message::InputLock { on }) => {
                    let reason = if !on {
                        if let Some(mut l) = lock.take() {
                            l.reason = "client";
                        }
                        String::new()
                    } else if !lock_ok {
                        "no control permission".to_string()
                    } else if lock.is_some() {
                        String::new()
                    } else {
                        match crate::inputlock::Manager::acquire(crate::inputlock::global()) {
                            Ok(h) => {
                                lock = Some(Locked {
                                    _hold: h,
                                    audit: sh.audit.clone(),
                                    peer: peer.to_string(),
                                    user: user.clone(),
                                    reason: "session ended",
                                });
                                sh.audit.record("input_lock", &[("peer", peer), ("user", &user)]);
                                String::new()
                            }
                            Err(e) => e,
                        }
                    };
                    ctrl.send(Message::InputLockState { on: lock.is_some(), reason }).await?;
                }
                Some(other) => {
                    close(ctrl, close_code::PROTOCOL_ERROR, "unexpected message").await;
                    bail!("unexpected message: type {:#06x}", other.type_code());
                }
            }},
            p = async { offers.as_mut().expect("guarded").recv().await }, if offers.is_some() => {
                match p {
                    Ok(path) => {
                        if let Some(m) = outbound.offer(path.clone()) {
                            sh.audit.record("file_offered", &[("peer", peer), ("path", &path.display().to_string())]);
                            ctrl.send(m).await?;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => offers = None,
                }
            }
            n = async { notices.as_mut().expect("guarded").recv().await }, if notices.is_some() => {
                match n {
                    Ok(text) => ctrl.send(Message::Notice { text }).await?,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => notices = None,
                }
            }
            _ = tokio::time::sleep(REFINE_AFTER), if video.lossy && seq - acked < WINDOW => {
                // movement stopped: resend the screen lossless
                video.lossy = false;
                if let Some(s) = &sent {
                    for chunk in grid(s.fb.width(), s.fb.height()).chunks(MAX_RECTS) {
                        seq += 1;
                        let rects = chunk
                            .iter()
                            .map(|r| encode_rect(&s.fb, *r, zlib))
                            .collect::<anyhow::Result<_>>()?;
                        gfx.send(Message::FrameUpdate { seq, rects }).await?;
                    }
                }
            }
            _ = tokio::time::sleep_until(crate::inputlock::idle_deadline(last_seen).into()), if lock.is_some() => {
                // stalled connection: release the local user's mouse and keyboard
                if let Some(mut l) = lock.take() {
                    l.reason = "idle";
                }
                let _ = ctrl.try_send(Message::InputLockState { on: false, reason: "released due to inactivity".into() });
            }
            r = async { screens.as_mut().expect("guarded").changed().await }, if screens.is_some() => {
                if r.is_err() {
                    screens = None;
                } else if let Some(rx) = &mut screens {
                    let (index, count) = *rx.borrow_and_update();
                    ctrl.send(Message::ScreenInfo { index, count }).await?;
                }
            }
            r = frames.changed(), if seq - acked < WINDOW => {
                if r.is_err() {
                    close(ctrl, close_code::SERVER_SHUTDOWN, "capture ended").await;
                    return Ok(());
                }
            }
            why = gate.closed() => {
                sh.audit.record("admin_disconnect", &[("peer", peer), ("user", &user), ("reason", why)]);
                close(ctrl, close_code::SERVER_SHUTDOWN, why).await;
                return Ok(());
            }
            // wakes up to notice a refusal that revoked this approval
            _ = tokio::time::sleep(std::time::Duration::from_secs(1)), if approval.is_some() => {}
            _ = tokio::time::sleep_until(idle.deadline().into()) => {
                if !idle.expired() {
                    continue;
                }
                sh.audit.record("idle_timeout", &[("peer", peer)]);
                close(ctrl, close_code::SERVER_SHUTDOWN, "ended due to inactivity").await;
                return Ok(());
            }
        }
    }
}

/// Active session lock. When released (by the client, due to inactivity or
/// because the session ended in any way) it records `input_unlock`.
struct Locked {
    _hold: crate::inputlock::Hold,
    audit: Arc<openvnc_security::audit::AuditLog>,
    peer: String,
    user: String,
    reason: &'static str,
}

impl Drop for Locked {
    fn drop(&mut self) {
        self.audit.record(
            "input_unlock",
            &[
                ("peer", &self.peer),
                ("user", &self.user),
                ("reason", self.reason),
            ],
        );
    }
}

fn forward(sh: &Shared, ev: NInput) {
    let Some(tx) = &sh.input else { return };
    let ev = match ev {
        NInput::Pointer { x, y, buttons } => Input::Pointer(PointerEvent { buttons, x, y }),
        NInput::Key { keysym, down } => Input::Key(KeyEvent { down, keysym }),
    };
    let _ = tx.send(ev);
}

/// Tiles covering the whole screen.
fn grid(w: u16, h: u16) -> Vec<Rect> {
    let mut v = Vec::new();
    let mut y = 0u16;
    while y < h {
        let th = TILE.min(h - y);
        let mut x = 0u16;
        while x < w {
            let tw = TILE.min(w - x);
            v.push(Rect::new(x, y, tw, th));
            x += tw;
        }
        y += th;
    }
    v
}

/// Extracts the rectangle as RGBA8 and encodes it.
fn extract(fb: &Framebuffer, r: Rect) -> Vec<u8> {
    let stride = fb.stride();
    let mut raw = Vec::with_capacity(usize::from(r.width) * usize::from(r.height) * 4);
    for row in r.y..r.y + r.height {
        let off = usize::from(row) * stride + usize::from(r.x) * 4;
        raw.extend_from_slice(&fb.data()[off..off + usize::from(r.width) * 4]);
    }
    raw
}

fn encode_rect(fb: &Framebuffer, r: Rect, zlib: bool) -> anyhow::Result<FrameRect> {
    let raw = extract(fb, r);
    let (enc, data) = if zlib {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(&raw)?;
        (encoding::ZLIB, z.finish()?)
    } else {
        (encoding::RAW, raw)
    };
    Ok(FrameRect {
        x: r.x,
        y: r.y,
        width: r.width,
        height: r.height,
        encoding: enc,
        data,
    })
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "h264")]
    #[test]
    fn video_only_on_large_change() {
        use openvnc_codecs::video::H264Decoder;
        let mut fb = Framebuffer::new(64, 48, 1 << 20).unwrap();
        let mut v = super::Video::new(true);
        let small = [Rect::new(0, 0, 8, 8)];
        assert!(v.frame(&fb, &small, false).unwrap().is_none());
        assert!(v.frame(&fb, &super::grid(64, 48), true).unwrap().is_none());
        for y in 0..48 {
            fb.put_rgba_row(0, y, &[[200, 10, 10, 255]; 64]);
        }
        let r = v.frame(&fb, &super::grid(64, 48), false).unwrap().unwrap();
        assert_eq!((r.encoding, r.width, r.height), (encoding::H264, 64, 48));
        assert!(v.lossy);
        let mut out = vec![0u8; 64 * 48 * 4];
        assert!(H264Decoder::new()
            .unwrap()
            .decode(&r.data, 64, 48, &mut out)
            .unwrap());
        assert!(out[0].abs_diff(200) < 12 && out[1] < 24);
    }

    use super::*;

    #[test]
    fn grid_covers_the_screen() {
        let g = grid(130, 70);
        assert_eq!(g.len(), 3 * 2);
        let area: u32 = g
            .iter()
            .map(|r| u32::from(r.width) * u32::from(r.height))
            .sum();
        assert_eq!(area, 130 * 70);
    }

    #[test]
    fn comparacao_constante() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }
}
