//! Async VNC client session.
//!
//! Runs the [`openvnc_rfb::Client`] state machine in a separate tokio
//! task, so the UI never blocks on the network. The UI sends
//! [`Command`]s, receives [`SessionEvent`]s and reads the shared frame
//! ([`SharedFrame`]) when notified.

use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use openvnc_core::{Error, KeyEvent, PointerEvent, Rect, Result};
use openvnc_framebuffer::Framebuffer;
use openvnc_rfb::{Client, Config, Event, ProtocolVersion};
use openvnc_transport::tls::{host_of, ClientTls};
use openvnc_transport::{connect_tcp, Backoff, BoxStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc as tmpsc;

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod advisory;
pub mod files;
pub mod native;
#[cfg(feature = "rdp")]
pub mod rdp;

/// Connection options.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// `host:port` address (see `openvnc_transport::parse_address`).
    pub address: String,
    /// RFB configuration (password, shared, limits).
    pub config: Config,
    /// TCP connection timeout.
    pub connect_timeout: Duration,
    /// RFB handshake timeout.
    pub handshake_timeout: Duration,
    /// Reconnect after an established session drops.
    pub reconnect: bool,
    /// Backoff policy.
    pub backoff: Backoff,
    /// TLS (VeNCrypt). `Some` implies `config.require_tls`: no fallback
    /// to a cleartext connection.
    pub tls: Option<ClientTls>,
}

impl ConnectOptions {
    /// Default options for an address.
    pub fn new(address: impl Into<String>) -> Self {
        ConnectOptions {
            address: address.into(),
            config: Config::default(),
            connect_timeout: Duration::from_secs(10),
            // > 30 s for the approval prompt on the host (ask_before_accept)
            handshake_timeout: Duration::from_secs(45),
            reconnect: true,
            backoff: Backoff::default(),
            tls: None,
        }
    }
}

type PacketFn = dyn Fn(&[u8]) + Send + Sync;

/// Receives the sound packets on the session's thread (not the interface's).
#[derive(Clone)]
pub struct AudioSink(std::sync::Arc<PacketFn>);

impl AudioSink {
    /// Sink calling `f` for each packet.
    pub fn new(f: impl Fn(&[u8]) + Send + Sync + 'static) -> Self {
        AudioSink(std::sync::Arc::new(f))
    }
}

impl std::fmt::Debug for AudioSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AudioSink")
    }
}

/// Decodes a sound packet into `(sample rate, interleaved stereo samples)`.
pub fn decode_audio(packet: &[u8]) -> Result<(u32, Vec<i16>)> {
    openvnc_codecs::audio::decode(packet)
}

/// UI commands for the session.
#[derive(Debug, Clone)]
pub enum Command {
    /// Key.
    Key(KeyEvent),
    /// Mouse.
    Pointer(PointerEvent),
    /// Local clipboard -> server.
    CutText(String),
    /// Plays the host's sound into the sink, or stops it (`None`).
    Audio(Option<AudioSink>),
    /// Turns game mode on or off (only hosts that offer it).
    GameMode(bool),
    /// Relative mouse movement and button mask (game mode).
    Motion {
        /// Horizontal movement.
        dx: i16,
        /// Vertical movement.
        dy: i16,
        /// Button mask.
        buttons: u8,
    },
    /// Turns ultra fast mode (8-bit color) on or off, without reconnecting.
    /// Ignored in the native protocol.
    SetFast(bool),
    /// Close.
    Close,
}

/// Session events for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Connected (or reconnected).
    Connected {
        /// Width.
        width: u16,
        /// Height.
        height: u16,
        /// Desktop name.
        name: String,
        /// RFB version.
        version: ProtocolVersion,
        /// Encrypted transport (VeNCrypt/TLS 1.3)?
        encrypted: bool,
        /// Legacy VNC Auth (DES) authentication was used.
        legacy_auth: bool,
    },
    /// Frame updated (see [`SharedFrame::damage`]).
    Updated,
    /// Bell.
    Bell,
    /// The host shares its sound.
    AudioAvailable,
    /// The host approved this session and handed a single-use ticket for
    /// its native channel ([`native::NativeAuth::Ticket`]).
    Ticket([u8; openvnc_codecs::encoding::TICKET_LEN]),
    /// The host knows game mode.
    Game {
        /// A full screen game was detected.
        detected: bool,
        /// Game mode is turned on there.
        enabled: bool,
    },
    /// Remote clipboard.
    CutText(String),
    /// The remote screen changed size (the shared frame was recreated).
    Resized {
        /// Width.
        width: u16,
        /// Height.
        height: u16,
    },
    /// New cursor shape (RGBA, `width * height * 4` bytes).
    Cursor {
        /// Hotspot x.
        hot_x: u16,
        /// Hotspot y.
        hot_y: u16,
        /// Width.
        width: u16,
        /// Height.
        height: u16,
        /// Pixels.
        rgba: Vec<u8>,
    },
    /// Connection lost/closed.
    Disconnected {
        /// Human-readable reason.
        reason: String,
        /// A reconnection will be attempted.
        retrying: bool,
    },
}

/// Frame shared between the network task and the UI.
#[derive(Debug, Default)]
pub struct SharedFrame {
    /// Current framebuffer (None before connecting).
    pub fb: Option<Framebuffer>,
    /// Changed regions not yet consumed by the UI.
    pub damage: Vec<Rect>,
    /// Incremented on every framebuffer reinitialization (new size).
    pub generation: u64,
}

/// Handle to a running session.
pub struct Session {
    cmd: tmpsc::UnboundedSender<Command>,
    events: mpsc::Receiver<SessionEvent>,
    frame: Arc<Mutex<SharedFrame>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session")
    }
}

impl Session {
    /// Starts the session on runtime `rt`. `notify` is called (from the
    /// network task) whenever there is a new event, to wake the UI.
    pub fn spawn(
        rt: &tokio::runtime::Handle,
        opts: ConnectOptions,
        notify: Arc<dyn Fn() + Send + Sync>,
    ) -> Session {
        let (cmd_tx, cmd_rx) = tmpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::channel();
        let frame = Arc::new(Mutex::new(SharedFrame::default()));
        let ctx = Ctx {
            ev: ev_tx,
            notify,
            frame: frame.clone(),
        };
        rt.spawn(run(opts, cmd_rx, ctx));
        Session {
            cmd: cmd_tx,
            events: ev_rx,
            frame,
        }
    }

    /// Session over RDP (IronRDP), with the same events and shared frame.
    /// Does not reconnect. Needs the `rdp` feature (ADR 0002).
    #[cfg(feature = "rdp")]
    pub fn spawn_rdp(
        rt: &tokio::runtime::Handle,
        opts: rdp::RdpOptions,
        notify: Arc<dyn Fn() + Send + Sync>,
    ) -> Session {
        let (cmd_tx, cmd_rx) = tmpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::channel();
        let frame = Arc::new(Mutex::new(SharedFrame::default()));
        let ctx = Ctx {
            ev: ev_tx,
            notify,
            frame: frame.clone(),
        };
        rt.spawn(async move {
            let reason = match rdp::run_rdp(opts, cmd_rx, &ctx).await {
                Ok(()) => "closed".to_string(),
                Err(e) => e.to_string(),
            };
            ctx.emit(SessionEvent::Disconnected {
                reason,
                retrying: false,
            });
        });
        Session {
            cmd: cmd_tx,
            events: ev_rx,
            frame,
        }
    }

    /// Session over the native protocol (TLS/QUIC), with the same events and
    /// shared frame as the RFB session. Used for OIDC SSO, which only
    /// exists in the native protocol. Does not reconnect (the token is single use).
    pub fn spawn_native(
        rt: &tokio::runtime::Handle,
        opts: native::NativeOptions,
        notify: Arc<dyn Fn() + Send + Sync>,
    ) -> Session {
        let (cmd_tx, cmd_rx) = tmpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::channel();
        let frame = Arc::new(Mutex::new(SharedFrame::default()));
        let ctx = Ctx {
            ev: ev_tx,
            notify,
            frame: frame.clone(),
        };
        rt.spawn(async move {
            let reason = match run_native(opts, cmd_rx, &ctx).await {
                Ok(()) => "closed".to_string(),
                Err(e) => e.to_string(),
            };
            ctx.emit(SessionEvent::Disconnected {
                reason,
                retrying: false,
            });
        });
        Session {
            cmd: cmd_tx,
            events: ev_rx,
            frame,
        }
    }

    /// Sends a command (ignored if the session has already ended).
    pub fn send(&self, c: Command) {
        let _ = self.cmd.send(c);
    }

    /// Next event without blocking.
    pub fn try_event(&self) -> Option<SessionEvent> {
        self.events.try_recv().ok()
    }

    /// Next event, blocking up to `timeout`.
    pub fn wait_event(&self, timeout: Duration) -> Option<SessionEvent> {
        self.events.recv_timeout(timeout).ok()
    }

    /// Shared frame.
    pub fn frame(&self) -> &Arc<Mutex<SharedFrame>> {
        &self.frame
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.cmd.send(Command::Close);
    }
}

struct Ctx {
    ev: mpsc::Sender<SessionEvent>,
    notify: Arc<dyn Fn() + Send + Sync>,
    frame: Arc<Mutex<SharedFrame>>,
}

impl Ctx {
    fn emit(&self, e: SessionEvent) {
        let _ = self.ev.send(e);
        (self.notify)();
    }
}

enum Outcome {
    Closed,
    Lost { was_connected: bool, err: Error },
}

async fn run(mut opts: ConnectOptions, mut cmds: tmpsc::UnboundedReceiver<Command>, ctx: Ctx) {
    // Only reconnects after losing a session that was actually established;
    // failures on the first connection (wrong password, unknown host) are final.
    let mut in_retry = false;
    loop {
        match session_once(&mut opts, &mut cmds, &ctx).await {
            Outcome::Closed => {
                ctx.emit(SessionEvent::Disconnected {
                    reason: "closed".into(),
                    retrying: false,
                });
                return;
            }
            Outcome::Lost { was_connected, err } => {
                if was_connected {
                    opts.backoff.reset();
                    in_retry = true;
                }
                let delay = if opts.reconnect && in_retry {
                    opts.backoff.next_delay()
                } else {
                    None
                };
                tracing::warn!(error = %err, retrying = delay.is_some(), "session lost");
                ctx.emit(SessionEvent::Disconnected {
                    reason: err.to_string(),
                    retrying: delay.is_some(),
                });
                let Some(d) = delay else { return };
                let sleep = tokio::time::sleep(d);
                tokio::pin!(sleep);
                loop {
                    tokio::select! {
                        _ = &mut sleep => break,
                        c = cmds.recv() => match c {
                            None | Some(Command::Close) => return,
                            Some(Command::SetFast(f)) => opts.config.fast = f,
                            Some(_) => {}
                        }
                    }
                }
            }
        }
    }
}

async fn session_once(
    opts: &mut ConnectOptions,
    cmds: &mut tmpsc::UnboundedReceiver<Command>,
    ctx: &Ctx,
) -> Outcome {
    let mut connected = false;
    let res = drive(opts, cmds, ctx, &mut connected).await;
    match res {
        Ok(()) => Outcome::Closed,
        Err(err) => Outcome::Lost {
            was_connected: connected,
            err,
        },
    }
}

/// How often an established RFB connection is checked.
const PROBE_EVERY: Duration = Duration::from_secs(5);

async fn drive(
    opts: &mut ConnectOptions,
    cmds: &mut tmpsc::UnboundedReceiver<Command>,
    ctx: &Ctx,
    connected: &mut bool,
) -> Result<()> {
    let mut stream: BoxStream = Box::new(connect_tcp(&opts.address, opts.connect_timeout).await?);
    let mut cfg = opts.config.clone();
    if opts.tls.is_some() {
        cfg.require_tls = true;
    }
    if cfg.require_tls && opts.tls.is_none() {
        return Err(Error::Protocol(
            "require_tls without TLS configuration".into(),
        ));
    }
    let mut client = Client::new(cfg);
    let mut start_tls = false;
    let mut buf = vec![0u8; 64 * 1024];
    let deadline = tokio::time::Instant::now() + opts.handshake_timeout;
    // A still screen means silence from the server, and its closing notice can
    // be lost (phone in the background, network change). Sending something
    // makes a closed connection answer with an error. An update request does
    // not count as user activity for the server's idle timeout.
    let mut probe = tokio::time::interval(PROBE_EVERY);
    probe.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // where the sound goes, while it is wanted
    let mut sound: Option<AudioSink> = None;
    loop {
        tokio::select! {
            _ = probe.tick() => {
                if *connected {
                    client.request_incremental();
                }
            }
            r = stream.read(&mut buf) => {
                let n = r?;
                if n == 0 {
                    return Err(Error::Io(std::io::ErrorKind::UnexpectedEof.into()));
                }
                client.feed(&buf[..n])?;
                while let Some(e) = client.poll_event() {
                    if e == Event::StartTls {
                        start_tls = true;
                    } else if let Event::Audio(packet) = e {
                        if let Some(s) = &sound {
                            (s.0)(&packet);
                        }
                    } else {
                        handle_event(e, &mut client, ctx, connected);
                    }
                }
            }
            c = cmds.recv() => match c {
                None | Some(Command::Close) => return Ok(()),
                Some(Command::SetFast(f)) => {
                    // also applies to reconnections
                    opts.config.fast = f;
                    client.set_fast(f);
                }
                Some(_) if !*connected => {}
                Some(Command::Key(k)) => client.send_key(k),
                Some(Command::Audio(sink)) => {
                    client.send_audio(sink.is_some());
                    sound = sink;
                }
                Some(Command::GameMode(on)) => client.send_game_mode(on),
                Some(Command::Motion { dx, dy, buttons }) => client.send_motion(dx, dy, buttons),
                Some(Command::Pointer(p)) => client.send_pointer(p),
                Some(Command::CutText(t)) => client.send_cut_text(&t),
            },
            _ = tokio::time::sleep_until(deadline), if !*connected => {
                return Err(Error::Protocol("handshake timeout".into()));
            }
        }
        let out = client.take_output();
        if !out.is_empty() {
            stream.write_all(&out).await?;
        }
        if std::mem::take(&mut start_tls) {
            let tls = opts.tls.as_ref().expect("checked above");
            stream.flush().await?;
            let host = host_of(&opts.address).to_string();
            let fut = tls.connect(stream, &host, &opts.address);
            stream = Box::new(
                tokio::time::timeout_at(deadline, fut)
                    .await
                    .map_err(|_| Error::Protocol("TLS handshake timeout".into()))??,
            );
            tracing::info!(subtype = ?client.tls_subtype(), "TLS 1.3 established");
            client.tls_established()?;
            while let Some(e) = client.poll_event() {
                handle_event(e, &mut client, ctx, connected);
            }
            let out = client.take_output();
            if !out.is_empty() {
                stream.write_all(&out).await?;
            }
        }
    }
}

/// Publishes the whole native framebuffer (connection or new size).
fn publish_full(ctx: &Ctx, fb: &Framebuffer) {
    let mut f = ctx.frame.lock().expect("mutex");
    f.fb = Some(fb.clone());
    f.damage = vec![Rect::new(0, 0, fb.width(), fb.height())];
    f.generation += 1;
}

async fn run_native(
    opts: native::NativeOptions,
    mut cmds: tmpsc::UnboundedReceiver<Command>,
    ctx: &Ctx,
) -> Result<()> {
    use native::{NativeClient, NativeEvent};
    use openvnc_protocol::Input;
    let mut c = tokio::select! {
        r = NativeClient::connect(&opts) => r?,
        _ = wait_close(&mut cmds) => return Ok(()),
    };
    let tx = c.sender();
    publish_full(ctx, c.framebuffer());
    ctx.emit(SessionEvent::Connected {
        width: c.framebuffer().width(),
        height: c.framebuffer().height(),
        name: c.display_name().to_string(),
        version: ProtocolVersion::V3_8,
        encrypted: true,
        legacy_auth: false,
    });
    ctx.emit(SessionEvent::Updated);
    loop {
        tokio::select! {
            e = c.next_event() => match e? {
                NativeEvent::Frame(rects) => {
                    let src = c.framebuffer();
                    let mut f = ctx.frame.lock().expect("mutex");
                    if let Some(dst) = f.fb.as_mut() {
                        for r in &rects {
                            dst.copy_from(src, *r);
                        }
                        dst.take_damage();
                    }
                    f.damage.extend(rects);
                    if f.damage.len() > 256 {
                        let bb = f.damage.iter().fold(Rect::default(), |a, d| a.union(d));
                        f.damage = vec![bb];
                    }
                    drop(f);
                    ctx.emit(SessionEvent::Updated);
                }
                NativeEvent::Resized(width, height) => {
                    publish_full(ctx, c.framebuffer());
                    ctx.emit(SessionEvent::Resized { width, height });
                }
                NativeEvent::Clipboard(t) => ctx.emit(SessionEvent::CutText(t)),
                NativeEvent::FileOffer { id, .. } => {
                    let _ = c.reject_file(id);
                }
                _ => {}
            },
            m = cmds.recv() => match m {
                None | Some(Command::Close) => {
                    c.close().await;
                    return Ok(());
                }
                Some(Command::Key(k)) => tx.input(Input::Key { keysym: k.keysym, down: k.down })?,
                Some(Command::Pointer(p)) => {
                    tx.input(Input::Pointer { x: p.x, y: p.y, buttons: p.buttons })?
                }
                Some(Command::CutText(t)) => tx.clipboard(t)?,
                Some(
                    Command::SetFast(_)
                    | Command::Audio(_)
                    | Command::GameMode(_)
                    | Command::Motion { .. },
                ) => {}
            },
        }
    }
}

async fn wait_close(cmds: &mut tmpsc::UnboundedReceiver<Command>) {
    while let Some(c) = cmds.recv().await {
        if matches!(c, Command::Close) {
            return;
        }
    }
}

fn handle_event(e: Event, client: &mut Client, ctx: &Ctx, connected: &mut bool) {
    match e {
        Event::Connected {
            width,
            height,
            name,
            version,
            security,
        } => {
            // only counts as connected after the first update: the host may reject
            // (ask_before_accept) right after ServerInit, and that must not
            // trigger a reconnection loop.
            {
                let mut f = ctx.frame.lock().expect("mutex");
                f.fb = client.framebuffer().cloned();
                f.damage = vec![Rect::new(0, 0, width, height)];
                f.generation += 1;
            }
            if let Some(fb) = client.framebuffer_mut() {
                fb.take_damage();
            }
            tracing::info!(width, height, ?version, "session established");
            ctx.emit(SessionEvent::Connected {
                width,
                height,
                name,
                version,
                encrypted: client.tls_subtype().is_some(),
                legacy_auth: security == openvnc_rfb::security_type::VNC_AUTH
                    || client.tls_subtype() == Some(openvnc_rfb::vencrypt::X509_VNC),
            });
        }
        Event::UpdateComplete => {
            *connected = true;
            let mut changed = false;
            if let Some(src) = client.framebuffer_mut() {
                let damage = src.take_damage();
                changed = !damage.is_empty();
                let mut f = ctx.frame.lock().expect("mutex");
                if let Some(dst) = f.fb.as_mut() {
                    for r in &damage {
                        dst.copy_from(src, *r);
                    }
                    dst.take_damage();
                }
                f.damage.extend(damage);
                if f.damage.len() > 256 {
                    let bb = f.damage.iter().fold(Rect::default(), |a, d| a.union(d));
                    f.damage = vec![bb];
                }
            }
            client.request_incremental();
            // updates with only pseudo-encodings (cursor, size) do not change pixels
            if changed {
                ctx.emit(SessionEvent::Updated);
            }
        }
        Event::StartTls => {} // handled in drive
        Event::Bell => ctx.emit(SessionEvent::Bell),
        Event::AudioAvailable => ctx.emit(SessionEvent::AudioAvailable),
        Event::Ticket(t) => ctx.emit(SessionEvent::Ticket(t)),
        Event::Audio(_) => {} // handled in drive
        Event::Game { detected, enabled } => ctx.emit(SessionEvent::Game { detected, enabled }),
        Event::CutText(t) => ctx.emit(SessionEvent::CutText(t)),
        Event::Resized { width, height } => {
            {
                let mut f = ctx.frame.lock().expect("mutex");
                f.fb = client.framebuffer().cloned();
                f.damage = vec![Rect::new(0, 0, width, height)];
                f.generation += 1;
            }
            if let Some(fb) = client.framebuffer_mut() {
                fb.take_damage();
            }
            tracing::info!(width, height, "remote screen resized");
            ctx.emit(SessionEvent::Resized { width, height });
        }
        Event::Cursor {
            hot_x,
            hot_y,
            width,
            height,
            rgba,
        } => ctx.emit(SessionEvent::Cursor {
            hot_x,
            hot_y,
            width,
            height,
            rgba,
        }),
    }
}

#[cfg(test)]
mod tests;
