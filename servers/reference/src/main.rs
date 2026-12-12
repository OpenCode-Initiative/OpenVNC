//! OpenVNC reference RFB 3.8 server.
//!
//! One thread captures frames (adaptive FPS: slows down when the screen is
//! idle) and publishes them on a `watch`; each client compares the new frame
//! with the last one it sent, in 64x64 tiles, and answers update requests
//! with CopyRect (vertical scrolling) + the preferred encoding.

mod audio;
mod config;
mod control;
mod diff;
mod dpapi;
mod effects;
mod extauth;
mod files;
mod fsexplorer;
mod held;
mod idle;
mod inputlock;
mod lockout;
mod native;
mod notice;
mod policy;
mod setup;
mod tray;
mod trayipc;
mod userctx;
#[cfg(windows)]
mod winsvc;

use anyhow::Context as _;
use clap::{Parser, Subcommand};
use config::{CaptureKind, Config};
use openvnc_core::{KeyEvent, PointerEvent, Rect};
use openvnc_framebuffer::{Framebuffer, DEFAULT_MAX_BYTES};
use openvnc_platform::{InputInjector, NullInjector, ScreenCapture, TestPattern};
use openvnc_rfb::{PlainVerifier, Server, ServerConfig, ServerEvent};
use openvnc_security::audit::AuditLog;
use openvnc_security::pairing::{DeviceStore, Verdict};
use openvnc_security::{passhash, Password};
use openvnc_transport::tls::{ServerIdentity, TlsAcceptor};
use openvnc_transport::BoxStream;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

#[derive(Parser, Debug)]
#[command(version, about = "OpenVNC reference RFB 3.8 server")]
struct Cli {
    /// TOML configuration file.
    // global: the service command line is `service --config <file>`
    #[arg(long, short, global = true)]
    config: Option<std::path::PathBuf>,
    /// Listen address (overrides the file).
    #[arg(long)]
    listen: Option<std::net::SocketAddr>,
    /// Frame source (overrides the file).
    #[arg(long, value_enum)]
    capture: Option<CaptureKind>,
    /// FPS limit (overrides the file).
    #[arg(long)]
    max_fps: Option<u32>,
    /// Accept clients without a password (loopback only).
    #[arg(long)]
    allow_no_auth: bool,
    /// Offer VeNCrypt (TLS 1.3).
    #[arg(long)]
    tls: bool,
    /// Offer only VeNCrypt (implies --tls).
    #[arg(long)]
    require_tls: bool,
    /// Authenticate paired devices (requires TLS).
    #[arg(long)]
    pairing: bool,
    /// Listens for the native protocol (QUIC, with TCP+TLS fallback on the
    /// same port) on this address.
    #[arg(long)]
    native: Option<std::net::SocketAddr>,
    /// State directory (certificate, devices, audit).
    #[arg(long)]
    state_dir: Option<std::path::PathBuf>,
    /// Shows an icon in the system tray (Windows).
    #[arg(long)]
    tray: bool,
    /// Internal use: helper launched by the service in the console session.
    #[arg(long, hide = true)]
    session_helper: bool,
    /// Internal use: service mode tray, with the user's token.
    #[arg(long, hide = true)]
    tray_agent: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Manages paired devices.
    Pair {
        #[command(subcommand)]
        op: PairOp,
    },
    /// Shows (generating it if needed) the SHA-256 fingerprint of the TLS
    /// certificate, to check/pin on the client.
    Fingerprint,
    /// Reads a password from standard input and prints its Argon2id hash.
    HashPassword,
    /// Reads a password from standard input and prints it encrypted with
    /// machine DPAPI (for `password_protected`).
    ProtectPassword,
    /// Runs as a Windows service (only through the Service Control Manager).
    Service,
    /// Writes the configuration without the wizard (unattended installs).
    Setup(Box<setup::SetupArgs>),
}

#[derive(Subcommand, Debug)]
enum PairOp {
    /// Pairs a new device and shows the token (only once).
    Add {
        /// Device name.
        name: String,
    },
    /// Lists the devices.
    List,
    /// Revokes a device.
    Revoke {
        /// Id (`dev-...`).
        id: String,
    },
}

/// Frame published by the capture thread.
#[derive(Clone)]
pub struct Frame {
    gen: u64,
    fb: Arc<Framebuffer>,
}

enum Input {
    Key(KeyEvent),
    Pointer(PointerEvent),
    /// Relative mouse movement (game mode).
    Motion {
        dx: i16,
        dy: i16,
        buttons: u8,
    },
}

/// Choice of the captured monitor: client requests and current state.
#[derive(Clone)]
pub(crate) struct Screens {
    /// Requested monitor; `NO_REQUEST` = nothing pending.
    req: Arc<AtomicU8>,
    /// (current monitor, total).
    pub(crate) info: watch::Receiver<(u8, u8)>,
}

const NO_REQUEST: u8 = u8::MAX;

impl Screens {
    /// Requests a monitor; 255 = the next one.
    pub(crate) fn select(&self, index: u8) {
        let (cur, n) = *self.info.borrow();
        let i = if index == u8::MAX {
            (cur + 1) % n.max(1)
        } else {
            index
        };
        self.req.store(i, Ordering::Relaxed);
    }
}

/// Context shared between connections.
/// Deadline to complete connection + TLS + authentication; after that the
/// client is dropped (avoids holding slots without authenticating).
pub(crate) const AUTH_TIMEOUT: Duration = Duration::from_secs(15);

/// Simultaneous connections (pending or active) per IP, counting RFB and native.
pub(crate) const MAX_PER_IP: usize = 4;

/// Native connections allowed at once before authentication, across all
/// addresses (native and RFB). Kept apart from `max_clients`, so idle unauthenticated sockets
/// cannot take the places of real clients.
pub(crate) const MAX_PREAUTH: usize = 64;

/// Connection counter per IP.
#[derive(Default)]
pub(crate) struct PerIp(std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>);

/// Slot reserved for an IP; released on drop.
pub(crate) struct IpSlot {
    owner: Arc<PerIp>,
    ip: std::net::IpAddr,
}

impl PerIp {
    /// Reserves a slot for `ip`; None if the IP already reached `MAX_PER_IP`.
    pub(crate) fn take(self: &Arc<Self>, ip: std::net::IpAddr) -> Option<IpSlot> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(ip).or_insert(0);
        if *n >= MAX_PER_IP {
            return None;
        }
        *n += 1;
        Some(IpSlot {
            owner: self.clone(),
            ip,
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut m = self.owner.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

struct Shared {
    per_ip: Arc<PerIp>,
    cfg: Config,
    password: Option<String>,
    frames: watch::Receiver<Frame>,
    screens: Screens,
    input: Option<mpsc::Sender<Input>>,
    clients: AtomicUsize,
    /// Native connections still before authentication (see `MAX_PREAUTH`).
    preauth: AtomicUsize,
    tls: Option<TlsAcceptor>,
    devices: Option<DeviceStore>,
    audit: Arc<AuditLog>,
    lockout: lockout::Lockout,
    oidc: Option<openvnc_security::oidc::Verifier>,
}

fn main() {
    let cli = Cli::parse();
    if cli.tray_agent {
        // user tray in service mode: does not read the configuration or
        // listen on anything; only talks to the helper over the pipe
        init_tracing(true, None);
        #[cfg(windows)]
        let r = trayipc::run_agent();
        #[cfg(not(windows))]
        let r: anyhow::Result<()> = Err(anyhow::anyhow!("--tray-agent only exists on Windows"));
        if let Err(e) = r {
            tracing::error!("service tray: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    // service and helper have no console and no user watching: log to a file
    // and never show a message box
    let quiet = matches!(cli.cmd, Some(Cmd::Service)) || cli.session_helper;
    let path = config::resolve_config_path(
        cli.config.clone(),
        std::env::var_os(config::CONFIG_ENV),
        config::system_config_path(),
        |p| p.is_file(),
    );
    init_tracing(quiet, path.as_deref());
    if let Err(e) = real_main(cli, path) {
        let msg = format!("OpenVNC Host failed to start: {e:#}");
        tracing::error!("{msg}");
        eprintln!("{msg}");
        #[cfg(windows)]
        if !quiet {
            winsvc::error_box(&msg);
        }
        std::process::exit(1);
    }
}

/// Turns on logging: console normally; as a service/helper on Windows, to
/// `logs\service.log` (or `helper.log`) next to the configuration.
fn init_tracing(quiet: bool, config: Option<&std::path::Path>) {
    let filter =
        || tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    if quiet {
        if let Some(f) = quiet_log_file(config) {
            tracing_subscriber::fmt()
                .with_env_filter(filter())
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(f))
                .init();
            return;
        }
    }
    // stderr: stdout is reserved for subcommand output (e.g. `fingerprint`)
    tracing_subscriber::fmt()
        .with_env_filter(filter())
        .with_writer(std::io::stderr)
        .init();
}

/// Service/helper log file; starts over above 5 MB.
fn quiet_log_file(config: Option<&std::path::Path>) -> Option<std::fs::File> {
    let dir = config
        .and_then(|c| c.parent())
        .map(|d| d.join("logs"))
        .or_else(|| {
            config::system_config_path()?
                .parent()
                .map(|d| d.join("logs"))
        })?;
    std::fs::create_dir_all(&dir).ok()?;
    let name = if std::env::args().any(|a| a == "--session-helper") {
        "helper.log"
    } else {
        "service.log"
    };
    let file = dir.join(name);
    if std::fs::metadata(&file).is_ok_and(|m| m.len() > 5 * 1024 * 1024) {
        let _ = std::fs::rename(&file, dir.join(format!("{name}.old")));
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .ok()
}

fn real_main(cli: Cli, path: Option<std::path::PathBuf>) -> anyhow::Result<()> {
    if matches!(cli.cmd, Some(Cmd::Service)) {
        #[cfg(windows)]
        return winsvc::run_service(path);
        #[cfg(not(windows))]
        anyhow::bail!("the `service` subcommand only exists on Windows (use systemd/launchd)");
    }
    if let Some(Cmd::Setup(args)) = &cli.cmd {
        let file = path.context("setup needs --config <file>")?;
        return setup::run(&file, args);
    }
    let text = match &path {
        Some(p) => {
            tracing::info!(config = %p.display(), "using configuration");
            Some(std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?)
        }
        None => {
            tracing::info!("no configuration file found; using defaults");
            None
        }
    };
    let mut cfg = match &text {
        Some(t) => Config::from_toml(t).with_context(|| {
            format!(
                "configuration {}",
                path.as_deref().unwrap_or_else(|| "".as_ref()).display()
            )
        })?,
        None => Config::default(),
    };
    cfg.source = path;
    apply_cli(&mut cfg, &cli);
    match &cli.cmd {
        Some(Cmd::Pair { op }) => return pair_cmd(&cfg, op),
        Some(Cmd::Fingerprint) => {
            println!("{}", identity(&cfg)?.fingerprint());
            return Ok(());
        }
        Some(Cmd::HashPassword) => {
            println!(
                "{}",
                passhash::hash(&read_stdin_secret()?).map_err(anyhow::Error::msg)?
            );
            return Ok(());
        }
        Some(Cmd::ProtectPassword) => {
            println!("{}", dpapi::protect(read_stdin_secret()?.as_bytes())?);
            return Ok(());
        }
        Some(Cmd::Service | Cmd::Setup(_)) | None => {}
    }
    let mut password = cfg.resolve_password();
    if password.is_none() {
        if let Some(p) = &cfg.password_protected {
            password = Some(dpapi::unprotect(p).context("decrypting password_protected")?);
        }
    }
    cfg.validate(&password)?;
    let mut applied = None;
    if let (true, Some(text)) = (cfg.central_policy, &text) {
        if let Some(p) = policy::at_start(&cfg) {
            match policy::overlay(text, &p).and_then(|mut c| {
                c.source = cfg.source.clone();
                apply_cli(&mut c, &cli);
                c.validate(&password)?;
                Ok(c)
            }) {
                Ok(c) => {
                    tracing::info!(keys = p.len(), "central settings applied");
                    cfg = c;
                    applied = Some(p);
                }
                // the file alone still works: better than not starting
                Err(e) => tracing::warn!("central settings ignored: {e:#}"),
            }
        }
    }
    if cfg.require_central {
        // central ticket only: the configured password is never offered
        password = None;
    }

    #[cfg(windows)]
    if cli.session_helper {
        // service helper: follows the input desktop (logon, UAC) and does
        // not compete for the tray mutex with user instances
        openvnc_platform::windesk::set_follow_input_desktop(true);
    }
    if cli.tray && !cli.session_helper && !single_instance() {
        tracing::warn!("an OpenVNC Server with a tray is already running; exiting");
        return Ok(());
    }
    let rt = tokio::runtime::Runtime::new()?;
    // the SYSTEM helper never shows UI, even with --tray
    let tray = cli.tray && !cli.session_helper;
    let helper = cli.session_helper;
    let admin = cfg.admin_password_hash.is_some();
    // stopping from the tray goes through OpenVNC Config, which asks for the
    // admin password or a central sign-in
    let tray_admin = admin || cfg.central_manage;
    let outbox = cfg.state_dir().join("outbox");
    rt.block_on(async move {
        let listener = TcpListener::bind(cfg.listen).await?;
        tracing::info!(addr = %listener.local_addr()?, capture = ?cfg.capture, "listening");
        files::set_sending(cfg.files_send);
        if tray {
            tray::spawn(listener.local_addr()?.port(), cfg.name.clone(), tray_admin);
        }
        if helper {
            tray::set_helper_mode();
            // files always as the logged-on user, never as SYSTEM
            userctx::set_session_helper();
            #[cfg(windows)]
            trayipc::serve_helper(trayipc::HelperInfo {
                name: cfg.name.clone(),
                port: listener.local_addr()?.port(),
                admin,
                outbox,
            });
        }
        #[cfg(not(windows))]
        let _ = outbox;
        run(listener, cfg, password, applied).await
    })
}

/// Command line options over the configuration file.
fn apply_cli(cfg: &mut Config, cli: &Cli) {
    if let Some(l) = cli.listen {
        cfg.listen = l;
    }
    if let Some(c) = cli.capture {
        cfg.capture = c;
    }
    if let Some(f) = cli.max_fps {
        cfg.max_fps = f;
    }
    cfg.allow_no_auth |= cli.allow_no_auth;
    cfg.tls |= cli.tls;
    cfg.require_tls |= cli.require_tls;
    cfg.pairing |= cli.pairing;
    if cli.native.is_some() {
        cfg.native_listen = cli.native;
    }
    if cli.state_dir.is_some() {
        cfg.state_dir = cli.state_dir.clone();
    }
}

/// Ensures a single tray instance per session (named mutex). The handle
/// stays open until the process exits.
#[cfg(windows)]
#[allow(unsafe_code)]
fn single_instance() -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = "Local\\OpenVNC.Server.Tray\0".encode_utf16().collect();
    // SAFETY: name is zero-terminated and outlives the call; null attributes
    // mean the default security. The handle is kept open on purpose until exit.
    let h = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    // SAFETY: reads the calling thread's last error, set by CreateMutexW above.
    let last = unsafe { GetLastError() };
    !h.is_null() && last != ERROR_ALREADY_EXISTS
}

#[cfg(not(windows))]
fn single_instance() -> bool {
    true
}

fn read_stdin_secret() -> anyhow::Result<String> {
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    let s = s.trim_end_matches(['\r', '\n']).to_string();
    if s.is_empty() {
        anyhow::bail!("empty password");
    }
    Ok(s)
}

fn identity(cfg: &Config) -> anyhow::Result<ServerIdentity> {
    let (c, k) = cfg.tls_paths();
    Ok(ServerIdentity::load_or_create(&c, &k, &cfg.tls_names)?)
}

fn pair_cmd(cfg: &Config, op: &PairOp) -> anyhow::Result<()> {
    let st = DeviceStore::new(cfg.devices_path());
    let audit = match cfg.audit_log.clone() {
        Some(p) => AuditLog::open(&p)?,
        None => AuditLog::open(&cfg.state_dir().join("audit.log"))?,
    };
    match op {
        PairOp::Add { name } => {
            let (d, tok) = st.pair(name)?;
            audit.record("device_paired", &[("device", &d.id), ("name", &d.name)]);
            println!("device: {}", d.id);
            println!("token:       {}", tok.as_str());
            println!("server fingerprint: {}", identity(cfg)?.fingerprint());
            println!("\nThe token is not stored on the server; give it to the device now.");
            println!(
                "Client: openvnc info <host> ... --tls --pin <fingerprint> --user {} \
                 --password-stdin",
                d.id
            );
        }
        PairOp::List => {
            for d in st.list()? {
                println!(
                    "{}\t{}\t{}\t{}",
                    d.id,
                    if d.revoked { "revoked" } else { "active" },
                    d.created,
                    d.name
                );
            }
        }
        PairOp::Revoke { id } => {
            st.revoke(id)?;
            audit.record("device_revoked", &[("device", id)]);
            println!("{id} revoked");
        }
    }
    Ok(())
}

/// Asks the central server for its orders every few seconds.
fn start_control(cfg: &Config) -> anyhow::Result<()> {
    let (Some(url), Some(id)) = (&cfg.central_url, &cfg.central_machine_id) else {
        return Ok(());
    };
    let secret = cfg
        .central_secret()
        .ok_or_else(|| anyhow::anyhow!("central_secret missing"))?;
    let ca = match &cfg.oidc_ca {
        Some(p) => Some(std::fs::read(p).with_context(|| format!("reading {}", p.display()))?),
        None => None,
    };
    let central = openvnc_security::central::Central::new(url, ca.as_deref())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let id = id.clone();
    std::thread::Builder::new()
        .name("central-control".into())
        .spawn(move || {
            let mut warned = false;
            loop {
                match central.control(&id, &secret) {
                    Ok(state) => {
                        control::apply(state);
                        warned = false;
                    }
                    Err(e) if !warned => {
                        tracing::warn!("no orders from the central server: {e}");
                        warned = true;
                    }
                    Err(_) => {}
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        })?;
    Ok(())
}

/// Answers searches for this computer's ID on the local network.
fn start_discovery(cfg: &Config, port: u16) -> anyhow::Result<()> {
    use openvnc_security::discovery;
    let path = cfg.state_dir().join("machine-id");
    let fingerprint = if cfg.tls {
        Some(identity(cfg)?.fingerprint().to_string())
    } else {
        None
    };
    let name = cfg.name.clone();
    let native_port = cfg.native_listen.map(|a| a.port());
    std::thread::Builder::new()
        .name("discovery".into())
        .spawn(move || {
            let run = || -> std::io::Result<()> {
                let me = discovery::Announcement {
                    id: discovery::load_or_create_id(&path)?,
                    name,
                    port,
                    native_port,
                    fingerprint,
                };
                tracing::info!(id = %discovery::format_id(&me.id), "computer ID");
                let socket = std::net::UdpSocket::bind(("0.0.0.0", discovery::PORT))?;
                discovery::respond(&socket, &me)
            };
            if let Err(e) = run() {
                tracing::warn!("network discovery stopped: {e}");
            }
        })?;
    Ok(())
}

/// Deletes audit entries older than `log_keep_days`, now and every 10
/// minutes. The file is read again each time, so a change made in OpenVNC
/// Config applies without a restart; if it cannot be read, nothing is deleted.
fn start_audit_retention(cfg: &Config, audit: Arc<AuditLog>) -> std::io::Result<()> {
    let source = cfg.source.clone();
    let started_with = cfg.log_keep_days;
    std::thread::Builder::new()
        .name("audit-retention".into())
        .spawn(move || loop {
            let days = match &source {
                Some(p) => std::fs::read_to_string(p)
                    .ok()
                    .and_then(|s| Config::from_toml(&s).ok())
                    .map(|c| c.log_keep_days),
                None => Some(started_with),
            };
            if let Some(days) = days {
                if let Err(e) = audit.keep_last(days.clamp(1, 90) * 86_400) {
                    tracing::warn!("audit retention: {e}");
                }
            }
            std::thread::sleep(Duration::from_secs(600));
        })?;
    Ok(())
}

/// Starts capture and input, and accepts connections forever.
async fn run(
    listener: TcpListener,
    cfg: Config,
    password: Option<String>,
    central_settings: Option<policy::Policy>,
) -> anyhow::Result<()> {
    let password = password.filter(|_| !cfg.require_central);
    let capture: Box<dyn ScreenCapture> = match cfg.capture {
        CaptureKind::TestPattern => {
            let (w, h) = cfg.test_pattern_size;
            Box::new(TestPattern::new(w, h))
        }
        CaptureKind::Native => {
            openvnc_platform::set_state_dir(&cfg.state_dir());
            openvnc_platform::native_capture()?
        }
    };
    tracing::info!(backend = capture.name(), size = ?capture.size(), "capture");
    let max_fps = match cfg.quality {
        _ if cfg.game_mode => cfg.max_fps.max(config::GAME_FPS),
        config::Quality::Client => cfg.max_fps,
        _ => cfg.max_fps.min(config::OPTIMIZED_FPS),
    };
    let reduce = !cfg.game_mode && cfg.quality == config::Quality::ForceOptimized;
    let (frames, screens) = spawn_capture(capture, max_fps, reduce, cfg.game_mode)?;
    let input = if cfg.view_only {
        None
    } else {
        let inj: Box<dyn InputInjector> = match cfg.capture {
            CaptureKind::TestPattern => Box::new(NullInjector),
            CaptureKind::Native => openvnc_platform::native_injector()?,
        };
        Some(spawn_injector(inj))
    };
    let tls = if cfg.tls {
        let id = identity(&cfg)?;
        tracing::info!(fingerprint = %id.fingerprint(), require = cfg.require_tls, "TLS active");
        Some(id.acceptor()?)
    } else {
        None
    };
    let devices =
        (cfg.pairing && !cfg.require_central).then(|| DeviceStore::new(cfg.devices_path()));
    let audit = Arc::new(match cfg.audit_path() {
        Some(p) => AuditLog::open(&p)?,
        None => AuditLog::disabled(),
    });
    start_audit_retention(&cfg, audit.clone())?;
    // only for an installation with a configuration file
    if cfg.discovery && cfg.source.is_some() {
        if let Err(e) = start_discovery(&cfg, listener.local_addr()?.port()) {
            tracing::warn!("network discovery disabled: {e:#}");
        }
    }
    if let Err(e) = start_control(&cfg) {
        tracing::warn!("orders of the central server disabled: {e:#}");
    }
    if cfg.central_policy {
        let helper = cfg!(windows) && userctx::is_session_helper();
        if let Err(e) = policy::watch(
            &cfg,
            central_settings.unwrap_or_default(),
            helper,
            audit.clone(),
        ) {
            tracing::warn!("central settings not followed: {e:#}");
        }
    }
    if let Err(e) = start_audit_forward(&cfg, &audit) {
        tracing::warn!("audit forwarding to the central server disabled: {e}");
    }
    audit.record(
        "server_start",
        &[
            ("listen", &cfg.listen.to_string()),
            (
                "tls",
                if cfg.require_tls {
                    "required"
                } else if cfg.tls {
                    "offered"
                } else {
                    "off"
                },
            ),
        ],
    );
    let native = match cfg.native_listen {
        Some(a) => {
            let l = native::bind(a, &cfg).await?;
            tracing::info!(addr = %l.local_addr()?, "native protocol (QUIC + TCP/TLS)");
            Some(l)
        }
        None => None,
    };
    let oidc = match (&cfg.oidc_issuer, &cfg.oidc_client_id) {
        (Some(issuer), Some(aud)) => {
            let ca = match &cfg.oidc_ca {
                Some(p) => {
                    Some(std::fs::read(p).with_context(|| format!("reading {}", p.display()))?)
                }
                None => None,
            };
            let v = openvnc_security::oidc::Verifier::new(
                openvnc_security::oidc::Policy {
                    issuer: issuer.clone(),
                    audience: aud.clone(),
                    user_claim: cfg.oidc_user_claim.clone(),
                    groups_claim: cfg.oidc_groups_claim.clone(),
                    allowed_groups: cfg.oidc_allowed_groups.clone(),
                    machine: cfg.central_machine_id.clone(),
                },
                ca.as_deref(),
            )
            .map_err(|e| anyhow::anyhow!("oidc: {e}"))?
            // ticket/ID token reuse is refused even after a restart
            .with_replay_store(cfg.state_dir().join("oidc-replay"))
            .map_err(|e| anyhow::anyhow!("oidc: {e}"))?;
            tracing::info!(%issuer, "OIDC SSO enabled");
            Some(v)
        }
        _ => None,
    };
    let shared = Arc::new(Shared {
        per_ip: Arc::default(),
        oidc,
        cfg,
        password,
        frames,
        screens,
        input,
        clients: AtomicUsize::new(0),
        preauth: AtomicUsize::new(0),
        tls,
        devices,
        audit,
        lockout: lockout::Lockout::default(),
    });
    if let Some(l) = native {
        tokio::spawn(native::serve(l, shared.clone()));
    }
    loop {
        let (sock, peer) = listener.accept().await?;
        if !shared.cfg.peer_allowed(peer.ip()) {
            tracing::warn!(%peer, "outside the local network; refused");
            shared.audit.record(
                "rejected",
                &[("peer", &peer.to_string()), ("reason", "lan_only")],
            );
            continue;
        }
        if shared.cfg.require_central {
            // RFB does not carry the central ticket: native protocol only
            tracing::warn!(%peer, "require_central: RFB refused");
            shared.audit.record(
                "rejected",
                &[("peer", &peer.to_string()), ("reason", "require_central")],
            );
            continue;
        }
        if let Some(left) = shared.lockout.blocked(peer.ip(), Instant::now()) {
            tracing::warn!(%peer, secs = left.as_secs(), "blocked due to authentication failures");
            shared.audit.record(
                "rejected",
                &[("peer", &peer.to_string()), ("reason", "lockout")],
            );
            continue;
        }
        let sh = shared.clone();
        tokio::spawn(async move {
            let p = peer.to_string();
            let Some(slot) = Slot::take(&sh, &p, peer.ip()) else {
                return;
            };
            tracing::info!(%peer, "connected");
            sh.audit.record("connect", &[("peer", &p)]);
            let mut gate = control::Gate::new(None);
            let ended = tokio::select! {
                r = serve(sock, &sh, &slot, &p) => r,
                why = gate.closed() => Err(anyhow::anyhow!(why)),
            };
            if let Err(e) = ended {
                tracing::info!(%peer, "disconnected: {e:#}");
                sh.audit
                    .record("disconnect", &[("peer", &p), ("error", &format!("{e:#}"))]);
            } else {
                tracing::info!(%peer, "disconnected");
                sh.audit.record("disconnect", &[("peer", &p)]);
            }
        });
    }
}

/// Reserves a slot in the per-IP limit and in the pre-authentication limit;
/// releases them on drop. The client limit (`max_clients`) is only taken once
/// the peer authenticated (see [`Slot::authenticated`]), so idle
/// unauthenticated connections cannot lock real clients out.
pub(crate) struct Slot<'a> {
    sh: &'a Shared,
    _ip: IpSlot,
    preauth: std::sync::atomic::AtomicBool,
    client: std::sync::atomic::AtomicBool,
}

impl<'a> Slot<'a> {
    pub(crate) fn take(sh: &'a Shared, peer: &str, ip: std::net::IpAddr) -> Option<Self> {
        let Some(ip_slot) = sh.per_ip.take(ip) else {
            tracing::warn!(%peer, "per-IP connection limit; refused");
            sh.audit
                .record("rejected", &[("peer", peer), ("reason", "max_per_ip")]);
            return None;
        };
        if sh.preauth.fetch_add(1, Ordering::SeqCst) >= MAX_PREAUTH {
            sh.preauth.fetch_sub(1, Ordering::SeqCst);
            tracing::warn!(%peer, "pre-authentication limit; refused");
            sh.audit
                .record("rejected", &[("peer", peer), ("reason", "max_preauth")]);
            return None;
        }
        Some(Slot {
            sh,
            _ip: ip_slot,
            preauth: std::sync::atomic::AtomicBool::new(true),
            client: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// The peer authenticated: leaves the pre-authentication pool and takes
    /// a place in the client limit. `false` when the host is full.
    pub(crate) fn authenticated(&self, peer: &str) -> bool {
        if self.preauth.swap(false, Ordering::SeqCst) {
            self.sh.preauth.fetch_sub(1, Ordering::SeqCst);
        }
        if self.client.load(Ordering::SeqCst) {
            return true;
        }
        if self.sh.clients.fetch_add(1, Ordering::SeqCst) >= self.sh.cfg.max_clients {
            self.sh.clients.fetch_sub(1, Ordering::SeqCst);
            tracing::warn!(%peer, "client limit; refused");
            self.sh
                .audit
                .record("rejected", &[("peer", peer), ("reason", "max_clients")]);
            return false;
        }
        self.client.store(true, Ordering::SeqCst);
        tray::CLIENTS.fetch_add(1, Ordering::Relaxed);
        true
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if *self.preauth.get_mut() {
            self.sh.preauth.fetch_sub(1, Ordering::SeqCst);
        }
        if *self.client.get_mut() {
            self.sh.clients.fetch_sub(1, Ordering::SeqCst);
            tray::CLIENTS.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// How often the capture thread checks for a viewer while nobody is connected.
const IDLE_POLL: Duration = Duration::from_millis(100);

/// Capture thread with adaptive FPS: at most `max_fps`; on each frame
/// identical to the previous one the interval doubles (up to 250 ms), and it
/// goes back to the minimum on the first change.
fn spawn_capture(
    mut cap: Box<dyn ScreenCapture>,
    max_fps: u32,
    reduce: bool,
    steady: bool,
) -> anyhow::Result<(watch::Receiver<Frame>, Screens)> {
    let (w, h) = cap.size();
    let req = Arc::new(AtomicU8::new(NO_REQUEST));
    let (info_tx, info) = watch::channel(cap.screens());
    let screens = Screens {
        req: req.clone(),
        info,
    };
    let mut fb = Framebuffer::new(w, h, DEFAULT_MAX_BYTES)?;
    cap.capture(&mut fb)?;
    let (tx, rx) = watch::channel(Frame {
        gen: 0,
        fb: Arc::new(shown(&fb, reduce)),
    });
    let min = Duration::from_secs(1) / max_fps;
    // steady (game mode): never slow down, so the first change is not late
    let idle_max = if steady {
        min
    } else {
        Duration::from_millis(250).max(min)
    };
    std::thread::Builder::new()
        .name("capture".into())
        .spawn(move || {
            let mut gen = 0u64;
            let mut interval = min;
            loop {
                // nobody watching (only the receiver kept in Shared): do not
                // capture, an idle host must not cost CPU. The first capture
                // after a viewer arrives sends the current screen.
                if tx.receiver_count() <= 1 {
                    interval = min;
                    std::thread::sleep(IDLE_POLL);
                    continue;
                }
                let t0 = Instant::now();
                let want = req.swap(NO_REQUEST, Ordering::Relaxed);
                if want != NO_REQUEST {
                    match cap.select_screen(want) {
                        Ok(()) => tracing::info!(monitor = want, "monitor switched"),
                        Err(e) => tracing::warn!("monitor switch failed: {e}"),
                    }
                    let _ = info_tx.send(cap.screens());
                }
                match cap.capture(&mut fb) {
                    Ok(true) => {}
                    Ok(false) => {
                        let (w, h) = cap.size();
                        match Framebuffer::new(w, h, DEFAULT_MAX_BYTES) {
                            Ok(n) => fb = n,
                            Err(e) => {
                                tracing::error!("screen too large: {e}");
                                return;
                            }
                        }
                        tracing::info!(w, h, "screen resized");
                        continue;
                    }
                    Err(e) => {
                        tracing::error!("capture failed: {e}");
                        return;
                    }
                }
                let next = shown(&fb, reduce);
                let changed = {
                    let last = tx.borrow();
                    last.fb.width() != next.width()
                        || last.fb.height() != next.height()
                        || last.fb.data() != next.data()
                };
                if changed {
                    gen += 1;
                    interval = min;
                    if tx
                        .send(Frame {
                            gen,
                            fb: Arc::new(next),
                        })
                        .is_err()
                    {
                        return;
                    }
                } else {
                    interval = (interval * 2).min(idle_max);
                }
                if let Some(rest) = interval.checked_sub(t0.elapsed()) {
                    std::thread::sleep(rest);
                }
            }
        })?;
    Ok((rx, screens))
}

/// The frame that viewers get: with `reduce`, limited to 256 colors (applies
/// to every protocol).
fn shown(fb: &Framebuffer, reduce: bool) -> Framebuffer {
    let mut out = fb.clone();
    if reduce {
        let pf = openvnc_core::PixelFormat::BGR233;
        let mut row = Vec::with_capacity(usize::from(fb.width()));
        for (y, line) in (0..fb.height()).zip(fb.data().chunks_exact(fb.stride())) {
            row.clear();
            row.extend(
                line.chunks_exact(4)
                    .map(|p| pf.to_rgba(pf.from_rgba([p[0], p[1], p[2], 255]))),
            );
            out.put_rgba_row(0, y, &row);
        }
    }
    out
}

fn spawn_injector(mut inj: Box<dyn InputInjector>) -> mpsc::Sender<Input> {
    let (tx, rx) = mpsc::channel::<Input>();
    std::thread::spawn(move || {
        for ev in rx {
            let r = match ev {
                Input::Key(k) => inj.key(k),
                Input::Pointer(p) => {
                    tracing::trace!(x = p.x, y = p.y, buttons = p.buttons, "pointer");
                    inj.pointer(p)
                }
                Input::Motion { dx, dy, buttons } => inj.motion(dx, dy, buttons),
            };
            match r {
                Ok(()) => {}
                // Ctrl+Alt+Del refused: notify the operator and the tray
                Err(openvnc_core::Error::Unsupported(m))
                    if m.starts_with(openvnc_platform::SAS_FAILED) =>
                {
                    notice::publish(&m);
                }
                Err(e) => tracing::warn!("injection failed: {e}"),
            }
        }
    });
    tx
}

fn challenge() -> anyhow::Result<[u8; 16]> {
    let mut c = [0u8; 16];
    getrandom::getrandom(&mut c).map_err(|e| anyhow::anyhow!("getrandom: {e}"))?;
    Ok(c)
}

fn intersect(a: Rect, b: Rect) -> Option<Rect> {
    let x0 = a.x.max(b.x);
    let y0 = a.y.max(b.y);
    let x1 = (u32::from(a.x) + u32::from(a.width)).min(u32::from(b.x) + u32::from(b.width));
    let y1 = (u32::from(a.y) + u32::from(a.height)).min(u32::from(b.y) + u32::from(b.height));
    (x1 > u32::from(x0) && y1 > u32::from(y0)).then(|| {
        Rect::new(
            x0,
            y0,
            (x1 - u32::from(x0)) as u16,
            (y1 - u32::from(y0)) as u16,
        )
    })
}

/// State of what the client already has.
struct ClientView {
    sent: Option<Frame>,
    /// Pending request: (incremental, area).
    pending: Option<(bool, Rect)>,
}

/// Plans the update: CopyRects and rectangles to encode.
fn plan(old: &Framebuffer, new: &Framebuffer, area: Rect) -> (Vec<(Rect, u16, u16)>, Vec<Rect>) {
    let dirty = diff::dirty_tiles(old, new);
    let Some(b) = diff::bounds(&dirty) else {
        return (Vec::new(), Vec::new());
    };
    let clip = |v: Vec<Rect>| v.into_iter().filter_map(|r| intersect(r, area)).collect();
    if b.area() >= 128 * 128 {
        if let Some((dst, src_y)) = diff::detect_vertical_scroll(old, new, b, 256) {
            if intersect(dst, area) == Some(dst) {
                let mut sim = old.clone();
                sim.copy_rect(dst.x, src_y, dst);
                let rest = diff::dirty_tiles(&sim, new);
                return (vec![(dst, dst.x, src_y)], clip(rest));
            }
        }
    }
    (Vec::new(), clip(dirty))
}

fn verifier(
    st: Option<DeviceStore>,
    hash: Option<String>,
    ext: Option<(Vec<String>, Duration)>,
    audit: Arc<AuditLog>,
    peer: String,
    who: Arc<std::sync::Mutex<String>>,
) -> PlainVerifier {
    PlainVerifier(Arc::new(move |user: &str, token: &[u8]| {
        // company account (LDAP/AD/SSO): a name that is not a paired device
        if let Some((cmd, t)) = &ext {
            // an unreadable file counts as a device: fail closed
            let is_device = st.as_ref().is_some_and(|s| {
                s.list()
                    .map(|d| d.iter().any(|x| x.id == user))
                    .unwrap_or(true)
            });
            if user != config::REMOTE_USER && !user.is_empty() && !is_device {
                return match extauth::check(cmd, *t, user, &peer, token) {
                    Ok(()) => {
                        audit.record("user_auth", &[("peer", &peer), ("user", user)]);
                        if let Ok(mut w) = who.lock() {
                            *w = user.to_string();
                        }
                        true
                    }
                    Err(why) => {
                        audit.record(
                            "user_auth_failed",
                            &[("peer", &peer), ("user", user), ("reason", &why)],
                        );
                        false
                    }
                };
            }
        }
        if user == config::REMOTE_USER || user.is_empty() {
            let ok = hash.as_deref().is_some_and(|h| passhash::verify(token, h));
            if ok {
                audit.record(
                    "password_auth",
                    &[("peer", &peer), ("user", config::REMOTE_USER)],
                );
            } else {
                audit.record(
                    "password_auth_failed",
                    &[("peer", &peer), ("user", config::REMOTE_USER)],
                );
            }
            return ok;
        }
        let Some(st) = &st else { return false };
        let v = st.verify(user, token);
        if v == Verdict::Ok {
            audit.record("device_auth", &[("peer", &peer), ("device", user)]);
            // session identity (matches the approval with the native channel)
            if let Ok(mut w) = who.lock() {
                *w = user.to_string();
            }
        } else {
            audit.record(
                "device_auth_failed",
                &[("peer", &peer), ("device", user), ("reason", v.as_str())],
            );
        }
        v == Verdict::Ok
    }))
}

/// How often the host looks for a full screen game (only with game mode on).
const GAME_LOOK: Duration = Duration::from_secs(15);

/// Updates a game mode session may have on the way at once.
const FRAMES_IN_FLIGHT: u32 = 2;

async fn serve(sock: TcpStream, sh: &Shared, slot: &Slot<'_>, peer: &str) -> anyhow::Result<()> {
    sock.set_nodelay(true)?;
    let mut sock: BoxStream = Box::new(sock);
    // single deadline for TLS + authentication; disarmed once initialized
    let auth_deadline = tokio::time::Instant::now() + AUTH_TIMEOUT;
    let mut authed = false;
    let mut frames = sh.frames.clone();
    let first = frames.borrow_and_update().clone();
    // authenticated company user (shown in the approval request)
    let who = Arc::new(std::sync::Mutex::new(String::new()));
    let mut srv = Server::new(
        ServerConfig {
            password: sh.password.clone().map(Password::new),
            allow_no_auth: sh.cfg.allow_no_auth || sh.cfg.allow_attended,
            name: sh.cfg.name.clone(),
            challenge: challenge()?,
            vencrypt: sh.tls.is_some(),
            require_tls: sh.cfg.require_tls,
            plain: (sh.devices.is_some()
                || sh.cfg.password_hash.is_some()
                || sh.cfg.ext_auth().is_some())
            .then(|| {
                verifier(
                    sh.devices.clone(),
                    sh.cfg.password_hash.clone(),
                    sh.cfg
                        .ext_auth()
                        .map(|c| (c.to_vec(), Duration::from_secs(sh.cfg.auth_timeout_secs))),
                    sh.audit.clone(),
                    peer.to_string(),
                    who.clone(),
                )
            }),
            ..Default::default()
        },
        first.fb.width(),
        first.fb.height(),
    )?;
    // a client without a password needs local approval; with nobody to
    // give it, it is refused during the handshake with the reason
    let nobody = (sh.cfg.ask_before_accept || !sh.cfg.allow_no_auth) && !tray::can_ask();
    if nobody {
        srv.refuse_unauthenticated(Some(tray::NOBODY_TO_APPROVE.into()));
    }
    let mut view = ClientView {
        sent: None,
        pending: None,
    };
    let mut buf = vec![0u8; 64 * 1024];
    // local user approval, valid for as long as the session lasts
    let mut _approval: Option<tray::Approval> = None;
    // ticket waiting to be handed to the client (see `tray::issue_ticket`)
    let mut ticket: Option<[u8; openvnc_codecs::encoding::TICKET_LEN]> = None;
    let mut idle = idle::Idle::new(peer, sh.cfg.idle_timeout_secs);
    let mut size = (first.fb.width(), first.fb.height());
    let (mut updates, mut bytes, mut since) = (0u32, 0usize, Instant::now());
    // saving resources: by the policy of this computer or the viewer's choice
    let mut fast = false;
    let mut calm: Option<effects::Hold> = None;
    let mut next_update = Instant::now();
    // game mode: only where relative movement can be injected; turned on for
    // the whole computer by whoever manages it
    let knows_game = openvnc_platform::RELATIVE_MOTION && sh.input.is_some();
    let offers_game = knows_game && sh.cfg.game_mode;
    let mut game = false;
    let mut hint: Option<bool> = None;
    // sound: offered when shared by this computer, captured while asked for
    let offers_sound = sh.cfg.audio && audio::SUPPORTED;
    let mut sound_offered = false;
    let mut sound: Option<audio::Listener> = None;
    // updates sent and not yet followed by a request from the viewer
    let mut unacked = 0u32;
    let mut next_look = tokio::time::Instant::now();
    // releases whatever is still pressed when the session ends
    let mut held = held::Held::new(sh.input.clone());
    loop {
        if _approval.as_ref().is_some_and(tray::Approval::revoked) {
            sh.audit
                .record("rejected", &[("peer", peer), ("reason", "local_user")]);
            anyhow::bail!("refused by the local user");
        }
        // a game needs every frame and the desktop as it is
        let optimized = !sh.cfg.game_mode && (fast || sh.cfg.quality != config::Quality::Client);
        if !(authed && optimized) {
            calm = None;
        } else if calm.is_none() && sh.cfg.capture == config::CaptureKind::Native {
            calm = Some(effects::hold());
        }
        let out = srv.take_output();
        if !out.is_empty() {
            bytes += out.len();
            sock.write_all(&out).await?;
            sock.flush().await?;
        }
        if since.elapsed() >= Duration::from_secs(5) {
            let secs = since.elapsed().as_secs_f64();
            tracing::info!(
                fps = format!("{:.1}", f64::from(updates) / secs),
                kbps = format!("{:.0}", bytes as f64 * 8.0 / 1000.0 / secs),
                "stats"
            );
            (updates, bytes, since) = (0, 0, Instant::now());
        }
        while let Some(ev) = srv.poll_event() {
            match ev {
                ServerEvent::AuthFailed => {
                    // count before replying: the client must not be able to
                    // reconnect before the failure takes effect
                    sh.audit.record("auth_failed", &[("peer", peer)]);
                    lock_fail(sh, peer);
                    let out = srv.take_output();
                    sock.write_all(&out).await?;
                    // deliver the reason and close TLS cleanly (close_notify)
                    let _ = sock.shutdown().await;
                    anyhow::bail!("authentication failed");
                }
                ServerEvent::StartTls => {
                    let out = srv.take_output();
                    sock.write_all(&out).await?;
                    sock.flush().await?;
                    let acc = sh.tls.as_ref().expect("vencrypt only with TLS");
                    let hs = tokio::time::timeout_at(auth_deadline, acc.accept(sock));
                    sock = Box::new(
                        hs.await
                            .map_err(|_| anyhow::anyhow!("TLS handshake timeout"))?
                            .context("TLS handshake")?,
                    );
                    let sub = srv.tls_subtype().unwrap_or(0).to_string();
                    sh.audit.record("tls", &[("peer", peer), ("subtype", &sub)]);
                    if let Err(e) = srv.tls_established() {
                        // e.g. no password and nobody to approve: deliver
                        // the reason, then close cleanly
                        while srv.poll_event().is_some() {}
                        let out = srv.take_output();
                        let _ = sock.write_all(&out).await;
                        let _ = sock.shutdown().await;
                        sh.audit.record(
                            "rejected",
                            &[("peer", peer), ("reason", "nobody_to_approve")],
                        );
                        return Err(e.into());
                    }
                    // e.g. the X509Vnc challenge; send it now, before the next read
                    let out = srv.take_output();
                    sock.write_all(&out).await?;
                    sock.flush().await?;
                }
                // the verifier already recorded the right kind of login
                // (password_auth, device_auth or user_auth)
                ServerEvent::PlainLogin { .. } => {}
                ServerEvent::UpdateRequest { incremental, rect } => {
                    unacked = unacked.saturating_sub(1);
                    // a non-incremental request overrides the pending incremental one
                    let inc = incremental && view.pending.is_none_or(|(i, _)| i);
                    let r = match view.pending {
                        Some((_, p)) => p.union(&rect),
                        None => rect,
                    };
                    view.pending = Some((inc, r));
                }
                ServerEvent::Key(k) => {
                    idle.touch();
                    held.send(Input::Key(k));
                }
                ServerEvent::Pointer(p) => {
                    idle.touch();
                    held.send(Input::Pointer(p));
                }
                ServerEvent::Motion { dx, dy, buttons } => {
                    idle.touch();
                    if game && offers_game {
                        held.send(Input::Motion { dx, dy, buttons });
                    }
                }
                ServerEvent::Audio(on) => {
                    let on = on && offers_sound && authed;
                    if on != sound.is_some() {
                        sound = match on.then(audio::Listener::start) {
                            Some(Ok(l)) => Some(l),
                            Some(Err(e)) => {
                                tracing::warn!(%peer, "{e}");
                                None
                            }
                            None => None,
                        };
                        sh.audit.record(
                            "sound",
                            &[
                                ("peer", peer),
                                ("on", if sound.is_some() { "true" } else { "false" }),
                            ],
                        );
                    }
                }
                ServerEvent::GameMode(on) => {
                    idle.touch();
                    if game != (on && offers_game) {
                        game = on && offers_game;
                        held.release();
                        sh.audit.record(
                            "game_mode",
                            &[("peer", peer), ("on", if game { "true" } else { "false" })],
                        );
                    }
                }
                ServerEvent::Initialized { shared, version } => {
                    tracing::debug!(shared, ?version, "client ready");
                    if !slot.authenticated(peer) {
                        anyhow::bail!("client limit");
                    }
                    authed = true;
                    // without credentials, only with local authorization (allow_attended)
                    let ask = sh.cfg.ask_before_accept
                        || (srv.unauthenticated() && !sh.cfg.allow_no_auth);
                    let label = who.lock().map(|w| w.clone()).unwrap_or_default();
                    if ask {
                        _approval = tray::ask_once(&label, peer, !srv.unauthenticated()).await;
                        if _approval.is_none() {
                            sh.audit
                                .record("rejected", &[("peer", peer), ("reason", "local_user")]);
                            anyhow::bail!("refused by the local user");
                        }
                        sh.audit
                            .record("approved", &[("peer", peer), ("by", "local_user")]);
                        // the client's second channel opens with this
                        // approval; only over TLS, so nobody else sees it
                        if srv.unauthenticated() && srv.tls_subtype().is_some() {
                            ticket = lockout::peer_ip(peer).and_then(tray::issue_ticket);
                        }
                    }
                    let enc = if srv.tls_subtype().is_some() {
                        "tls"
                    } else {
                        "none"
                    };
                    sh.audit
                        .record("session", &[("peer", peer), ("encryption", enc)]);
                    if let Some(ip) = lockout::peer_ip(peer) {
                        sh.lockout.success(ip);
                    }
                }
                ServerEvent::Encodings(e) => tracing::debug!(?e, "encodings"),
                ServerEvent::PixelFormatChanged(pf) => {
                    fast = pf.bits_per_pixel == 8;
                    tracing::debug!(?pf, "format");
                }
                ServerEvent::CutText(_) => {}
            }
        }
        // session ticket for the native channel, as the answer to a pending
        // request (before the first frame, so the client can use it at once)
        if view.pending.is_some() {
            if let Some(t) = ticket.take() {
                if srv.send_ticket(&t) {
                    view.pending = None;
                    unacked += 1;
                    continue;
                }
            }
        }
        // tell the viewer about game mode, as the answer to a pending request
        if authed && offers_sound && !sound_offered && view.pending.is_some() {
            sound_offered = true;
            if srv.send_audio_offer() {
                view.pending = None;
                unacked += 1;
                continue;
            }
        }
        // with game mode off the viewer is told once (so it can say where to
        // turn it on) and the host never looks for games
        let look_game = knows_game && (offers_game || hint.is_none());
        if authed && look_game && view.pending.is_some() && tokio::time::Instant::now() >= next_look
        {
            next_look = tokio::time::Instant::now() + GAME_LOOK;
            let found = offers_game && openvnc_platform::game_running();
            if hint != Some(found) && srv.send_game_hint(found, offers_game) {
                hint = Some(found);
                view.pending = None;
                unacked += 1;
                continue;
            }
        }
        // answer the pending request if there is something new
        let wait = optimized && Instant::now() < next_update;
        // in game mode one frame may travel ahead of the viewer's request,
        // which hides one round trip of delay without piling frames up
        let ahead = game && view.sent.is_some() && unacked < FRAMES_IN_FLIGHT;
        let wanted = view
            .pending
            .or_else(|| ahead.then(|| (true, Rect::new(0, 0, size.0, size.1))));
        if let Some((inc, area)) = wanted.filter(|_| !wait) {
            let cur = frames.borrow().clone();
            let cur_size = (cur.fb.width(), cur.fb.height());
            if cur_size != size {
                if !srv.send_desktop_size(cur_size.0, cur_size.1) {
                    anyhow::bail!("screen changed size and the client does not accept DesktopSize");
                }
                size = cur_size;
                view.sent = None;
                view.pending = None;
                continue;
            }
            let fresh = view.sent.as_ref().is_none_or(|s| s.gen != cur.gen);
            if !inc || fresh {
                let (copies, rects) = match (&view.sent, inc) {
                    (Some(old), true) => plan(&old.fb, &cur.fb, area),
                    _ => (Vec::new(), vec![area]),
                };
                view.sent = Some(cur.clone());
                if !copies.is_empty() || !rects.is_empty() || !inc {
                    srv.send_update(&cur.fb, &copies, &rects)?;
                    updates += 1;
                    unacked += 1;
                    next_update = Instant::now() + Duration::from_secs(1) / config::OPTIMIZED_FPS;
                    view.pending = None;
                    continue;
                }
                // changed outside the requested area: keep waiting
            }
        }
        tokio::select! {
            n = sock.read(&mut buf) => {
                let n = n?;
                if n == 0 {
                    return Ok(());
                }
                if let Err(e) = srv.feed(&buf[..n]) {
                    // deliver the reason (e.g. a failed SecurityResult) and
                    // close cleanly (close_notify on TLS). A password failure
                    // counts before replying: the client must not be able to
                    // reconnect before the lockout takes effect
                    // nobody to approve is not a wrong password: no lockout
                    let unattended = nobody && e.to_string().contains(tray::NOBODY_TO_APPROVE);
                    while let Some(ev) = srv.poll_event() {
                        if matches!(ev, ServerEvent::AuthFailed) && !unattended {
                            sh.audit.record("auth_failed", &[("peer", peer)]);
                            lock_fail(sh, peer);
                        }
                    }
                    let out = srv.take_output();
                    let _ = sock.write_all(&out).await;
                    let _ = sock.shutdown().await;
                    sh.audit
                        .record("protocol_error", &[("peer", peer), ("error", &e.to_string())]);
                    return Err(e.into());
                }
            }
            p = async { sound.as_mut().expect("guarded").next().await }, if sound.is_some() => {
                match p {
                    Some(p) => srv.send_audio(&p),
                    None => sound = None,
                }
            }
            _ = tokio::time::sleep_until(next_update.into()), if wait && view.pending.is_some() => {}
            _ = tokio::time::sleep_until(next_look), if authed && look_game && view.pending.is_some() => {}
            // wakes up to notice a refusal that revoked this approval
            _ = tokio::time::sleep(Duration::from_secs(1)), if _approval.is_some() => {}
            r = frames.changed(), if (view.pending.is_some() || ahead) && !wait => {
                if r.is_err() {
                    anyhow::bail!("capture ended");
                }
            }
            _ = tokio::time::sleep_until(auth_deadline), if !authed => {
                sh.audit.record("auth_timeout", &[("peer", peer)]);
                let _ = sock.shutdown().await;
                anyhow::bail!("authentication timeout");
            }
            _ = tokio::time::sleep_until(idle.deadline().into()) => {
                if !idle.expired() {
                    continue;
                }
                sh.audit.record("idle_timeout", &[("peer", peer)]);
                let _ = sock.shutdown().await;
                return Ok(());
            }
        }
    }
}

/// Counts an authentication failure from `peer` and audits it if it turned
/// into a lockout.
pub(crate) fn lock_fail(sh: &Shared, peer: &str) {
    let Some(ip) = lockout::peer_ip(peer) else {
        return;
    };
    if let Some(d) = sh.lockout.fail(ip, Instant::now()) {
        let secs = d.as_secs().to_string();
        tracing::warn!(peer, secs, "IP blocked due to authentication failures");
        sh.audit
            .record("lockout", &[("peer", peer), ("secs", &secs)]);
    }
}

/// Forwards the audit to the central server on its own thread: bounded
/// queue, batched sending, best effort (failures only produce a warning and
/// the secret never goes to the log).
fn start_audit_forward(cfg: &config::Config, audit: &AuditLog) -> anyhow::Result<()> {
    let (Some(url), Some(id)) = (&cfg.central_url, &cfg.central_machine_id) else {
        return Ok(());
    };
    let secret = cfg
        .central_secret()
        .ok_or_else(|| anyhow::anyhow!("central_secret missing"))?;
    let ca = match &cfg.oidc_ca {
        Some(p) => Some(std::fs::read(p).with_context(|| format!("reading {}", p.display()))?),
        None => None,
    };
    let c = openvnc_security::central::Central::new(url, ca.as_deref())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<String>(1024);
    audit.set_forward(tx);
    let id = id.clone();
    std::thread::Builder::new()
        .name("audit-central".into())
        .spawn(move || {
            let mut warned = false;
            while let Ok(first) = rx.recv() {
                let mut batch = first;
                while let Ok(l) = rx.try_recv() {
                    batch.push('\n');
                    batch.push_str(&l);
                    if batch.len() > 128 * 1024 {
                        break;
                    }
                }
                match c.send_audit(&id, &secret, &batch) {
                    Ok(()) => warned = false,
                    Err(e) if !warned => {
                        tracing::warn!("audit not sent to the central server: {e}");
                        warned = true;
                    }
                    Err(_) => {}
                }
            }
        })?;
    tracing::info!(%url, "audit forwarded to the central server");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduced_frames_have_at_most_256_colors() {
        let mut fb = Framebuffer::new(256, 64, DEFAULT_MAX_BYTES).unwrap();
        for y in 0..64u16 {
            let row: Vec<[u8; 4]> = (0..256u32)
                .map(|x| [x as u8, (y * 4) as u8, 255 - x as u8, 255])
                .collect();
            fb.put_rgba_row(0, y, &row);
        }
        assert_eq!(shown(&fb, false).data(), fb.data());
        let small = shown(&fb, true);
        let colors: std::collections::HashSet<&[u8]> = small.data().chunks_exact(4).collect();
        assert!(colors.len() <= 256);
        // reducing again changes nothing
        assert_eq!(shown(&small, true).data(), small.data());
    }
    use openvnc_rfb::{Client, Config as CConfig, Event};

    /// The command line that setup.ps1 and OpenVNC Config register.
    #[test]
    fn service_command_line_parses() {
        let cli = Cli::try_parse_from([
            "openvnc-host",
            "service",
            "--config",
            r"C:\ProgramData\OpenVNC\openvnc.toml",
        ])
        .unwrap();
        assert!(matches!(cli.cmd, Some(Cmd::Service)));
        assert!(cli.config.is_some());
    }

    async fn start(cfg: Config, pw: Option<&str>) -> std::net::SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let pw = pw.map(String::from);
        tokio::spawn(async move { run(l, cfg, pw, None).await });
        addr
    }

    async fn pump(sock: &mut TcpStream, c: &mut Client, buf: &mut [u8]) -> Vec<Event> {
        let out = c.take_output();
        if !out.is_empty() {
            sock.write_all(&out).await.unwrap();
        }
        let n = tokio::time::timeout(Duration::from_secs(5), sock.read(buf))
            .await
            .expect("timeout")
            .unwrap();
        assert!(n > 0, "server closed");
        c.feed(&buf[..n]).unwrap();
        std::iter::from_fn(|| c.poll_event()).collect()
    }

    #[tokio::test]
    async fn two_clients_see_animation() {
        let cfg = Config {
            test_pattern_size: (200, 120),
            max_fps: 60,
            ..Default::default()
        };
        let addr = start(cfg, Some("test")).await;
        let mut socks = Vec::new();
        for _ in 0..2 {
            let s = TcpStream::connect(addr).await.unwrap();
            let c = Client::new(CConfig {
                password: Some(Password::new("test")),
                ..Default::default()
            });
            socks.push((s, c, vec![0u8; 1 << 16]));
        }
        for (s, c, buf) in &mut socks {
            let mut updates = 0;
            let mut snaps = Vec::new();
            while updates < 4 {
                for e in pump(s, c, buf).await {
                    if e == Event::UpdateComplete {
                        updates += 1;
                        snaps.push(c.framebuffer().unwrap().data().to_vec());
                        c.request_incremental();
                    }
                }
            }
            assert_eq!(c.framebuffer().unwrap().width(), 200);
            // the animation arrived: successive frames differ
            assert!(snaps.windows(2).any(|w| w[0] != w[1]));
        }
    }

    #[tokio::test]
    async fn incremental_matches_server_frame() {
        let cfg = Config {
            test_pattern_size: (160, 100),
            allow_no_auth: true,
            ..Default::default()
        };
        let addr = start(cfg, None).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        let mut c = Client::new(CConfig::default());
        let mut buf = vec![0u8; 1 << 16];
        loop {
            if pump(&mut s, &mut c, &mut buf)
                .await
                .contains(&Event::UpdateComplete)
            {
                break;
            }
        }
        // the received frame is exactly one of the pattern's frames
        let got = c.framebuffer().unwrap().data().to_vec();
        let mut tp = TestPattern::new(160, 100);
        let mut want = Framebuffer::new(160, 100, DEFAULT_MAX_BYTES).unwrap();
        let hit = (0..10_000).any(|_| {
            tp.capture(&mut want).unwrap();
            want.data() == got.as_slice()
        });
        assert!(hit, "received frame does not match the pattern");
    }

    #[test]
    fn plan_uses_copyrect_for_scroll() {
        let mut a = Framebuffer::new(256, 256, DEFAULT_MAX_BYTES).unwrap();
        for y in 0..256u16 {
            a.fill_rect(Rect::new(0, y, 256, 1), [y as u8, 0, 0, 255]);
            a.fill_rect(Rect::new(y, y, 3, 1), [0, 255, 0, 255]);
        }
        let mut b = a.clone();
        b.copy_rect(0, 20, Rect::new(0, 0, 256, 236));
        let full = Rect::new(0, 0, 256, 256);
        let (copies, rects) = plan(&a, &b, full);
        assert_eq!(copies, vec![(Rect::new(0, 0, 256, 236), 0, 20)]);
        // only the bottom strip is left
        let mut sim = a.clone();
        sim.copy_rect(0, 20, Rect::new(0, 0, 256, 236));
        for r in &rects {
            sim.copy_from(&b, *r);
        }
        assert_eq!(sim.data(), b.data());
        assert!(rects.iter().all(|r| r.y >= 192));
    }

    #[test]
    fn intersect_works() {
        let a = Rect::new(0, 0, 10, 10);
        assert_eq!(
            intersect(a, Rect::new(5, 5, 10, 10)),
            Some(Rect::new(5, 5, 5, 5))
        );
        assert_eq!(intersect(a, Rect::new(10, 0, 5, 5)), None);
    }

    /// Full VeNCrypt handshake through the real server; returns the result
    /// (`Ok` = reached the first frame).
    async fn tls_session(
        addr: std::net::SocketAddr,
        fp: String,
        cc: CConfig,
    ) -> Result<(), String> {
        use openvnc_transport::tls::{ClientTls, Trust};
        let tls = ClientTls {
            trust: Trust::Pinned(fp),
        };
        let mut sock: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
        let mut c = Client::new(CConfig {
            require_tls: true,
            ..cc
        });
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let out = c.take_output();
            if !out.is_empty() {
                sock.write_all(&out).await.unwrap();
                sock.flush().await.unwrap();
            }
            let mut start = false;
            while let Some(e) = c.poll_event() {
                match e {
                    Event::StartTls => start = true,
                    Event::UpdateComplete => return Ok(()),
                    _ => {}
                }
            }
            if start {
                sock = Box::new(
                    tls.connect(sock, "localhost", "t")
                        .await
                        .map_err(|e| e.to_string())?,
                );
                c.tls_established().map_err(|e| e.to_string())?;
                continue;
            }
            let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf))
                .await
                .expect("timeout")
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("server closed".into());
            }
            c.feed(&buf[..n]).map_err(|e| e.to_string())?;
        }
    }

    fn tls_cfg(dir: &std::path::Path) -> Config {
        Config {
            test_pattern_size: (64, 48),
            require_tls: true,
            tls: true,
            state_dir: Some(dir.to_path_buf()),
            ..Default::default()
        }
    }

    async fn native_roundtrip(t: openvnc_client::native::NativeTransport) {
        use openvnc_client::native::*;
        use openvnc_transport::tls::{ClientTls, Trust};
        let dir = tempfile::tempdir().unwrap();
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut cfg = tls_cfg(dir.path());
        // like an installed host: with control, so monitors are announced
        cfg.view_only = false;
        cfg.native_listen = Some(([127, 0, 0, 1], port).into());
        let fp = identity(&cfg).unwrap().fingerprint();
        start(cfg, Some("test")).await;
        let mut o = NativeOptions {
            address: format!("127.0.0.1:{port}"),
            tls: ClientTls {
                trust: Trust::Pinned(fp),
            },
            transport: t,
            auth: NativeAuth::Password("test".into()),
            timeout: std::time::Duration::from_secs(5),
        };
        let mut c = None;
        for _ in 0..50 {
            match NativeClient::connect(&o).await {
                Ok(x) => {
                    c = Some(x);
                    break;
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            }
        }
        let mut c = c.expect("native connection");
        assert_eq!(
            (c.framebuffer().width(), c.framebuffer().height()),
            (64, 48)
        );
        // the monitors are announced and the first frame arrives
        let (mut screens, mut frame) = (false, false);
        while !(screens && frame) {
            let ev = tokio::time::timeout(std::time::Duration::from_secs(5), c.next_event())
                .await
                .unwrap()
                .unwrap();
            match ev {
                NativeEvent::ScreenInfo { .. } => screens = true,
                NativeEvent::Frame(r) => frame |= !r.is_empty(),
                _ => {}
            }
        }
        assert!(c.framebuffer().data().iter().any(|&b| b != 0));
        c.send_input(openvnc_protocol::Input::Pointer {
            x: 1,
            y: 1,
            buttons: 0,
        })
        .unwrap();
        c.close().await;
        // a wrong password is refused
        o.auth = NativeAuth::Password("wrong".into());
        assert!(NativeClient::connect(&o).await.is_err());
    }

    /// Hostile peers against a running host: malformed and oversized frames
    /// before authentication, then many connections that open and drop.
    /// The host must survive, release every slot and still serve a real
    /// client.
    #[tokio::test]
    async fn native_hostile_peers() {
        use openvnc_client::native::*;
        use openvnc_transport::tls::{ClientTls, Trust};
        let dir = tempfile::tempdir().unwrap();
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut cfg = tls_cfg(dir.path());
        cfg.native_listen = Some(([127, 0, 0, 1], port).into());
        let fp = identity(&cfg).unwrap().fingerprint();
        start(cfg, Some("test")).await;
        let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
        let tls = ClientTls {
            trust: Trust::Pinned(fp.clone()),
        };
        let mut up = false;
        for _ in 0..50 {
            if TcpStream::connect(addr).await.is_ok() {
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(up, "native listener");
        let hostile: Vec<Vec<u8>> = vec![
            // header announcing 4 GiB
            vec![0, 0, 0, 1, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF],
            // reserved flag bits set
            vec![0, 0, 0, 1, 0xFF, 0xFF, 0, 0, 0, 0],
            // AUTH_REQUEST before CLIENT_HELLO
            vec![0, 0, 0, 3, 0, 0, 0, 0, 0, 1, 1],
            // unknown type
            vec![0, 0, 0x7F, 0x7F, 0, 0, 0, 0, 0, 0],
            // a future header version
            vec![0, 9, 0, 1, 0, 0, 0, 0, 0, 0],
            // announces a payload and never sends it
            vec![0, 0, 0, 1, 0, 0, 0, 0, 0x10, 0],
            // plain garbage
            (0..=255u8).collect(),
        ];
        for (i, bytes) in hostile.iter().enumerate() {
            let sock: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
            let Ok(mut s) = tls.connect(sock, "localhost", "t").await else {
                panic!("TLS {i}");
            };
            let _ = s.write_all(bytes).await;
            let _ = s.flush().await;
            if i == 5 {
                // truncated payload: drop the connection mid-message
                drop(s);
                continue;
            }
            let mut buf = [0u8; 4096];
            // the host must close (or answer and close), never hang
            let end = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            })
            .await;
            assert!(end.is_ok(), "host kept hostile connection {i} open");
        }
        // many connections that open (some through TLS) and drop at once
        for i in 0..200 {
            let sock = TcpStream::connect(addr).await.unwrap();
            if i % 4 == 0 {
                let _ = tls
                    .connect(Box::new(sock) as BoxStream, "localhost", "t")
                    .await;
            }
        }
        // the slots came back: a real client still gets in, over both transports
        for t in [NativeTransport::Tcp, NativeTransport::Quic] {
            let o = NativeOptions {
                address: format!("127.0.0.1:{port}"),
                tls: ClientTls {
                    trust: Trust::Pinned(fp.clone()),
                },
                transport: t,
                auth: NativeAuth::Password("test".into()),
                timeout: Duration::from_secs(5),
            };
            let mut ok = false;
            for _ in 0..40 {
                if let Ok(c) = NativeClient::connect(&o).await {
                    c.close().await;
                    ok = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(ok, "host unusable after hostile peers");
        }
    }

    /// Idle pre-auth sockets from other addresses must not lock a real client
    /// out (slowloris across IPs).
    #[tokio::test]
    async fn native_preauth_flood_many_addresses() {
        use openvnc_client::native::*;
        use openvnc_transport::tls::{ClientTls, Trust};
        let dir = tempfile::tempdir().unwrap();
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut cfg = tls_cfg(dir.path());
        cfg.native_listen = Some(([0, 0, 0, 0], port).into());
        let fp = identity(&cfg).unwrap().fingerprint();
        start(cfg, Some("test")).await;
        let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
        for _ in 0..50 {
            if TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        // 16 idle sockets from 4 other loopback addresses
        let mut idle = Vec::new();
        for host in 2..6u8 {
            for _ in 0..4 {
                let s = tokio::net::TcpSocket::new_v4().unwrap();
                // macOS only has 127.0.0.1 on loopback: no other source address
                if s.bind(([127, 0, 0, host], 0).into()).is_err() {
                    break;
                }
                idle.push(s.connect(addr).await.unwrap());
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let o = NativeOptions {
            address: format!("127.0.0.1:{port}"),
            tls: ClientTls {
                trust: Trust::Pinned(fp),
            },
            transport: NativeTransport::Tcp,
            auth: NativeAuth::Password("test".into()),
            timeout: Duration::from_secs(5),
        };
        let r = NativeClient::connect(&o).await;
        assert!(
            r.is_ok(),
            "idle pre-auth sockets locked the host: {:?}",
            r.err()
        );
        r.unwrap().close().await;
        drop(idle);
    }

    /// `max_clients` still holds, now counted after authentication, and the
    /// place comes back when the client leaves.
    #[tokio::test]
    async fn native_client_limit_after_auth() {
        use openvnc_client::native::*;
        use openvnc_transport::tls::{ClientTls, Trust};
        let dir = tempfile::tempdir().unwrap();
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut cfg = tls_cfg(dir.path());
        cfg.max_clients = 1;
        cfg.native_listen = Some(([127, 0, 0, 1], port).into());
        let fp = identity(&cfg).unwrap().fingerprint();
        start(cfg, Some("test")).await;
        let o = NativeOptions {
            address: format!("127.0.0.1:{port}"),
            tls: ClientTls {
                trust: Trust::Pinned(fp),
            },
            transport: NativeTransport::Tcp,
            auth: NativeAuth::Password("test".into()),
            timeout: Duration::from_secs(5),
        };
        let mut first = None;
        for _ in 0..50 {
            if let Ok(c) = NativeClient::connect(&o).await {
                first = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let first = first.expect("first client");
        assert!(NativeClient::connect(&o).await.is_err(), "limit ignored");
        first.close().await;
        let mut ok = false;
        for _ in 0..40 {
            if let Ok(c) = NativeClient::connect(&o).await {
                c.close().await;
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ok, "place not released");
    }

    /// QUIC through a proxy that drops 10% of the datagrams each way.
    #[tokio::test]
    async fn native_quic_packet_loss() {
        use openvnc_client::native::*;
        use openvnc_transport::tls::{ClientTls, Trust};
        let dir = tempfile::tempdir().unwrap();
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut cfg = tls_cfg(dir.path());
        cfg.view_only = false;
        cfg.native_listen = Some(([127, 0, 0, 1], port).into());
        let fp = identity(&cfg).unwrap().fingerprint();
        start(cfg, Some("test")).await;
        let server: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
        let front = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        back.connect(server).await.unwrap();
        let proxy = front.local_addr().unwrap();
        let client = std::sync::Arc::new(std::sync::Mutex::new(None));
        let seed = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0x9E37_79B9));
        let drop_it = |s: &std::sync::atomic::AtomicU64| {
            let mut x = s.load(std::sync::atomic::Ordering::Relaxed);
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            s.store(x, std::sync::atomic::Ordering::Relaxed);
            x % 10 == 0
        };
        {
            let (front, back, client, seed) =
                (front.clone(), back.clone(), client.clone(), seed.clone());
            tokio::spawn(async move {
                let mut b = vec![0u8; 65536];
                while let Ok((n, from)) = front.recv_from(&mut b).await {
                    *client.lock().unwrap() = Some(from);
                    if !drop_it(&seed) {
                        let _ = back.send(&b[..n]).await;
                    }
                }
            });
        }
        {
            let (front, back, client, seed) =
                (front.clone(), back.clone(), client.clone(), seed.clone());
            tokio::spawn(async move {
                let mut b = vec![0u8; 65536];
                while let Ok(n) = back.recv(&mut b).await {
                    let to = *client.lock().unwrap();
                    if let Some(to) = to {
                        if !drop_it(&seed) {
                            let _ = front.send_to(&b[..n], to).await;
                        }
                    }
                }
            });
        }
        let o = NativeOptions {
            address: proxy.to_string(),
            tls: ClientTls {
                trust: Trust::Pinned(fp),
            },
            transport: NativeTransport::Quic,
            auth: NativeAuth::Password("test".into()),
            timeout: Duration::from_secs(10),
        };
        let mut c = None;
        for _ in 0..20 {
            if let Ok(x) = NativeClient::connect(&o).await {
                c = Some(x);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut c = c.expect("QUIC connection under loss");
        let mut frames = 0;
        let end = tokio::time::Instant::now() + Duration::from_secs(10);
        while frames < 3 && tokio::time::Instant::now() < end {
            if let Ok(Ok(NativeEvent::Frame(r))) =
                tokio::time::timeout(Duration::from_secs(5), c.next_event()).await
            {
                frames += usize::from(!r.is_empty());
            }
        }
        assert!(frames > 0, "no frame under 10% loss");
        for i in 0..200u16 {
            let _ = c.send_input(openvnc_protocol::Input::Pointer {
                x: i % 64,
                y: i % 48,
                buttons: 0,
            });
        }
        c.close().await;
    }

    #[tokio::test]
    async fn native_quic() {
        native_roundtrip(openvnc_client::native::NativeTransport::Quic).await;
    }

    #[tokio::test]
    async fn native_tcp_tls() {
        native_roundtrip(openvnc_client::native::NativeTransport::Tcp).await;
    }

    /// Sends a file to the server and receives another one from it, over loopback.
    #[tokio::test]
    async fn native_file_transfer() {
        use openvnc_client::native::*;
        use openvnc_transport::tls::{ClientTls, Trust};
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut cfg = tls_cfg(dir.path());
        cfg.native_listen = Some(([127, 0, 0, 1], port).into());
        cfg.files_send = true;
        cfg.files_receive = true;
        cfg.files_dir = Some(dir.path().join("srv-in"));
        let fp = identity(&cfg).unwrap().fingerprint();
        files::set_sending(true);
        start(cfg, Some("test")).await;
        let o = NativeOptions {
            address: format!("127.0.0.1:{port}"),
            tls: ClientTls {
                trust: Trust::Pinned(fp),
            },
            transport: NativeTransport::Tcp,
            auth: NativeAuth::Password("test".into()),
            timeout: Duration::from_secs(5),
        };
        let mut c = None;
        for _ in 0..50 {
            match NativeClient::connect(&o).await {
                Ok(x) => {
                    c = Some(x);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        let mut c = c.expect("native connection");
        c.set_download_dir(dir.path().join("cli-in"), u64::MAX);
        async fn ev(c: &mut NativeClient) -> NativeEvent {
            tokio::time::timeout(Duration::from_secs(10), c.next_event())
                .await
                .expect("timed out")
                .expect("event")
        }

        // client -> server (more than one chunk)
        let up: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let src = dir.path().join("upload.bin");
        std::fs::write(&src, &up).unwrap();
        let id = c.offer_file(src).unwrap();
        let mut answered = false;
        loop {
            match ev(&mut c).await {
                NativeEvent::FileAnswer { id: i, accepted } if i == id => {
                    assert!(accepted);
                    answered = true;
                }
                NativeEvent::FileSent { id: i, bytes } if i == id => {
                    assert_eq!(bytes, up.len() as u64);
                    break;
                }
                NativeEvent::FileFailed { reason, .. } => panic!("{reason}"),
                _ => {}
            }
        }
        assert!(answered);
        let dest = dir.path().join("srv-in").join("upload.bin");
        let mut ok = false;
        for _ in 0..100 {
            if std::fs::read(&dest).ok().as_deref() == Some(&up[..]) {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ok, "server did not write the file");

        // server -> client (the session already subscribed to offers)
        let down = b"hello from the server".to_vec();
        let src = dir.path().join("download.txt");
        std::fs::write(&src, &down).unwrap();
        assert!(files::offer_file(src) >= 1);
        let got = loop {
            match ev(&mut c).await {
                NativeEvent::FileOffer { id, name, size } if name == "download.txt" => {
                    assert_eq!(size, down.len() as u64);
                    c.accept_file(id).unwrap();
                }
                NativeEvent::FileOffer { id, .. } => c.reject_file(id).unwrap(),
                NativeEvent::FileReceived { path, .. } => break path,
                NativeEvent::FileFailed { reason, .. } => panic!("{reason}"),
                _ => {}
            }
        };
        assert_eq!(std::fs::read(got).unwrap(), down);
        c.close().await;
    }

    /// RFB: idle pre-auth sockets from other addresses must not take the
    /// client places; `max_clients` still holds after authentication.
    #[tokio::test]
    async fn rfb_preauth_flood_and_client_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = tls_cfg(dir.path());
        cfg.max_clients = 2;
        let fp = identity(&cfg).unwrap().fingerprint();
        let addr = start(cfg, Some("test")).await;
        let cc = || CConfig {
            password: Some(Password::new("test")),
            ..Default::default()
        };
        let mut idle = Vec::new();
        for host in 2..6u8 {
            for _ in 0..4 {
                let s = tokio::net::TcpSocket::new_v4().unwrap();
                // macOS only has 127.0.0.1 on loopback: no other source address
                if s.bind(([127, 0, 0, host], 0).into()).is_err() {
                    break;
                }
                idle.push(s.connect(addr).await.unwrap());
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        tls_session(addr, fp.clone(), cc())
            .await
            .expect("idle pre-auth sockets locked the RFB host");
        drop(idle);
        // two clients that stay connected fill the limit; a third is refused
        let hold = |fp: String| {
            tokio::spawn(async move {
                use openvnc_transport::tls::{ClientTls, Trust};
                let tls = ClientTls {
                    trust: Trust::Pinned(fp),
                };
                let mut sock: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
                let mut c = Client::new(CConfig {
                    require_tls: true,
                    password: Some(Password::new("test")),
                    ..Default::default()
                });
                let mut buf = vec![0u8; 1 << 16];
                loop {
                    let out = c.take_output();
                    if !out.is_empty() && sock.write_all(&out).await.is_err() {
                        return;
                    }
                    let mut start = false;
                    while let Some(e) = c.poll_event() {
                        if matches!(e, Event::StartTls) {
                            start = true;
                        }
                    }
                    if start {
                        sock = Box::new(tls.connect(sock, "localhost", "t").await.unwrap());
                        c.tls_established().unwrap();
                        continue;
                    }
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if c.feed(&buf[..n]).is_err() {
                                return;
                            }
                        }
                    }
                }
            })
        };
        let a = hold(fp.clone());
        let b = hold(fp.clone());
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            tls_session(addr, fp.clone(), cc()).await.is_err(),
            "max_clients ignored"
        );
        a.abort();
        b.abort();
        tokio::time::sleep(Duration::from_millis(300)).await;
        tls_session(addr, fp, cc())
            .await
            .expect("places not released");
    }

    #[tokio::test]
    async fn tls_with_pinned_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = tls_cfg(dir.path());
        let fp = identity(&cfg).unwrap().fingerprint();
        let addr = start(cfg, Some("test")).await;
        let cc = || CConfig {
            password: Some(Password::new("test")),
            ..Default::default()
        };
        tls_session(addr, fp, cc()).await.unwrap();
        // wrong fingerprint: the handshake fails
        let other = ServerIdentity::self_signed(&["localhost".into()])
            .unwrap()
            .fingerprint();
        assert!(tls_session(addr, other, cc()).await.is_err());
        // a client without TLS gets nothing (no downgrade)
        let mut s = TcpStream::connect(addr).await.unwrap();
        let mut c = Client::new(cc());
        let mut buf = vec![0u8; 4096];
        let mut failed = false;
        for _ in 0..4 {
            let out = c.take_output();
            s.write_all(&out).await.unwrap();
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 || c.feed(&buf[..n]).is_err() {
                failed = true;
                break;
            }
        }
        assert!(failed);
        let log = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
        assert!(log.contains("\"tls\""), "{log}");
    }

    #[tokio::test]
    async fn paired_device_then_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = tls_cfg(dir.path());
        cfg.pairing = true;
        let fp = identity(&cfg).unwrap().fingerprint();
        let st = DeviceStore::new(cfg.devices_path());
        let (d, tok) = st.pair("notebook").unwrap();
        let addr = start(cfg, None).await;
        let cc = |t: &str| CConfig {
            username: Some(d.id.clone()),
            password: Some(Password::new(t)),
            ..Default::default()
        };
        tls_session(addr, fp.clone(), cc(tok.as_str()))
            .await
            .unwrap();
        assert!(tls_session(addr, fp.clone(), cc("wrong")).await.is_err());
        st.revoke(&d.id).unwrap();
        assert!(tls_session(addr, fp, cc(tok.as_str())).await.is_err());
        let log = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
        assert!(log.contains("\"device_auth\""), "{log}");
        assert!(log.contains("revoked"), "{log}");
        assert!(log.contains("bad_token"), "{log}");
    }

    /// require_central: the right password is refused on RFB and the refusal
    /// goes to the audit (without the password).
    #[tokio::test]
    async fn require_central_refuses_password() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = tls_cfg(dir.path());
        cfg.native_listen = Some("127.0.0.1:0".parse().unwrap());
        cfg.oidc_issuer = Some("https://central.example".into());
        cfg.oidc_client_id = Some("openvnc".into());
        cfg.central_machine_id = Some("m-1".into());
        cfg.require_central = true;
        let fp = identity(&cfg).unwrap().fingerprint();
        let addr = start(cfg, Some("right-pw")).await;
        let cc = CConfig {
            password: Some(Password::new("right-pw")),
            ..Default::default()
        };
        assert!(tls_session(addr, fp, cc).await.is_err());
        let log = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
        assert!(log.contains("\"reason\":\"require_central\""), "{log}");
        assert!(!log.contains("right-pw"), "password leaked into the audit");
    }

    /// End to end: 5 wrong passwords block the IP, even the right password,
    /// and the lockout goes to the audit.
    #[tokio::test]
    async fn brute_force_blocks_the_ip() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = tls_cfg(dir.path());
        let fp = identity(&cfg).unwrap().fingerprint();
        let addr = start(cfg, Some("right-pw")).await;
        let cc = |p: &str| CConfig {
            password: Some(Password::new(p)),
            ..Default::default()
        };
        tls_session(addr, fp.clone(), cc("right-pw")).await.unwrap();
        for _ in 0..lockout::FREE_FAILS {
            assert!(tls_session(addr, fp.clone(), cc("wrong-pw")).await.is_err());
        }
        // blocked: not even the right password gets in
        assert!(tls_session(addr, fp, cc("right-pw")).await.is_err());
        let log = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
        assert!(log.contains("\"lockout\""), "{log}");
        assert!(log.contains("\"reason\":\"lockout\""), "{log}");
        assert!(
            !log.contains("wrong-pw") && !log.contains("right-pw"),
            "password in the log: {log}"
        );
    }
}
