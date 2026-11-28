//! `openvnc`: command-line VNC client.
//!
//! The password is never accepted as an argument (it would end up in the shell
//! history and visible in `ps`): use the `OPENVNC_PASSWORD` variable or `--password-stdin`.

use std::io::BufRead;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use openvnc_client::{Command, ConnectOptions, Session, SessionEvent};
use openvnc_core::input::keysym;
use openvnc_core::{KeyEvent, PointerEvent};
use openvnc_rfb::Password;
use openvnc_transport::tls::{load_certs, normalize_fingerprint, ClientTls, KnownHosts, Trust};

#[derive(Parser)]
#[command(name = "openvnc", version, about = "VNC client (RFB 3.3/3.7/3.8)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args)]
struct Conn {
    /// host, host:display (e.g. host:1 = 5901) or host::port
    address: String,
    /// Reads the password from the first line of standard input
    #[arg(long)]
    password_stdin: bool,
    /// Requests exclusive access (disconnects other clients)
    #[arg(long)]
    exclusive: bool,
    /// Total timeout in seconds (covers the 30 s host approval window)
    #[arg(long, default_value_t = 45)]
    timeout: u64,
    /// Requires VeNCrypt (TLS 1.3); no downgrade to plaintext
    #[arg(long)]
    tls: bool,
    /// Pins the certificate's SHA-256 fingerprint (implies --tls)
    #[arg(long, value_name = "SHA256")]
    pin: Option<String>,
    /// Trust on first use: accepts and records a not yet known server
    /// in known_hosts (implies --tls; afterwards requires the same certificate)
    #[arg(long)]
    tofu_accept: bool,
    /// Uses known_hosts without accepting new hosts (implies --tls)
    #[arg(long)]
    tofu: bool,
    /// Extra PEM CA to validate the certificate (implies --tls)
    #[arg(long, value_name = "PEM")]
    ca: Option<PathBuf>,
    /// User / paired device id (VeNCrypt X509Plain)
    #[arg(long)]
    user: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Connects and saves the framebuffer as PNG
    Screenshot {
        #[command(flatten)]
        conn: Conn,
        /// Output file
        #[arg(short, long, default_value = "screenshot.png")]
        output: PathBuf,
    },
    /// Types text on the server (KeyEvents; a line break becomes Return)
    Type {
        #[command(flatten)]
        conn: Conn,
        /// Clicks at X,Y before typing (to focus a window)
        #[arg(long, value_parser = parse_xy)]
        at: Option<(u16, u16)>,
        /// Text to type
        text: String,
    },
    /// OpenVNC native protocol (QUIC with TCP+TLS fallback): saves a PNG
    Native {
        #[command(flatten)]
        conn: Conn,
        /// Transport: auto, quic or tcp
        #[arg(long, default_value = "auto")]
        transport: String,
        /// SSO login (OpenID Connect): shows a code to approve in the browser
        #[arg(long)]
        sso: bool,
        /// Extra CA (PEM) of the SSO provider, if not installed on the system
        #[arg(long, value_name = "PEM")]
        sso_ca: Option<PathBuf>,
        /// Company central server (https://...): `address` becomes the machine
        /// id. Without `--user`, signs in with the session account (Kerberos);
        /// with `--user`, password from OPENVNC_CENTRAL_PASSWORD, --password-stdin
        /// or prompted in the terminal.
        #[arg(long, value_name = "URL")]
        central: Option<String>,
        /// CA (PEM) of the central server (`openvnc-central export-ca`)
        #[arg(long, value_name = "PEM")]
        central_ca: Option<PathBuf>,
        /// Never attempts Kerberos login with the session account on the central server
        #[arg(long)]
        no_kerberos: bool,
        /// After the first frame, sends a Shift press and release (control
        /// permission test; types nothing)
        #[arg(long)]
        nudge: bool,
        /// Output file
        #[arg(short, long, default_value = "screenshot.png")]
        output: PathBuf,
    },
    /// Signs in to the central server and lists the allowed machines
    CentralLogin {
        /// Central server URL (https://...)
        url: String,
        /// Central server user (without it, signs in with the session account via
        /// Kerberos)
        #[arg(long)]
        user: Option<String>,
        /// Never attempts Kerberos login with the session account
        #[arg(long)]
        no_kerberos: bool,
        /// CA (PEM) of the central server
        #[arg(long, value_name = "PEM")]
        ca: Option<PathBuf>,
        /// Reads the password from the first line of standard input
        #[arg(long)]
        password_stdin: bool,
    },
    /// Connects and shows server information
    Info {
        #[command(flatten)]
        conn: Conn,
    },
}

fn options(c: &Conn) -> anyhow::Result<ConnectOptions> {
    let addr = openvnc_transport::parse_address(&c.address)?;
    let mut o = ConnectOptions::new(addr);
    o.reconnect = false;
    o.config.shared = !c.exclusive;
    o.tls = tls_options(c)?;
    o.config.username = c.user.clone();
    o.config.password = if c.password_stdin {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        Some(Password::new(line.trim_end_matches(['\r', '\n'])))
    } else {
        std::env::var("OPENVNC_PASSWORD").ok().map(Password::new)
    };
    Ok(o)
}

fn tls_options(c: &Conn) -> anyhow::Result<Option<ClientTls>> {
    let modes = [c.pin.is_some(), c.tofu || c.tofu_accept, c.ca.is_some()];
    if modes.iter().filter(|m| **m).count() > 1 {
        bail!("use only one of --pin, --tofu/--tofu-accept, --ca");
    }
    let trust = if let Some(fp) = &c.pin {
        Trust::Pinned(normalize_fingerprint(fp)?)
    } else if c.tofu || c.tofu_accept {
        let path = KnownHosts::default_path()
            .ok_or_else(|| anyhow::anyhow!("no directory for known_hosts"))?;
        Trust::Tofu {
            store: KnownHosts::new(path),
            accept_new: c.tofu_accept,
        }
    } else if let Some(ca) = &c.ca {
        Trust::WebPki {
            extra_roots: load_certs(&std::fs::read(ca)?)?,
        }
    } else if c.tls {
        Trust::default()
    } else {
        if c.user.is_some() {
            bail!("--user requires TLS (--tls, --pin, --tofu or --ca)");
        }
        return Ok(None);
    };
    Ok(Some(ClientTls { trust }))
}

/// Central server password: environment variable, stdin or terminal.
/// Never comes from an argument.
fn central_password(stdin: bool) -> anyhow::Result<String> {
    if !stdin {
        if let Ok(p) = std::env::var("OPENVNC_CENTRAL_PASSWORD") {
            return Ok(p);
        }
        eprint!("central server password: ");
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let p = line.trim_end_matches(['\r', '\n']).to_owned();
    if p.is_empty() {
        bail!("empty password");
    }
    Ok(p)
}

fn central_client(
    url: &str,
    ca: Option<&PathBuf>,
) -> anyhow::Result<openvnc_security::central::Central> {
    let pem = match ca {
        Some(p) => Some(std::fs::read(p).with_context(|| format!("reading {}", p.display()))?),
        None => None,
    };
    openvnc_security::central::Central::new(url, pem.as_deref()).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Central server session: user and password with `user`; without it, the
/// system session account (Kerberos), unless `no_kerberos`.
fn central_session(
    central: &openvnc_security::central::Central,
    user: Option<&str>,
    password_stdin: bool,
    no_kerberos: bool,
) -> anyhow::Result<openvnc_security::central::Session> {
    if let Some(user) = user {
        let pw = central_password(password_stdin)?;
        let s = central
            .login(user, &pw)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        drop(pw);
        return Ok(s);
    }
    if no_kerberos {
        bail!("provide --user (Kerberos login was disabled with --no-kerberos)");
    }
    match central.login_negotiate_opt() {
        Ok(Some(s)) => {
            eprintln!(
                "central: signed in as {} (session account, Kerberos)",
                s.display.as_deref().unwrap_or(&s.user)
            );
            Ok(s)
        }
        Ok(None) => bail!("the central server does not accept Kerberos: provide --user"),
        Err(e) => bail!("{e}; use --user to sign in with user and password"),
    }
}

/// Central server mode: login, ticket for the machine and native options
/// with the ticket in place of the OIDC token.
fn central_native(
    c: &Conn,
    url: &str,
    ca: Option<&PathBuf>,
    transport: openvnc_client::native::NativeTransport,
    no_kerberos: bool,
) -> anyhow::Result<openvnc_client::native::NativeOptions> {
    use openvnc_client::native::*;
    let central = central_client(url, ca)?;
    let s = central_session(&central, c.user.as_deref(), c.password_stdin, no_kerberos)?;
    let user = s.user.clone();
    let list = central.machines(&s).map_err(|e| anyhow::anyhow!("{e}"))?;
    let m = list
        .iter()
        .find(|m| m.id == c.address)
        .with_context(|| format!("machine {} not allowed for {user}", c.address))?;
    let ticket = central
        .ticket(&s, &m.id)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let trust = if let Some(fp) = c.pin.as_deref().or(m.fingerprint.as_deref()) {
        Trust::Pinned(normalize_fingerprint(fp)?)
    } else if let Some(p) = &c.ca {
        Trust::WebPki {
            extra_roots: load_certs(&std::fs::read(p)?)?,
        }
    } else {
        Trust::default()
    };
    eprintln!("central: ticket for {} ({})", m.id, m.perms.join(","));
    Ok(NativeOptions {
        address: format!("{}:{}", m.address, m.port),
        tls: ClientTls { trust },
        transport,
        auth: NativeAuth::OidcToken(ticket),
        timeout: Duration::from_secs(c.timeout),
    })
}

fn connect(
    c: &Conn,
    rt: &tokio::runtime::Runtime,
) -> anyhow::Result<(Session, SessionEvent, Instant)> {
    let deadline = Instant::now() + Duration::from_secs(c.timeout);
    let sess = Session::spawn(rt.handle(), options(c)?, Arc::new(|| {}));
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match sess.wait_event(left) {
            Some(e @ SessionEvent::Connected { .. }) => {
                if let SessionEvent::Connected {
                    legacy_auth,
                    encrypted,
                    ..
                } = &e
                {
                    if *encrypted {
                        eprintln!("encrypted connection (VeNCrypt, TLS 1.3)");
                    } else {
                        eprintln!(
                            "warning: UNENCRYPTED connection; use --tls or an SSH tunnel on untrusted networks"
                        );
                    }
                    if *legacy_auth && !*encrypted {
                        eprintln!(
                            "warning: VNC Auth (DES) is weak and does not protect the session"
                        );
                    }
                }
                return Ok((sess, e, deadline));
            }
            Some(SessionEvent::Disconnected { reason, .. }) => bail!("failed to connect: {reason}"),
            Some(_) => {}
            None => bail!("timed out connecting"),
        }
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let rt = tokio::runtime::Runtime::new()?;
    match cli.cmd {
        Cmd::Info { conn } => {
            let (_s, e, _) = connect(&conn, &rt)?;
            if let SessionEvent::Connected {
                width,
                height,
                name,
                version,
                legacy_auth,
                encrypted,
            } = e
            {
                println!("name:       {name}");
                println!("size:       {width}x{height}");
                println!("protocol:   {version:?}");
                println!(
                    "auth:       {}",
                    match (legacy_auth, encrypted, conn.user.is_some()) {
                        (true, true, _) => "VNC Auth inside TLS (X509Vnc)",
                        (true, false, _) => "VNC Auth (DES)",
                        (false, true, true) => "user/device (X509Plain)",
                        (false, true, false) => "none (X509None)",
                        (false, false, _) => "None",
                    }
                );
                println!(
                    "encryption: {}",
                    if encrypted {
                        "TLS 1.3 (VeNCrypt)"
                    } else {
                        "no"
                    }
                );
            }
        }
        Cmd::Type { conn, at, text } => {
            let (sess, _, _) = connect(&conn, &rt)?;
            if let Some((x, y)) = at {
                for buttons in [0, 1, 0] {
                    sess.send(Command::Pointer(PointerEvent { buttons, x, y }));
                }
            }
            for c in text.chars() {
                let ks = if c == '\n' {
                    keysym::RETURN
                } else {
                    keysym::from_char(c)
                };
                sess.send(Command::Key(KeyEvent {
                    down: true,
                    keysym: ks,
                }));
                sess.send(Command::Key(KeyEvent {
                    down: false,
                    keysym: ks,
                }));
            }
            // gives the network task time to write before closing
            std::thread::sleep(Duration::from_millis(300));
            println!("{} characters sent", text.chars().count());
        }
        Cmd::Native {
            conn,
            transport,
            sso,
            sso_ca,
            central,
            central_ca,
            no_kerberos,
            nudge,
            output,
        } => {
            use openvnc_client::native::*;
            let transport = match transport.as_str() {
                "auto" => NativeTransport::Auto,
                "quic" => NativeTransport::Quic,
                "tcp" => NativeTransport::Tcp,
                t => bail!("invalid transport: {t} (auto, quic, tcp)"),
            };
            let no = if let Some(url) = &central {
                central_native(&conn, url, central_ca.as_ref(), transport, no_kerberos)?
            } else {
                let o = options(&conn)?;
                let tls = o
                    .tls
                    .context("the native protocol requires --tls, --pin, --tofu or --ca")?;
                let secret = o.config.password.as_ref().map(|p| p.expose().to_string());
                let auth = match (conn.user.clone(), secret) {
                    (Some(id), Some(token)) => NativeAuth::Device { id, token },
                    (None, Some(p)) => NativeAuth::Password(p),
                    (_, None) => NativeAuth::None,
                };
                NativeOptions {
                    address: conn.address.clone(),
                    tls,
                    transport,
                    auth,
                    timeout: Duration::from_secs(conn.timeout),
                }
            };
            rt.block_on(async {
                let no = if sso {
                    NativeClient::oidc_login(
                        &no,
                        |c| {
                            match &c.verification_uri_complete {
                                Some(u) => eprintln!("SSO: open {u}"),
                                None => eprintln!(
                                    "SSO: open {} and enter the code {}",
                                    c.verification_uri, c.user_code
                                ),
                            }
                            eprintln!("(code {}, valid for {} s)", c.user_code, c.expires_in);
                        },
                        || false,
                        match &sso_ca {
                            Some(p) => Some(
                                std::fs::read(p)
                                    .with_context(|| format!("reading {}", p.display()))?,
                            ),
                            None => None,
                        },
                    )
                    .await?
                } else {
                    no
                };
                let mut c = NativeClient::connect(&no).await?;
                println!(
                    "connected via {} to \"{}\" ({}x{})",
                    c.transport(),
                    c.display_name(),
                    c.framebuffer().width(),
                    c.framebuffer().height()
                );
                loop {
                    let ev =
                        tokio::time::timeout(Duration::from_secs(conn.timeout), c.next_event())
                            .await
                            .context("timed out waiting for the first frame")??;
                    if matches!(ev, NativeEvent::Frame(_)) {
                        break;
                    }
                }
                if nudge {
                    use openvnc_protocol::Input;
                    for down in [true, false] {
                        c.send_input(Input::Key {
                            keysym: keysym::SHIFT_L,
                            down,
                        })?;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    println!("input sent (Shift)");
                }
                let fb = c.framebuffer();
                write_png(
                    &output,
                    u32::from(fb.width()),
                    u32::from(fb.height()),
                    fb.data(),
                )?;
                println!(
                    "{}x{} saved to {}",
                    fb.width(),
                    fb.height(),
                    output.display()
                );
                c.close().await;
                anyhow::Ok(())
            })?;
        }
        Cmd::CentralLogin {
            url,
            user,
            no_kerberos,
            ca,
            password_stdin,
        } => {
            let central = central_client(&url, ca.as_ref())?;
            let s = central_session(&central, user.as_deref(), password_stdin, no_kerberos)?;
            let list = central.machines(&s).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("{} machine(s) allowed for {}:", list.len(), s.user);
            for m in list {
                println!(
                    "  {}  {}  {}:{}  {}",
                    m.id,
                    m.name,
                    m.address,
                    m.port,
                    m.perms.join(",")
                );
            }
        }
        Cmd::Screenshot { conn, output } => {
            let (sess, _, deadline) = connect(&conn, &rt)?;
            // after a resize the frame is discarded; wait for the next full update
            let mut resized = false;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match sess.wait_event(left) {
                    Some(SessionEvent::Resized { .. }) => resized = true,
                    Some(SessionEvent::Updated) if resized => resized = false,
                    Some(SessionEvent::Updated) => break,
                    Some(SessionEvent::Disconnected { reason, .. }) => {
                        bail!("disconnected: {reason}")
                    }
                    Some(_) => {}
                    None => bail!("timed out waiting for the first frame"),
                }
            }
            let f = sess.frame().lock().expect("mutex");
            let fb = f.fb.as_ref().context("no framebuffer")?;
            write_png(
                &output,
                u32::from(fb.width()),
                u32::from(fb.height()),
                fb.data(),
            )?;
            println!(
                "{}x{} saved to {}",
                fb.width(),
                fb.height(),
                output.display()
            );
        }
    }
    Ok(())
}

fn write_png(path: &std::path::Path, w: u32, h: u32, rgba: &[u8]) -> anyhow::Result<()> {
    let file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut enc = png::Encoder::new(file, w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header()?.write_image_data(rgba)?;
    Ok(())
}

fn parse_xy(s: &str) -> Result<(u16, u16), String> {
    let (x, y) = s.split_once(',').ok_or("expected format: X,Y")?;
    let n = |v: &str| v.trim().parse::<u16>().map_err(|e| e.to_string());
    Ok((n(x)?, n(y)?))
}
