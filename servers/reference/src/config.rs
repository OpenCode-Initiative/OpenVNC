//! TOML configuration with safe defaults.

use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Frame source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureKind {
    /// Animated synthetic screen (default: does not expose the real screen).
    TestPattern,
    /// Native OS capture.
    Native,
}

/// Who decides between quality and speed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Quality {
    /// The viewer chooses ("ultra fast mode").
    #[default]
    Client,
    /// Every session saves resources (fewer frames, no desktop effects); the
    /// viewer still chooses the colors.
    PreferOptimized,
    /// Like `prefer-optimized`, and always 256 colors.
    ForceOptimized,
}

/// What the remote file explorer may see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum FilesAccess {
    /// Only the user's folder (profile).
    Home,
    /// Only the folders in `files_roots` (and `files_root`).
    Folders,
    /// Every drive, with the permissions of the user. System folders stay
    /// read-only.
    All,
}

/// Frame limit of an optimized session.
pub const OPTIMIZED_FPS: u32 = 15;

/// Frame rate aimed at in game mode.
pub const GAME_FPS: u32 = 60;

/// Configuration file. All fields are optional.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Listen address. Default: loopback only.
    pub listen: SocketAddr,
    /// VNC Auth password (prefer `password_env`).
    pub password: Option<String>,
    /// Environment variable holding the password.
    pub password_env: Option<String>,
    /// Accept clients without a password (insecure).
    pub allow_no_auth: bool,
    /// Ignore client keyboard/mouse.
    pub view_only: bool,
    /// Frame source.
    pub capture: CaptureKind,
    /// Size of the synthetic screen.
    pub test_pattern_size: (u16, u16),
    /// Frames per second limit.
    pub max_fps: u32,
    /// Image quality policy of this computer (see [`Quality`]).
    pub quality: Quality,
    /// Share what this computer is playing with viewers that ask (Windows).
    /// Off by default. The microphone is never captured.
    pub audio: bool,
    /// Game mode (beta): full quality, high frame rate and low delay for every
    /// session, with more network use. Overrides `quality`.
    pub game_mode: bool,
    /// Simultaneous client limit.
    pub max_clients: usize,
    /// Desktop name.
    pub name: String,
    /// Offer VeNCrypt (TLS 1.3).
    pub tls: bool,
    /// Offer **only** VeNCrypt (no cleartext types). Implies `tls`.
    pub require_tls: bool,
    /// PEM certificate. Default: `<state_dir>/server.crt` (generated
    /// self-signed on the first run).
    pub tls_cert: Option<PathBuf>,
    /// PEM key. Default: `<state_dir>/server.key`.
    pub tls_key: Option<PathBuf>,
    /// Names (SAN) of the generated self-signed certificate.
    pub tls_names: Vec<String>,
    /// Paired devices file. Default: `<state_dir>/devices`.
    /// With `pairing = true`, enables VeNCrypt X509Plain.
    pub devices: Option<PathBuf>,
    /// Authenticate paired devices.
    pub pairing: bool,
    /// Audit log (JSON lines). Default: `<state_dir>/audit.log`
    /// when `tls` or `pairing` are on.
    pub audit_log: Option<PathBuf>,
    /// Native protocol address (QUIC + TCP/TLS on the same port).
    /// Off by default.
    pub native_listen: Option<SocketAddr>,
    /// State directory. Default: `OPENVNC_SERVER_DIR`, otherwise
    /// `%APPDATA%/openvnc-host` or `~/.local/share/openvnc-host`.
    pub state_dir: Option<PathBuf>,
    /// Argon2id (PHC) hash of the remote access password. Checked in
    /// X509Plain (user [`REMOTE_USER`], inside TLS).
    pub password_hash: Option<String>,
    /// Password encrypted with machine DPAPI (hex), only for legacy VNC
    /// clients (VNC Auth). Absent = no compatibility.
    pub password_protected: Option<String>,
    /// Argon2id hash of the local administration password (Settings and
    /// "Stop the server").
    pub admin_password_hash: Option<String>,
    /// The setup wizard has already been completed.
    pub setup_done: bool,
    /// Accept only local network addresses (private, loopback, link-local).
    pub lan_only: bool,
    /// Ask the local user before accepting each connection.
    pub ask_before_accept: bool,
    /// Ends the session after this long without any client action (keyboard
    /// or mouse), in seconds. Default 60; accepted from 60 to 3600.
    pub idle_timeout_secs: u64,
    /// Answer searches for this computer's ID on the local network (UDP 5902).
    pub discovery: bool,
    /// Days of audit events kept (1 to 90); older ones are deleted.
    pub log_keep_days: u64,
    /// File this configuration was read from.
    #[serde(skip)]
    pub source: Option<PathBuf>,
    /// Allow connecting without a password, as long as the local user
    /// authorizes it on the spot (like AnyDesk). Whoever signs in with a
    /// password or a paired device skips the prompt.
    pub allow_attended: bool,
    /// Allow sending files from this computer to the client.
    pub files_send: bool,
    /// Allow receiving files from the client.
    pub files_receive: bool,
    /// Receiving folder. Default: the user's `Downloads\OpenVNC`.
    pub files_dir: Option<PathBuf>,
    /// Maximum size of each received file, in MiB.
    pub files_max_mb: u64,
    /// Open the receiving folder in the logged-on user's file manager when
    /// a file arrives (once per burst).
    pub open_received_folder: bool,
    /// File explorer: if set, only this directory (and whatever is inside
    /// it) is visible to the client. Kept for compatibility: it is added to
    /// `files_roots`.
    pub files_root: Option<PathBuf>,
    /// File explorer: folders visible to the client, each shown as a root.
    pub files_roots: Vec<PathBuf>,
    /// File explorer scope. Absent = `folders` when a root is configured,
    /// else `home`.
    pub files_access: Option<FilesAccess>,
    /// Accepted networks (CIDR, e.g. `10.0.0.0/8`, `fd00::/8`). Empty = all
    /// (honoring `lan_only`). For corporate use on the internal network only.
    pub allowed_networks: Vec<String>,
    /// External authentication: program and arguments. Receives the password
    /// on stdin and `OPENVNC_USER`/`OPENVNC_PEER` in the environment; exit
    /// code 0 accepts. Used for LDAP/AD, RADIUS, PAM or a bridge to SSO. See
    /// `docs/enterprise.md`.
    pub auth_command: Option<Vec<String>>,
    /// `auth_command` timeout, in seconds.
    pub auth_timeout_secs: u64,
    /// OpenID Connect SSO: issuer URL (e.g.
    /// `https://login.microsoftonline.com/<tenant>/v2.0`). Enables device
    /// code login on the native protocol. Requires `require_tls`.
    pub oidc_issuer: Option<String>,
    /// Client id registered with the provider (becomes the required `aud`).
    pub oidc_client_id: Option<String>,
    /// Scopes requested by the client (besides `openid`).
    pub oidc_scope: String,
    /// Claim holding the user name.
    pub oidc_user_claim: String,
    /// Claim holding the groups.
    pub oidc_groups_claim: String,
    /// If not empty, only members of one of these groups get in.
    pub oidc_allowed_groups: Vec<String>,
    /// Extra CA (PEM) for talking to an internal provider.
    pub oidc_ca: Option<PathBuf>,
    /// Id of this machine on the central server. With it, tickets issued
    /// for another machine are refused and the ticket permissions apply
    /// per session. Requires `oidc_issuer` pointing to the central server.
    pub central_machine_id: Option<String>,
    /// Central server URL to forward the audit to (optional).
    pub central_url: Option<String>,
    /// Machine secret on the central server (prefer `central_secret_env`).
    pub central_secret: Option<String>,
    /// Environment variable holding the machine secret.
    pub central_secret_env: Option<String>,
    /// Strict corporate mode: only those bringing a ticket from the central
    /// server get in (central OIDC with `central_machine_id`). VNC password,
    /// `password_hash`, pairing, `auth_command`, no password and classic RFB
    /// are refused (and audited). Requires `oidc_issuer`, `oidc_client_id`
    /// and `central_machine_id`.
    pub require_central: bool,
    /// Takes settings from the central server (`openvnc-server policy`) over
    /// this file; only a fixed list of keys can come from there. Requires
    /// `central_url`, `central_machine_id` and the machine secret.
    pub central_policy: bool,
    /// Opening OpenVNC Config and stopping the server require signing in to
    /// the central server with an account allowed to manage this machine
    /// (`openvnc-server manage-grant`), instead of the admin password.
    /// Requires `central_url`, `central_machine_id` and the machine secret.
    pub central_manage: bool,
}

/// X509Plain user that authenticates with the remote access password.
pub const REMOTE_USER: &str = "openvnc";

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: "127.0.0.1:5900".parse().expect("fixed address"),
            password: None,
            password_env: Some("OPENVNC_PASSWORD".into()),
            allow_no_auth: false,
            view_only: true,
            capture: CaptureKind::TestPattern,
            test_pattern_size: (800, 600),
            max_fps: 30,
            max_clients: 8,
            name: "OpenVNC".into(),
            tls: false,
            require_tls: false,
            tls_cert: None,
            tls_key: None,
            tls_names: vec!["localhost".into()],
            devices: None,
            pairing: false,
            audit_log: None,
            native_listen: None,
            state_dir: None,
            password_hash: None,
            password_protected: None,
            admin_password_hash: None,
            setup_done: false,
            lan_only: false,
            ask_before_accept: false,
            idle_timeout_secs: 60,
            quality: Quality::Client,
            audio: false,
            game_mode: false,
            discovery: true,
            log_keep_days: 1,
            source: None,
            allow_attended: false,
            files_send: false,
            files_receive: false,
            files_dir: None,
            files_max_mb: 1024,
            open_received_folder: true,
            files_root: None,
            files_roots: Vec::new(),
            files_access: None,
            allowed_networks: Vec::new(),
            auth_command: None,
            auth_timeout_secs: 10,
            oidc_issuer: None,
            oidc_client_id: None,
            oidc_scope: "openid profile email".into(),
            oidc_user_claim: "preferred_username".into(),
            oidc_groups_claim: "groups".into(),
            oidc_allowed_groups: Vec::new(),
            oidc_ca: None,
            central_machine_id: None,
            central_url: None,
            central_secret: None,
            central_secret_env: None,
            require_central: false,
            central_policy: false,
            central_manage: false,
        }
    }
}

impl Config {
    /// Machine secret on the central server (environment variable first).
    pub fn central_secret(&self) -> Option<String> {
        self.central_secret_env
            .as_ref()
            .and_then(|v| std::env::var(v).ok())
            .filter(|s| !s.is_empty())
            .or_else(|| self.central_secret.clone())
    }

    /// Reads from a TOML file.
    pub fn from_toml(s: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(s)?)
    }

    /// Effective password (the file takes precedence over the environment).
    pub fn resolve_password(&self) -> Option<String> {
        self.password.clone().or_else(|| {
            self.password_env
                .as_deref()
                .and_then(|v| std::env::var(v).ok())
                .filter(|p| !p.is_empty())
        })
    }

    /// Effective state directory.
    pub fn state_dir(&self) -> PathBuf {
        if let Some(d) = &self.state_dir {
            return d.clone();
        }
        if let Some(d) = std::env::var_os("OPENVNC_SERVER_DIR") {
            return d.into();
        }
        if let Some(d) = std::env::var_os("APPDATA") {
            return PathBuf::from(d).join("openvnc-host");
        }
        if let Some(d) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(d).join("openvnc-host");
        }
        match std::env::var_os("HOME") {
            Some(h) => PathBuf::from(h).join(".local/share/openvnc-host"),
            None => PathBuf::from("openvnc-host"),
        }
    }

    /// Effective devices file.
    pub fn devices_path(&self) -> PathBuf {
        self.devices
            .clone()
            .unwrap_or_else(|| self.state_dir().join("devices"))
    }

    /// Effective certificate and key.
    pub fn tls_paths(&self) -> (PathBuf, PathBuf) {
        let d = self.state_dir();
        (
            self.tls_cert
                .clone()
                .unwrap_or_else(|| d.join("server.crt")),
            self.tls_key.clone().unwrap_or_else(|| d.join("server.key")),
        )
    }

    /// Effective audit log (`None` = off).
    pub fn audit_path(&self) -> Option<PathBuf> {
        self.audit_log
            .clone()
            .or_else(|| (self.tls || self.pairing).then(|| self.state_dir().join("audit.log")))
    }

    /// Effective receiving folder.
    pub fn files_dir(&self) -> PathBuf {
        if let Some(d) = &self.files_dir {
            return d.clone();
        }
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| self.state_dir());
        home.join("Downloads").join("OpenVNC")
    }

    /// Is `ip` accepted with `lan_only`?
    pub fn peer_allowed(&self, ip: std::net::IpAddr) -> bool {
        use std::net::IpAddr;
        if !self.allowed_networks.is_empty()
            && !self.allowed_networks.iter().any(|n| cidr_contains(n, ip))
        {
            return false;
        }
        if !self.lan_only {
            return true;
        }
        match ip {
            IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
            IpAddr::V6(v) => match v.to_ipv4_mapped() {
                Some(m) => m.is_private() || m.is_loopback() || m.is_link_local(),
                None => {
                    v.is_loopback()
                        || (v.segments()[0] & 0xfe00) == 0xfc00
                        || (v.segments()[0] & 0xffc0) == 0xfe80
                }
            },
        }
    }

    /// Is `auth_command` configured and not empty?
    pub fn ext_auth(&self) -> Option<&[String]> {
        self.auth_command.as_deref().filter(|c| !c.is_empty())
    }

    /// Validates dangerous combinations. Normalizes `require_tls -> tls`.
    pub fn validate(&mut self, password: &Option<String>) -> anyhow::Result<()> {
        self.idle_timeout_secs = self.idle_timeout_secs.clamp(60, 3600);
        self.log_keep_days = self.log_keep_days.clamp(1, 90);
        self.tls |= self.require_tls;
        if self.password.is_some() {
            tracing::warn!(
                "plain text `password` in the configuration file: prefer `password_hash` (generate it with `openvnc-host hash-password`) and remove the password from the file"
            );
        }
        if self.require_central {
            if self.oidc_issuer.is_none() || self.oidc_client_id.is_none() {
                anyhow::bail!(
                    "require_central requires oidc_issuer (central server URL) and oidc_client_id"
                );
            }
            if self.central_machine_id.is_none() {
                anyhow::bail!(
                    "require_central requires central_machine_id (id of this machine on the central server)"
                );
            }
            if self.allow_no_auth || self.allow_attended {
                anyhow::bail!(
                    "require_central cannot be combined with allow_no_auth or allow_attended (central ticket only)"
                );
            }
            if password.is_some()
                || self.password_hash.is_some()
                || self.password_protected.is_some()
                || self.pairing
                || self.ext_auth().is_some()
            {
                tracing::warn!(
                    "require_central on: configured password, password_hash, pairing and auth_command will be refused"
                );
            }
        }
        for n in &self.allowed_networks {
            parse_cidr(n).ok_or_else(|| anyhow::anyhow!("allowed_networks: invalid CIDR: {n}"))?;
        }
        if self.ext_auth().is_some() && !self.require_tls {
            anyhow::bail!(
                "auth_command requires require_tls (the password may only travel inside TLS)"
            );
        }
        match (&self.oidc_issuer, &self.oidc_client_id) {
            (None, None) => {}
            (Some(_), Some(_)) if !self.require_tls => anyhow::bail!(
                "oidc_issuer requires require_tls (the token may only travel inside TLS)"
            ),
            (Some(i), Some(_)) if !i.starts_with("https://") => {
                anyhow::bail!("oidc_issuer must be https://")
            }
            (Some(_), Some(_)) => {}
            _ => anyhow::bail!("oidc_issuer and oidc_client_id go together"),
        }
        if self.central_machine_id.is_some() && self.oidc_issuer.is_none() {
            anyhow::bail!("central_machine_id requires oidc_issuer (central server URL)");
        }
        if let Some(u) = &self.central_url {
            if !u.starts_with("https://") {
                anyhow::bail!("central_url must be https://");
            }
            if self.central_machine_id.is_none() || self.central_secret().is_none() {
                anyhow::bail!("central_url requires central_machine_id and central_secret");
            }
        }
        for (on, key) in [
            (self.central_policy, "central_policy"),
            (self.central_manage, "central_manage"),
        ] {
            if on && (self.central_url.is_none() || self.central_machine_id.is_none()) {
                anyhow::bail!("{key} requires central_url and central_machine_id");
            }
        }
        if self.pairing && !self.tls {
            anyhow::bail!("pairing requires tls (the token only travels inside TLS)");
        }
        if self.password_hash.is_some() && !self.tls {
            anyhow::bail!("password_hash requires tls (the password only travels inside TLS)");
        }
        let has_auth = password.is_some()
            || self.pairing
            || self.password_hash.is_some()
            || self.allow_attended
            || self.ext_auth().is_some()
            || self.oidc_issuer.is_some();
        if self.oidc_issuer.is_some() && self.native_listen.is_none() {
            anyhow::bail!(
                "oidc_issuer requires native_listen (SSO only exists on the native protocol)"
            );
        }
        if !has_auth && !self.allow_no_auth {
            anyhow::bail!(
                "no password: set OPENVNC_PASSWORD (or `password`), use pairing = true or allow_no_auth = true"
            );
        }
        if self.allow_no_auth && !self.listen.ip().is_loopback() {
            anyhow::bail!("refusing to listen outside loopback with allow_no_auth");
        }
        if self.allow_no_auth && self.native_listen.is_some_and(|a| !a.ip().is_loopback()) {
            anyhow::bail!("refusing the native protocol outside loopback with allow_no_auth");
        }
        if !self.listen.ip().is_loopback() && !self.require_tls {
            tracing::warn!(
                "listening outside loopback without require_tls: VNC Auth passwords are weak and the traffic is in cleartext"
            );
        }
        if password.as_ref().is_some_and(|p| p.len() > 8) {
            tracing::warn!("VNC Auth only uses the first 8 characters of the password");
        }
        if !(1..=120).contains(&self.max_fps) {
            anyhow::bail!("max_fps must be between 1 and 120");
        }
        Ok(())
    }
}

/// Environment variable pointing to the configuration file when the server
/// runs without `-c`.
pub const CONFIG_ENV: &str = "OPENVNC_CONFIG";

/// Default path of the machine configuration file.
pub fn system_config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        Some(base.join("OpenVNC").join("openvnc.toml"))
    }
    #[cfg(target_os = "macos")]
    {
        Some(PathBuf::from(
            "/Library/Application Support/OpenVNC/openvnc.toml",
        ))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Some(PathBuf::from("/etc/openvnc/openvnc.toml"))
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

/// Picks the configuration file: `-c` > `OPENVNC_CONFIG` (even if it does
/// not exist, so the error shows up) > machine default, if it exists.
/// `None` = use `Config::default()`. Pure function for the tests.
pub fn resolve_config_path(
    cli: Option<PathBuf>,
    env: Option<std::ffi::OsString>,
    system: Option<PathBuf>,
    exists: impl Fn(&std::path::Path) -> bool,
) -> Option<PathBuf> {
    if let Some(p) = cli {
        return Some(p);
    }
    if let Some(e) = env.filter(|e| !e.is_empty()) {
        return Some(PathBuf::from(e));
    }
    system.filter(|p| exists(p))
}

/// `a.b.c.d/n` or `x::/n` (no `/n` = single address).
fn parse_cidr(s: &str) -> Option<(std::net::IpAddr, u8)> {
    let (a, n) = match s.trim().split_once('/') {
        Some((a, n)) => (a, Some(n)),
        None => (s.trim(), None),
    };
    let ip: std::net::IpAddr = a.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let n = match n {
        Some(n) => n.parse::<u8>().ok().filter(|&n| n <= max)?,
        None => max,
    };
    Some((ip, n))
}

/// Does `ip` belong to the `cidr` network? (IPv4-mapped IPv6 counts as IPv4.)
fn cidr_contains(cidr: &str, ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    let Some((net, n)) = parse_cidr(cidr) else {
        return false;
    };
    let ip = match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v)),
        v => v,
    };
    match (net, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let m = if n == 0 { 0 } else { u32::MAX << (32 - n) };
            u32::from(a) & m == u32::from(b) & m
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let m = if n == 0 { 0 } else { u128::MAX << (128 - n) };
            u128::from(a) & m == u128::from(b) & m
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_path_precedence() {
        let cli = Some(PathBuf::from("cli.toml"));
        let env = Some(std::ffi::OsString::from("env.toml"));
        let sys = Some(PathBuf::from("sys.toml"));
        let yes = |_: &std::path::Path| true;
        let no = |_: &std::path::Path| false;
        assert_eq!(
            resolve_config_path(cli.clone(), env.clone(), sys.clone(), yes),
            cli
        );
        assert_eq!(
            resolve_config_path(None, env.clone(), sys.clone(), no),
            Some(PathBuf::from("env.toml")),
            "OPENVNC_CONFIG applies even without the file (visible error)"
        );
        assert_eq!(
            resolve_config_path(None, Some("".into()), sys.clone(), yes),
            sys,
            "empty variable is ignored"
        );
        assert_eq!(resolve_config_path(None, None, sys.clone(), yes), sys);
        assert_eq!(resolve_config_path(None, None, sys, no), None);
        assert_eq!(resolve_config_path(None, None, None, yes), None);
    }

    #[test]
    fn system_config_path_per_platform() {
        let p = system_config_path().unwrap();
        assert!(p.ends_with("openvnc.toml"), "{}", p.display());
        #[cfg(windows)]
        assert!(p.ends_with(r"OpenVNC\openvnc.toml"));
        #[cfg(all(unix, not(target_os = "macos")))]
        assert_eq!(p, PathBuf::from("/etc/openvnc/openvnc.toml"));
    }

    fn central_cfg() -> Config {
        Config {
            require_tls: true,
            native_listen: Some("127.0.0.1:0".parse().unwrap()),
            oidc_issuer: Some("https://central.example".into()),
            oidc_client_id: Some("openvnc".into()),
            central_machine_id: Some("m-1".into()),
            require_central: true,
            ..Default::default()
        }
    }

    #[test]
    fn central_policy_and_manage_need_the_central_server() {
        for key in ["central_policy", "central_manage"] {
            let mut c = Config::from_toml(&format!("{key} = true")).unwrap();
            let e = c.validate(&Some("x".into())).unwrap_err().to_string();
            assert!(e.contains(key), "{e}");
            let mut c = central_cfg();
            c.central_url = Some("https://central.example".into());
            c.central_secret = Some("s".into());
            c.central_policy = key == "central_policy";
            c.central_manage = key == "central_manage";
            c.validate(&Some("x".into())).unwrap();
        }
        // off by default: an older file keeps working as before
        let c = Config::from_toml("").unwrap();
        assert!(!c.central_policy && !c.central_manage);
    }

    #[test]
    fn require_central_validation() {
        // complete: valid even without any local method
        central_cfg().validate(&None).unwrap();
        // configured password: loads (it will be refused at connection time)
        central_cfg().validate(&Some("x".into())).unwrap();
        let mut c = central_cfg();
        c.central_machine_id = None;
        let e = c.validate(&None).unwrap_err().to_string();
        assert!(e.contains("central_machine_id"), "{e}");
        let mut c = central_cfg();
        c.oidc_issuer = None;
        c.oidc_client_id = None;
        let e = c.validate(&None).unwrap_err().to_string();
        assert!(e.contains("require_central requires oidc_issuer"), "{e}");
        let mut c = central_cfg();
        c.allow_no_auth = true;
        assert!(c.validate(&None).is_err());
        let mut c = central_cfg();
        c.allow_attended = true;
        assert!(c.validate(&None).is_err());
        // the default stays off
        assert!(!Config::default().require_central);
        let c = Config::from_toml("require_central = true").unwrap();
        assert!(c.require_central);
    }

    #[test]
    fn allowed_networks_cidr() {
        let c = Config {
            allowed_networks: vec!["10.0.0.0/8".into(), "fd00::/8".into(), "192.168.1.7".into()],
            ..Default::default()
        };
        let ok = |s: &str| c.peer_allowed(s.parse().unwrap());
        assert!(ok("10.20.30.40"));
        assert!(ok("::ffff:10.1.1.1"));
        assert!(ok("fd12::1"));
        assert!(ok("192.168.1.7"));
        assert!(!ok("192.168.1.8"));
        assert!(!ok("8.8.8.8"));
        let mut bad = Config {
            allowed_networks: vec!["10.0.0.0/33".into()],
            ..Default::default()
        };
        assert!(bad.validate(&None).is_err());
    }

    #[test]
    fn auth_command_requires_tls() {
        let mut c = Config {
            auth_command: Some(vec!["/usr/bin/true".into()]),
            ..Default::default()
        };
        assert!(c.validate(&None).is_err());
        c.require_tls = true;
        assert!(c.validate(&None).is_ok());
    }

    #[test]
    fn defaults_are_safe() {
        let mut c = Config::default();
        assert!(c.listen.ip().is_loopback());
        assert!(!c.allow_no_auth);
        assert!(c.view_only);
        assert_eq!(c.capture, CaptureKind::TestPattern);
        assert!(c.validate(&None).is_err());
        assert!(!c.tls && !c.pairing);
    }

    #[test]
    fn tls_rules() {
        let mut c = Config {
            require_tls: true,
            pairing: true,
            listen: "0.0.0.0:5900".parse().unwrap(),
            ..Default::default()
        };
        // pairing only, outside loopback, TLS required: ok
        assert!(c.validate(&None).is_ok());
        assert!(c.tls);
        let mut c = Config {
            pairing: true,
            ..Default::default()
        };
        assert!(c.validate(&None).is_err());
    }

    #[test]
    fn parse_and_reject_unknown() {
        let c = Config::from_toml("capture = \"native\"\nmax_fps = 15\nview_only = false").unwrap();
        assert_eq!(c.capture, CaptureKind::Native);
        assert_eq!(c.max_fps, 15);
        assert!(Config::from_toml("passwd = \"x\"").is_err());
    }

    #[test]
    fn lan_only() {
        let c = Config {
            lan_only: true,
            ..Default::default()
        };
        assert!(c.peer_allowed("192.168.0.5".parse().unwrap()));
        assert!(c.peer_allowed("::ffff:10.0.0.1".parse().unwrap()));
        assert!(!c.peer_allowed("8.8.8.8".parse().unwrap()));
        assert!(Config::default().peer_allowed("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn no_auth_only_on_loopback() {
        let mut c = Config {
            allow_no_auth: true,
            ..Default::default()
        };
        assert!(c.validate(&None).is_ok());
        c.listen = "0.0.0.0:5900".parse().unwrap();
        assert!(c.validate(&None).is_err());
        assert!(c.validate(&Some("x".into())).is_err());
        c.allow_no_auth = false;
        assert!(c.validate(&Some("x".into())).is_ok());
    }
}
