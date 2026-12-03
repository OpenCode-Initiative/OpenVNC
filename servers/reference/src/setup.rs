//! Unattended configuration: `openvnc-host setup` (see `docs/deployment.md`).
//!
//! Secrets are read from files or standard input only, never from the command
//! line, and are never printed or logged.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Args;
use openvnc_security::passhash;
use toml::{Table, Value};

use crate::config::Config;

const MIN_PASSWORD: usize = 8;

/// Options of `setup`. What is not given keeps its current value.
#[derive(Args, Debug, Default)]
pub struct SetupArgs {
    /// Prints nothing on success.
    #[arg(long, short)]
    quiet: bool,
    /// Networks allowed to connect (CIDR, comma separated). Empty: local network.
    #[arg(long, value_delimiter = ',', value_name = "CIDR")]
    rc_networks: Option<Vec<String>>,
    /// Accept local network addresses only.
    #[arg(long, value_name = "BOOL")]
    lan_only: Option<bool>,
    /// VNC port; the native protocol uses the next one.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..65535))]
    port: Option<u16>,
    /// Computer name shown to clients.
    #[arg(long)]
    name: Option<String>,
    /// Answer searches for this computer on the local network.
    #[arg(long, value_name = "BOOL")]
    discovery: Option<bool>,
    /// File with the remote access password ("-": standard input).
    #[arg(long, value_name = "FILE")]
    password_file: Option<PathBuf>,
    /// File with the local administration password ("-": standard input).
    #[arg(long, value_name = "FILE")]
    admin_password_file: Option<PathBuf>,
    /// Ask the local user before accepting connections without a password.
    #[arg(long, value_name = "BOOL")]
    ask_before_accept: Option<bool>,
    /// Viewers cannot use the mouse and keyboard.
    #[arg(long, value_name = "BOOL")]
    view_only: Option<bool>,
    /// Allow sending files from this computer.
    #[arg(long, value_name = "BOOL")]
    files_send: Option<bool>,
    /// Allow receiving files.
    #[arg(long, value_name = "BOOL")]
    files_receive: Option<bool>,
    /// Only this folder is visible to the file explorer.
    #[arg(long, value_name = "DIR")]
    files_root: Option<PathBuf>,
    /// What the file explorer may see: the user's folder, only the listed
    /// folders, or every drive.
    #[arg(long, value_enum)]
    files_access: Option<crate::config::FilesAccess>,
    /// Folder visible to the file explorer (repeat for several).
    #[arg(long = "files-folder", value_name = "DIR")]
    files_roots: Vec<PathBuf>,
    /// Image quality: the viewer chooses, or prefer or force the optimized mode.
    #[arg(long, value_enum)]
    quality: Option<crate::config::Quality>,
    /// Share the computer's sound with viewers that ask for it.
    #[arg(long, value_name = "BOOL")]
    audio: Option<bool>,
    /// Game mode (beta): full quality and 60 fps, with more network use.
    #[arg(long, value_name = "BOOL")]
    game_mode: Option<bool>,
    /// Idle minutes before a session ends (1 to 60).
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=60))]
    idle_minutes: Option<u64>,
    /// Days of audit log kept (1 to 90).
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=90))]
    log_days: Option<u64>,
    /// URL of the management server (https://).
    #[arg(long, value_name = "URL")]
    server_url: Option<String>,
    /// Id of this machine on the management server.
    #[arg(long)]
    machine_id: Option<String>,
    /// File with the machine secret ("-": standard input).
    #[arg(long, value_name = "FILE")]
    machine_secret_file: Option<PathBuf>,
    /// CA (PEM) of the management server.
    #[arg(long, value_name = "FILE")]
    server_ca: Option<PathBuf>,
    /// Only accept sessions authorized by the management server.
    #[arg(long, value_name = "BOOL")]
    require_server: Option<bool>,
}

fn read_secret(path: &Path) -> Result<String> {
    let text = if path == Path::new("-") {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s
    } else {
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?
    };
    // PowerShell writes a byte order mark by default
    let secret = text
        .trim_start_matches('\u{feff}')
        .trim_end_matches(['\r', '\n']);
    if secret.is_empty() {
        bail!("empty secret in {}", path.display());
    }
    Ok(secret.to_owned())
}

fn password_hash(path: &Path) -> Result<String> {
    let password = read_secret(path)?;
    if password.chars().count() < MIN_PASSWORD {
        bail!("password must be at least {MIN_PASSWORD} characters");
    }
    passhash::hash(&password).map_err(anyhow::Error::msg)
}

fn put<T: Into<Value>>(table: &mut Table, key: &str, value: Option<T>) {
    if let Some(v) = value {
        table.insert(key.into(), v.into());
    }
}

fn path_text(path: &Path) -> Result<String> {
    let full = std::path::absolute(path)?;
    Ok(full.to_string_lossy().into_owned())
}

/// Applies the options to the configuration in `table`.
fn apply(args: &SetupArgs, table: &mut Table) -> Result<()> {
    if let Some(port) = args.port {
        put(table, "listen", Some(format!("0.0.0.0:{port}")));
        put(
            table,
            "native_listen",
            Some(format!("0.0.0.0:{}", port + 1)),
        );
    }
    // a new file gets the same safe base as the installer
    for (key, value) in [
        ("listen", "0.0.0.0:5900"),
        ("native_listen", "0.0.0.0:5901"),
    ] {
        table.entry(key).or_insert_with(|| value.into());
    }
    for (key, value) in [("require_tls", true), ("tls", true), ("pairing", true)] {
        table.entry(key).or_insert_with(|| value.into());
    }
    table.entry("view_only").or_insert_with(|| false.into());
    table.entry("lan_only").or_insert_with(|| true.into());
    table.entry("capture").or_insert_with(|| "native".into());
    if let Some(nets) = &args.rc_networks {
        let nets: Vec<Value> = nets
            .iter()
            .map(|n| n.trim())
            .filter(|n| !n.is_empty())
            .map(Value::from)
            .collect();
        table.insert("allowed_networks".into(), Value::Array(nets));
    }
    put(table, "lan_only", args.lan_only);
    put(table, "name", args.name.clone());
    put(table, "discovery", args.discovery);
    put(table, "allow_attended", args.ask_before_accept);
    put(table, "view_only", args.view_only);
    let quality = args
        .quality
        .and_then(|q| clap::ValueEnum::to_possible_value(&q).map(|v| v.get_name().to_owned()));
    put(table, "quality", quality);
    put(table, "game_mode", args.game_mode);
    put(table, "audio", args.audio);
    put(table, "files_send", args.files_send);
    put(table, "files_receive", args.files_receive);
    if let Some(root) = &args.files_root {
        put(table, "files_root", Some(path_text(root)?));
    }
    let access = args
        .files_access
        .and_then(|a| clap::ValueEnum::to_possible_value(&a).map(|v| v.get_name().to_owned()));
    put(table, "files_access", access);
    if !args.files_roots.is_empty() {
        let mut arr = toml::value::Array::new();
        for r in &args.files_roots {
            arr.push(path_text(r)?.into());
        }
        table.insert("files_roots".into(), toml::Value::Array(arr));
    }
    put(
        table,
        "idle_timeout_secs",
        args.idle_minutes.map(|m| (m * 60) as i64),
    );
    put(table, "log_keep_days", args.log_days.map(|d| d as i64));
    if let Some(file) = &args.password_file {
        put(table, "password_hash", Some(password_hash(file)?));
        // an older reversible copy would keep the previous password valid
        table.remove("password_protected");
        table.remove("password");
    }
    if let Some(file) = &args.admin_password_file {
        put(table, "admin_password_hash", Some(password_hash(file)?));
    }
    if let Some(url) = &args.server_url {
        let url = url.trim_end_matches('/').to_owned();
        put(table, "central_url", Some(url.clone()));
        put(table, "oidc_issuer", Some(url));
        table
            .entry("oidc_client_id")
            .or_insert_with(|| "openvnc".into());
    }
    put(table, "central_machine_id", args.machine_id.clone());
    if let Some(file) = &args.machine_secret_file {
        put(table, "central_secret", Some(read_secret(file)?));
    }
    if let Some(ca) = &args.server_ca {
        put(table, "oidc_ca", Some(path_text(ca)?));
    }
    put(table, "require_central", args.require_server);
    table.insert("setup_done".into(), true.into());
    Ok(())
}

/// Writes the configuration file, only if the result is valid.
pub fn run(path: &Path, args: &SetupArgs) -> Result<()> {
    let mut table: Table = match std::fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text).context("invalid configuration file")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Table::new(),
        Err(e) => return Err(e).context("reading the configuration file"),
    };
    apply(args, &mut table)?;
    let text = toml::to_string(&table)?;
    let mut config = Config::from_toml(&text)?;
    let password = config.resolve_password();
    config.validate(&password)?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, format!("# OpenVNC Host\n{text}"))
        .with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    if !args.quiet {
        println!("configuration written to {}", path.display());
    }
    Ok(())
}
