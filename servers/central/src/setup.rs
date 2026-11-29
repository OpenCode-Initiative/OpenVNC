//! Unattended configuration: `openvnc-server setup` (see `docs/deployment.md`).
//!
//! Secrets are read from files or standard input only, never from the command
//! line, and are never printed or logged.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Args;
use openvnc_security::audit::AuditLog;
use openvnc_security::passhash;
use toml::{Table, Value};

use crate::config::Config;
use crate::store::{Store, User};

/// Options of `setup`. What is not given keeps its current value.
#[derive(Args, Debug)]
pub struct SetupArgs {
    /// Prints nothing on success.
    #[arg(long, short)]
    quiet: bool,
    /// HTTPS address, for example 0.0.0.0:5899.
    #[arg(long, value_name = "ADDR")]
    listen: Option<std::net::SocketAddr>,
    /// Public URL, for example https://vnc.corp.local:5899.
    #[arg(long, value_name = "URL")]
    url: Option<String>,
    /// Networks allowed to reach the server (CIDR, comma separated).
    #[arg(long, value_delimiter = ',', value_name = "CIDR")]
    rc_networks: Option<Vec<String>>,
    /// Name of the first administrator.
    #[arg(long, requires = "admin_password_file")]
    admin_user: Option<String>,
    /// File with the administrator password ("-": standard input).
    #[arg(long, value_name = "FILE", requires = "admin_user")]
    admin_password_file: Option<PathBuf>,
    /// Active Directory, ldaps://dc01.corp.local:636.
    #[arg(long, value_name = "URL")]
    ldap_url: Option<String>,
    /// DNS domain (corp.local).
    #[arg(long)]
    ldap_domain: Option<String>,
    /// NetBIOS domain name (CORP).
    #[arg(long)]
    ldap_netbios: Option<String>,
    /// Search base (DC=corp,DC=local).
    #[arg(long)]
    ldap_base_dn: Option<String>,
    /// Read-only service account (DN or UPN).
    #[arg(long)]
    ldap_bind_dn: Option<String>,
    /// File with the service account password ("-": standard input).
    #[arg(long, value_name = "FILE")]
    ldap_bind_password_file: Option<PathBuf>,
    /// Internal CA (PEM) of the domain controllers.
    #[arg(long, value_name = "FILE")]
    ldap_ca: Option<PathBuf>,
    /// Maps an AD group: "GROUP_DN=group" or "GROUP_DN=group:admin" (repeatable).
    #[arg(long, value_name = "MAP")]
    ldap_group: Vec<String>,
    /// Do not connect to Active Directory to check the settings.
    #[arg(long)]
    skip_ldap_check: bool,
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

/// "CN=Support,DC=corp=support:admin" -> (DN, group, admin).
fn group_map(spec: &str) -> Result<(String, String, bool)> {
    let (dn, group) = spec
        .rsplit_once('=')
        .context("--ldap-group must be GROUP_DN=group[:admin]")?;
    let (group, admin) = match group.strip_suffix(":admin") {
        Some(g) => (g, true),
        None => (group, false),
    };
    if !dn.contains('=') || !crate::store::valid_name(group) {
        bail!("--ldap-group must be GROUP_DN=group[:admin]");
    }
    Ok((dn.to_owned(), group.to_owned(), admin))
}

fn full_path(path: &Path) -> Result<String> {
    Ok(std::path::absolute(path)?.to_string_lossy().into_owned())
}

/// Copy of the secret next to the database, readable by the service only.
fn keep_secret(dir: &Path, name: &str, secret: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(name);
    std::fs::write(&path, secret)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(path)
}

/// Writes the configuration (only if valid), creates the keys, the database
/// and the administrator.
pub fn run(path: &Path, args: &SetupArgs) -> Result<()> {
    let mut table: Table = match std::fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text).context("invalid configuration file")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Table::new(),
        Err(e) => return Err(e).context("reading the configuration file"),
    };
    let base = std::path::absolute(path)?
        .parent()
        .map(Path::to_path_buf)
        .context("invalid configuration path")?;
    std::fs::create_dir_all(&base)?;
    table
        .entry("listen")
        .or_insert_with(|| "127.0.0.1:5899".into());
    table
        .entry("issuer")
        .or_insert_with(|| "https://127.0.0.1:5899".into());
    table.entry("state_dir").or_insert_with(|| "state".into());
    if let Some(a) = args.listen {
        table.insert("listen".into(), a.to_string().into());
    }
    if let Some(u) = &args.url {
        table.insert("issuer".into(), u.clone().into());
    }
    if let Some(nets) = &args.rc_networks {
        let nets = nets.iter().map(|n| Value::from(n.trim())).collect();
        table.insert("allowed_networks".into(), Value::Array(nets));
    }
    let state = base.join(
        table
            .get("state_dir")
            .and_then(Value::as_str)
            .context("state_dir must be text")?,
    );

    let mut ldap = match table.remove("ldap") {
        Some(Value::Table(t)) => t,
        Some(_) => bail!("[ldap] must be a table"),
        None => Table::new(),
    };
    for (key, value) in [
        ("url", &args.ldap_url),
        ("domain", &args.ldap_domain),
        ("netbios", &args.ldap_netbios),
        ("base_dn", &args.ldap_base_dn),
        ("bind_dn", &args.ldap_bind_dn),
    ] {
        if let Some(v) = value {
            ldap.insert(key.into(), v.clone().into());
        }
    }
    if let Some(ca) = &args.ldap_ca {
        ldap.insert("ca_file".into(), full_path(ca)?.into());
    }
    if let Some(file) = &args.ldap_bind_password_file {
        let kept = keep_secret(&state, "ldap-bind-password", &read_secret(file)?)?;
        ldap.insert("bind_password_file".into(), full_path(&kept)?.into());
    }
    if !args.ldap_group.is_empty() {
        let mut maps = Vec::new();
        for spec in &args.ldap_group {
            let (dn, group, admin) = group_map(spec)?;
            let mut m = Table::new();
            m.insert("ad_group".into(), dn.into());
            m.insert("group".into(), group.into());
            m.insert("admin".into(), admin.into());
            maps.push(Value::Table(m));
        }
        ldap.insert("group_map".into(), Value::Array(maps));
    }
    if !ldap.is_empty() {
        table.insert("ldap".into(), Value::Table(ldap));
    }

    // validated as a whole before replacing the file in use
    let text = format!("# OpenVNC Server\n{}", toml::to_string(&table)?);
    let draft = base.join("server.toml.new");
    std::fs::write(&draft, &text)?;
    let checked = Config::load(&draft).and_then(|cfg| {
        if let Some(l) = cfg.ldap.clone().filter(|_| !args.skip_ldap_check) {
            crate::ad::Ad::new(l)?
                .check()
                .map_err(|e| anyhow::anyhow!("Active Directory check failed: {e:?}"))?;
        }
        Ok(cfg)
    });
    let cfg = match checked {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&draft);
            return Err(e);
        }
    };
    std::fs::rename(&draft, path).with_context(|| format!("writing {}", path.display()))?;

    crate::pki::ensure(&cfg.state_dir, &cfg.tls_names)?;
    let sp = cfg.store_path();
    let mut store = if sp.exists() {
        Store::load(&sp)?
    } else {
        Store::default()
    };
    if let (Some(name), Some(file)) = (&args.admin_user, &args.admin_password_file) {
        if !crate::store::valid_name(name) {
            bail!("invalid administrator name");
        }
        if store.users.contains_key(name) {
            // running the deployment again does not reset the password
            if !args.quiet {
                println!("administrator already exists: {name}");
            }
        } else {
            let password = read_secret(file)?;
            crate::check_pw(&password)?;
            store.users.insert(
                name.clone(),
                User {
                    hash: passhash::hash(&password).map_err(anyhow::Error::msg)?,
                    groups: Default::default(),
                    disabled: false,
                    admin: true,
                },
            );
            AuditLog::open(&cfg.audit_path())?
                .record("admin_user_add", &[("user", name), ("admin", "true")]);
        }
    }
    store.save(&sp)?;
    if !args.quiet {
        println!("configuration written to {}", path.display());
        println!("server URL: {}", cfg.issuer);
    }
    Ok(())
}
