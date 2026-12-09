//! OpenVNC central server (on-premises).
//!
//! Stores users, groups, machines and grants, authenticates users and
//! issues short-lived tickets (JWT ES256) that OpenVNC servers verify as
//! OIDC tokens. Speaks HTTPS only, with its own CA.

mod ad;
mod api;
mod config;
mod http;
mod negotiate;
mod net;
mod pki;
#[cfg(windows)]
mod service;
mod setup;
mod sheet;
mod store;
mod token;

use std::io::BufRead;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};

use openvnc_security::audit::AuditLog;
use openvnc_security::passhash;

use crate::config::Config;
use crate::store::{parse_perms, sha256_hex, valid_name, Store, User};

/// Environment variable holding the password (avoids typing; never use argv).
const PASSWORD_ENV: &str = "OPENVNC_CENTRAL_PASSWORD";
/// Minimum password length.
const MIN_PASSWORD: usize = 8;

#[derive(Parser)]
#[command(name = "openvnc-server", version, about = "OpenVNC central server")]
struct Cli {
    /// TOML configuration file.
    #[arg(short, long, default_value = "server.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Creates the CA, keys and an empty database.
    Init,
    /// Writes the configuration and first administrator (unattended installs).
    Setup(Box<setup::SetupArgs>),
    /// Lists the OpenVNC servers answering on the local network.
    Scan,
    /// Client registration and blocking.
    #[command(subcommand)]
    Client(ClientCmd),
    /// Ends every open session on the machines (they may connect again).
    DisconnectAll,
    /// Makes everyone sign in again. Without a message, right away.
    Renew {
        /// Warning shown to whoever is connected.
        #[arg(long, requires = "grace")]
        message: Option<String>,
        /// Seconds between the warning and the disconnection.
        #[arg(long, requires = "message")]
        grace: Option<u64>,
    },
    /// Starts the HTTPS server.
    Serve,
    /// Runs as a Windows service (started by the service manager).
    #[cfg(windows)]
    Service,
    /// Exports the CA (PEM) to install on clients and servers.
    ExportCa {
        /// Output file (default: stdout).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Writes a printable connection sheet: data to type and a QR code.
    Sheet {
        /// User who will sign in (local or Active Directory).
        user: String,
        /// Machine id offered after the sign-in.
        #[arg(long)]
        machine: Option<String>,
        /// Output HTML file.
        #[arg(long)]
        out: PathBuf,
    },
    /// Users.
    #[command(subcommand)]
    User(UserCmd),
    /// Groups.
    #[command(subcommand)]
    Group(GroupCmd),
    /// Machines.
    #[command(subcommand)]
    Machine(MachineCmd),
    /// Grants access (replaces the previous grant for the same subject).
    Grant(GrantArgs),
    /// Removes the grant.
    Revoke(SubjectArgs),
    /// Lists grants.
    Grants,
    /// Lets a user or group manage a machine (`--machine '*'`: every one):
    /// open its settings and stop its server. Gives no screen access.
    ManageGrant(SubjectArgs),
    /// Removes a management grant.
    ManageRevoke(SubjectArgs),
    /// Lists management grants.
    ManageGrants,
    /// Settings the central server imposes on machines with
    /// `central_policy = true`.
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Shows the tail of the audit log.
    Audit {
        /// Lines.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum ClientCmd {
    /// Creates or updates a registration (only the fields given change).
    Set {
        /// Login: `alice` or `maria@corp.local`.
        login: String,
        /// Full name.
        #[arg(long)]
        name: Option<String>,
        /// Identity document.
        #[arg(long)]
        document: Option<String>,
        /// Registration code.
        #[arg(long)]
        id: Option<String>,
        /// E-mail.
        #[arg(long)]
        mail: Option<String>,
        /// Telephone.
        #[arg(long)]
        telephone: Option<String>,
    },
    /// Refuses the client and closes their sessions.
    Block {
        /// Login.
        login: String,
    },
    /// Lets the client in again.
    Unblock {
        /// Login.
        login: String,
    },
    /// Deletes the registration and its personal data.
    Del {
        /// Login.
        login: String,
    },
    /// Lists the registrations.
    List,
}

#[derive(Subcommand)]
enum UserCmd {
    /// Creates a user (password from OPENVNC_CENTRAL_PASSWORD or stdin).
    Add {
        /// Name.
        name: String,
        /// Administrator (reads the central audit log).
        #[arg(long)]
        admin: bool,
        /// Groups.
        #[arg(long = "group")]
        groups: Vec<String>,
    },
    /// Changes the password.
    Passwd {
        /// Name.
        name: String,
    },
    /// Disables.
    Disable {
        /// Name.
        name: String,
    },
    /// Re-enables.
    Enable {
        /// Name.
        name: String,
    },
    /// Removes (along with its grants).
    Del {
        /// Name.
        name: String,
    },
    /// Lists.
    List,
}

#[derive(Subcommand)]
enum GroupCmd {
    /// Creates.
    Add {
        /// Name.
        name: String,
    },
    /// Removes (along with its grants).
    Del {
        /// Name.
        name: String,
    },
    /// Lists.
    List,
    /// Adds a user to the group.
    AddUser {
        /// Group.
        group: String,
        /// User.
        user: String,
    },
    /// Removes a user from the group.
    RemoveUser {
        /// Group.
        group: String,
        /// User.
        user: String,
    },
}

#[derive(Subcommand)]
enum MachineCmd {
    /// Registers and shows the secret (only once).
    Add {
        /// Id (goes in the server's `central_machine_id`).
        id: String,
        /// Display name.
        #[arg(long)]
        name: Option<String>,
        /// Host or IP.
        #[arg(long)]
        address: String,
        /// Native protocol port.
        #[arg(long, default_value_t = 5901)]
        port: u16,
        /// Fingerprint of the server certificate.
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Removes (along with its grants).
    Del {
        /// Id.
        id: String,
    },
    /// Lists.
    List,
    /// Generates a new secret (the old one stops working).
    ResetSecret {
        /// Id.
        id: String,
    },
}

#[derive(Args)]
struct SubjectArgs {
    /// User.
    #[arg(long, conflicts_with = "group", required_unless_present = "group")]
    user: Option<String>,
    /// Group.
    #[arg(long)]
    group: Option<String>,
    /// Machine.
    #[arg(long)]
    machine: String,
}

impl SubjectArgs {
    fn subject(&self) -> String {
        match (&self.user, &self.group) {
            (Some(u), _) => format!("user:{u}"),
            (_, Some(g)) => format!("group:{g}"),
            _ => unreachable!("clap requires --user or --group"),
        }
    }
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Sets a setting (`--machine '*'`: every machine; a machine's own value wins).
    Set {
        /// Machine id or `*`.
        #[arg(long)]
        machine: String,
        /// Setting, as in the machine's configuration file.
        key: String,
        /// Value: `true`, `600`, `10.0.0.0/8,192.168.0.0/16`, ...
        value: String,
    },
    /// Removes a setting.
    Unset {
        /// Machine id or `*`.
        #[arg(long)]
        machine: String,
        /// Setting.
        key: String,
    },
    /// Shows the stored settings, or what a machine receives.
    Show {
        /// Machine id: shows the merged result it receives.
        #[arg(long)]
        machine: Option<String>,
    },
    /// Lists the settings the central server may impose.
    Keys,
}

#[derive(Args)]
struct GrantArgs {
    #[command(flatten)]
    who: SubjectArgs,
    /// Permissions: view,control,files,clipboard.
    #[arg(long, default_value = "view")]
    perms: String,
    /// Overrides local approval (true requires it, false waives it).
    #[arg(long)]
    ask: Option<bool>,
}

fn read_password(prompt: &str) -> Result<String> {
    if let Ok(p) = std::env::var(PASSWORD_ENV) {
        if !p.is_empty() {
            return Ok(p);
        }
    }
    eprint!("{prompt}: ");
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    let p = s.trim_end_matches(['\r', '\n']).to_owned();
    if p.chars().count() < MIN_PASSWORD {
        bail!("password must be at least {MIN_PASSWORD} characters");
    }
    Ok(p)
}

fn check_pw(p: &str) -> Result<()> {
    if p.chars().count() < MIN_PASSWORD {
        bail!("password must be at least {MIN_PASSWORD} characters");
    }
    Ok(())
}

fn name_ok(kind: &str, n: &str) -> Result<()> {
    if !valid_name(n) {
        bail!("invalid {kind}: use letters, digits, - _ . @ (up to 64)");
    }
    Ok(())
}

fn audit(cfg: &Config) -> AuditLog {
    AuditLog::open(&cfg.audit_path()).unwrap_or_else(|e| {
        eprintln!("warning: audit log unavailable: {e}");
        AuditLog::disabled()
    })
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    // before loading: the file may not exist yet
    if let Cmd::Setup(args) = &cli.cmd {
        return setup::run(&cli.config, args);
    }
    let cfg = Config::load(&cli.config)?;
    let sp = cfg.store_path();
    match cli.cmd {
        Cmd::Setup(_) => unreachable!("handled before loading"),
        Cmd::Init => {
            let p = pki::ensure(&cfg.state_dir, &cfg.tls_names)?;
            if !sp.exists() {
                Store::default().save(&sp)?;
            }
            let id = openvnc_transport::tls::ServerIdentity::from_pem(
                p.tls_chain_pem.as_bytes(),
                p.tls_key_pem.as_bytes(),
            )?;
            println!("state in {}", cfg.state_dir.display());
            println!("issuer: {}", cfg.issuer);
            println!("HTTPS certificate: {}", id.fingerprint());
            println!("export the CA with: openvnc-server export-ca --out central-ca.pem");
        }
        Cmd::Serve => serve(cfg)?,
        Cmd::ExportCa { out } => {
            let p = pki::ensure(&cfg.state_dir, &cfg.tls_names)?;
            match out {
                Some(o) => {
                    std::fs::write(&o, &p.ca_pem)?;
                    eprintln!("CA written to {}", o.display());
                }
                None => print!("{}", p.ca_pem),
            }
        }
        Cmd::Sheet { user, machine, out } => {
            let p = pki::ensure(&cfg.state_dir, &cfg.tls_names)?;
            let st = Store::load(&sp)?;
            let s = sheet::build(&cfg, &st, &p.ca_pem, &user, machine.as_deref())?;
            std::fs::write(&out, s.html)
                .with_context(|| format!("cannot write {}", out.display()))?;
            let machine = machine.unwrap_or_default();
            audit(&cfg).record("admin_sheet", &[("user", &user), ("machine", &machine)]);
            if let Some(w) = s.warning {
                eprintln!("warning: {w}");
            }
            println!("connection sheet written to {}", out.display());
            println!("open it in a browser and print it");
        }
        Cmd::User(c) => user_cmd(&cfg, &sp, c)?,
        Cmd::Group(c) => group_cmd(&cfg, &sp, c)?,
        Cmd::Machine(c) => machine_cmd(&cfg, &sp, c)?,
        Cmd::Grant(g) => {
            let mut st = Store::load(&sp)?;
            let perms = parse_perms(&g.perms)?;
            let subj = g.who.subject();
            st.grant(&subj, &g.who.machine, perms.clone(), g.ask)?;
            st.save(&sp)?;
            let ps = perms.into_iter().collect::<Vec<_>>().join(",");
            let ask = g.ask.map(|a| a.to_string()).unwrap_or_default();
            audit(&cfg).record(
                "admin_grant",
                &[
                    ("subject", &subj),
                    ("machine", &g.who.machine),
                    ("perms", &ps),
                    ("ask", &ask),
                ],
            );
            println!("granted: {subj} -> {} [{ps}]", g.who.machine);
        }
        Cmd::Revoke(s) => {
            let mut st = Store::load(&sp)?;
            let subj = s.subject();
            let n = st.grants.len();
            st.grants
                .retain(|g| !(g.subject == subj && g.machine == s.machine));
            if st.grants.len() == n {
                bail!("grant not found");
            }
            st.save(&sp)?;
            audit(&cfg).record(
                "admin_revoke",
                &[("subject", &subj), ("machine", &s.machine)],
            );
            println!("revoked: {subj} -> {}", s.machine);
        }
        Cmd::ManageGrant(s) => {
            let mut st = Store::load(&sp)?;
            let subj = s.subject();
            st.grant_manage(&subj, &s.machine)?;
            st.save(&sp)?;
            audit(&cfg).record(
                "admin_manage_grant",
                &[("subject", &subj), ("machine", &s.machine)],
            );
            println!("may manage: {subj} -> {}", s.machine);
        }
        Cmd::ManageRevoke(s) => {
            let mut st = Store::load(&sp)?;
            let subj = s.subject();
            let n = st.managers.len();
            st.managers
                .retain(|g| !(g.subject == subj && g.machine == s.machine));
            if st.managers.len() == n {
                bail!("management grant not found");
            }
            st.save(&sp)?;
            audit(&cfg).record(
                "admin_manage_revoke",
                &[("subject", &subj), ("machine", &s.machine)],
            );
            println!("may no longer manage: {subj} -> {}", s.machine);
        }
        Cmd::ManageGrants => {
            for g in Store::load(&sp)?.managers {
                println!("{} -> {}", g.subject, g.machine);
            }
        }
        Cmd::Policy(p) => policy_cmd(&cfg, &sp, p)?,
        Cmd::Scan => scan(&Store::load(&sp)?)?,
        #[cfg(windows)]
        Cmd::Service => service::run(cli.config.clone())?,
        Cmd::Client(c) => client_cmd(&cfg, &sp, c)?,
        Cmd::DisconnectAll => {
            let mut st = Store::load(&sp)?;
            st.control.kick += 1;
            st.save(&sp)?;
            audit(&cfg).record("admin_disconnect_all", &[]);
            println!("every session will be closed within a few seconds");
        }
        Cmd::Renew { message, grace } => {
            let mut st = Store::load(&sp)?;
            let grace = grace.unwrap_or(0).min(3600);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            st.control.renew += 1;
            st.control.renew_at = now + grace;
            st.control.message = message;
            st.save(&sp)?;
            audit(&cfg).record("admin_renew", &[("grace", &grace.to_string())]);
            println!("everyone will have to sign in again in {grace} s");
        }
        Cmd::Grants => {
            for g in Store::load(&sp)?.grants {
                let ask = g.ask.map(|a| format!(" ask={a}")).unwrap_or_default();
                println!(
                    "{} -> {} [{}]{ask}",
                    g.subject,
                    g.machine,
                    g.perms.into_iter().collect::<Vec<_>>().join(",")
                );
            }
        }
        Cmd::Audit { limit } => {
            let t = std::fs::read_to_string(cfg.audit_path()).unwrap_or_default();
            let l: Vec<&str> = t.lines().collect();
            for x in &l[l.len().saturating_sub(limit)..] {
                println!("{x}");
            }
        }
    }
    Ok(())
}

fn policy_cmd(cfg: &Config, sp: &Path, p: PolicyCmd) -> Result<()> {
    use openvnc_security::policy;
    match p {
        PolicyCmd::Set {
            machine,
            key,
            value,
        } => {
            let mut st = Store::load(sp)?;
            let v = policy::parse_text(&key, &value).map_err(anyhow::Error::msg)?;
            st.set_policy(&machine, &key, v.clone())?;
            st.save(sp)?;
            audit(cfg).record(
                "admin_policy_set",
                &[
                    ("machine", &machine),
                    ("key", &key),
                    ("value", &v.to_string()),
                ],
            );
            println!("{machine}: {key} = {v}");
        }
        PolicyCmd::Unset { machine, key } => {
            let mut st = Store::load(sp)?;
            if !st.unset_policy(&machine, &key) {
                bail!("setting not found");
            }
            st.save(sp)?;
            audit(cfg).record(
                "admin_policy_unset",
                &[("machine", &machine), ("key", &key)],
            );
            println!("{machine}: {key} removed");
        }
        PolicyCmd::Show { machine } => {
            let st = Store::load(sp)?;
            match machine {
                Some(m) => {
                    if !st.machines.contains_key(&m) {
                        bail!("machine does not exist: {m}");
                    }
                    for (k, v) in st.policy_for(&m) {
                        println!("{k} = {v}");
                    }
                }
                None => {
                    for (target, p) in &st.policies {
                        for (k, v) in p {
                            println!("{target}\t{k} = {v}");
                        }
                    }
                }
            }
        }
        PolicyCmd::Keys => {
            for (k, _) in policy::KEYS {
                println!("{k}");
            }
        }
    }
    Ok(())
}

fn client_cmd(cfg: &Config, sp: &Path, c: ClientCmd) -> Result<()> {
    let mut st = Store::load(sp)?;
    let event;
    let login = match c {
        ClientCmd::List => {
            for (login, c) in &st.clients {
                println!(
                    "{login}\t{}\t{}\t{}\t{}\t{}\t{}",
                    if c.blocked { "blocked" } else { "active" },
                    c.name,
                    c.document,
                    c.id,
                    c.mail,
                    c.telephone
                );
            }
            return Ok(());
        }
        ClientCmd::Set {
            login,
            name,
            document,
            id,
            mail,
            telephone,
        } => {
            name_ok("client", &login)?;
            let entry = st.clients.entry(login.clone()).or_default();
            for (field, value) in [
                (&mut entry.name, name),
                (&mut entry.document, document),
                (&mut entry.id, id),
                (&mut entry.mail, mail),
                (&mut entry.telephone, telephone),
            ] {
                if let Some(v) = value {
                    if v.len() > 200 || v.chars().any(char::is_control) {
                        bail!("invalid value: up to 200 bytes, no control characters");
                    }
                    *field = v;
                }
            }
            event = "admin_client_set";
            login
        }
        ClientCmd::Block { login } => {
            // also for someone never registered (e.g. an AD account)
            name_ok("client", &login)?;
            st.clients.entry(login.clone()).or_default().blocked = true;
            event = "admin_client_block";
            login
        }
        ClientCmd::Unblock { login } => {
            st.clients
                .get_mut(&login)
                .ok_or_else(|| anyhow::anyhow!("client not found"))?
                .blocked = false;
            event = "admin_client_unblock";
            login
        }
        ClientCmd::Del { login } => {
            if st.clients.remove(&login).is_none() {
                bail!("client not found");
            }
            event = "admin_client_del";
            login
        }
    };
    st.save(sp)?;
    audit(cfg).record(event, &[("login", &login)]);
    println!("done: {login}");
    Ok(())
}

fn user_cmd(cfg: &Config, sp: &Path, c: UserCmd) -> Result<()> {
    let mut st = Store::load(sp)?;
    let log = audit(cfg);
    match c {
        UserCmd::Add {
            name,
            admin,
            groups,
        } => {
            name_ok("user", &name)?;
            if st.users.contains_key(&name) {
                bail!("user already exists");
            }
            for g in &groups {
                if !st.groups.contains(g) {
                    bail!("group not found: {g} (create it with: group add {g})");
                }
            }
            let pw = read_password("password")?;
            check_pw(&pw)?;
            st.users.insert(
                name.clone(),
                User {
                    hash: passhash::hash(&pw).map_err(anyhow::Error::msg)?,
                    groups: groups.into_iter().collect(),
                    disabled: false,
                    admin,
                },
            );
            st.save(sp)?;
            log.record(
                "admin_user_add",
                &[("user", &name), ("admin", &admin.to_string())],
            );
            println!("user created: {name}");
        }
        UserCmd::Passwd { name } => {
            let pw = read_password("new password")?;
            check_pw(&pw)?;
            let u = st.users.get_mut(&name).context("user not found")?;
            u.hash = passhash::hash(&pw).map_err(anyhow::Error::msg)?;
            st.save(sp)?;
            log.record("admin_user_passwd", &[("user", &name)]);
            println!("password changed: {name}");
        }
        UserCmd::Disable { name } => {
            st.users.get_mut(&name).context("user not found")?.disabled = true;
            st.save(sp)?;
            log.record("admin_user_disable", &[("user", &name)]);
            println!("user disabled: {name}");
        }
        UserCmd::Enable { name } => {
            st.users.get_mut(&name).context("user not found")?.disabled = false;
            st.save(sp)?;
            log.record("admin_user_enable", &[("user", &name)]);
            println!("user re-enabled: {name}");
        }
        UserCmd::Del { name } => {
            st.users.remove(&name).context("user not found")?;
            let s = format!("user:{name}");
            st.forget_subject(&s);
            st.save(sp)?;
            log.record("admin_user_del", &[("user", &name)]);
            println!("user removed: {name}");
        }
        UserCmd::List => {
            for (n, u) in &st.users {
                let g: Vec<_> = u.groups.iter().cloned().collect();
                println!(
                    "{n}{}{} groups=[{}]",
                    if u.admin { " (admin)" } else { "" },
                    if u.disabled { " (disabled)" } else { "" },
                    g.join(",")
                );
            }
        }
    }
    Ok(())
}

fn group_cmd(cfg: &Config, sp: &Path, c: GroupCmd) -> Result<()> {
    let mut st = Store::load(sp)?;
    let log = audit(cfg);
    match c {
        GroupCmd::Add { name } => {
            name_ok("group", &name)?;
            if !st.groups.insert(name.clone()) {
                bail!("group already exists");
            }
            st.save(sp)?;
            log.record("admin_group_add", &[("group", &name)]);
            println!("group created: {name}");
        }
        GroupCmd::Del { name } => {
            if !st.groups.remove(&name) {
                bail!("group not found");
            }
            for u in st.users.values_mut() {
                u.groups.remove(&name);
            }
            let s = format!("group:{name}");
            st.forget_subject(&s);
            st.save(sp)?;
            log.record("admin_group_del", &[("group", &name)]);
            println!("group removed: {name}");
        }
        GroupCmd::List => {
            for g in &st.groups {
                let m: Vec<_> = st
                    .users
                    .iter()
                    .filter(|(_, u)| u.groups.contains(g))
                    .map(|(n, _)| n.as_str())
                    .collect();
                println!("{g}: {}", m.join(","));
            }
        }
        GroupCmd::AddUser { group, user } => {
            if !st.groups.contains(&group) {
                bail!("group not found");
            }
            st.users
                .get_mut(&user)
                .context("user not found")?
                .groups
                .insert(group.clone());
            st.save(sp)?;
            log.record(
                "admin_group_add_user",
                &[("group", &group), ("user", &user)],
            );
            println!("{user} added to {group}");
        }
        GroupCmd::RemoveUser { group, user } => {
            st.users
                .get_mut(&user)
                .context("user not found")?
                .groups
                .remove(&group);
            st.save(sp)?;
            log.record(
                "admin_group_remove_user",
                &[("group", &group), ("user", &user)],
            );
            println!("{user} removed from {group}");
        }
    }
    Ok(())
}

fn new_secret() -> String {
    token::random_token(32)
}

fn machine_cmd(cfg: &Config, sp: &Path, c: MachineCmd) -> Result<()> {
    let mut st = Store::load(sp)?;
    let log = audit(cfg);
    match c {
        MachineCmd::Add {
            id,
            name,
            address,
            port,
            fingerprint,
        } => {
            name_ok("machine id", &id)?;
            if st.machines.contains_key(&id) {
                bail!("machine already exists");
            }
            if address.is_empty() || address.len() > 253 || address.contains(char::is_whitespace) {
                bail!("invalid address");
            }
            let fingerprint = match fingerprint {
                Some(f) => Some(
                    openvnc_transport::tls::normalize_fingerprint(&f)
                        .map_err(|e| anyhow::anyhow!("invalid fingerprint: {e}"))?,
                ),
                None => None,
            };
            let secret = new_secret();
            st.machines.insert(
                id.clone(),
                store::Machine {
                    name: name.unwrap_or_else(|| id.clone()),
                    address: address.clone(),
                    port,
                    fingerprint,
                    secret_sha256: sha256_hex(secret.as_bytes()),
                },
            );
            st.save(sp)?;
            log.record(
                "admin_machine_add",
                &[
                    ("machine", &id),
                    ("address", &address),
                    ("port", &port.to_string()),
                ],
            );
            println!("machine registered: {id}");
            println!("secret (shown only once, store it in the server's central_secret):");
            println!("{secret}");
        }
        MachineCmd::Del { id } => {
            st.machines.remove(&id).context("machine not found")?;
            st.forget_machine(&id);
            st.save(sp)?;
            log.record("admin_machine_del", &[("machine", &id)]);
            println!("machine removed: {id}");
        }
        MachineCmd::List => {
            for (id, m) in &st.machines {
                println!(
                    "{id}: {} {}:{} {}",
                    m.name,
                    m.address,
                    m.port,
                    m.fingerprint.as_deref().unwrap_or("(no fingerprint)")
                );
            }
        }
        MachineCmd::ResetSecret { id } => {
            let secret = new_secret();
            st.machines
                .get_mut(&id)
                .context("machine not found")?
                .secret_sha256 = sha256_hex(secret.as_bytes());
            st.save(sp)?;
            log.record("admin_machine_reset_secret", &[("machine", &id)]);
            println!("new secret for {id} (shown only once):");
            println!("{secret}");
        }
    }
    Ok(())
}

/// Reads the configuration and serves (Windows service).
#[cfg(windows)]
fn serve_file(path: &Path) -> Result<()> {
    serve(Config::load(path)?)
}

fn serve(cfg: Config) -> Result<()> {
    let p = pki::ensure(&cfg.state_dir, &cfg.tls_names)?;
    let ident = openvnc_transport::tls::ServerIdentity::from_pem(
        p.tls_chain_pem.as_bytes(),
        p.tls_key_pem.as_bytes(),
    )?;
    let acceptor = ident.acceptor()?;
    let addr: SocketAddr = cfg.listen.parse().context("invalid listen")?;
    let log = Arc::new(AuditLog::open(&cfg.audit_path())?);
    let max = cfg.max_connections;
    let app = Arc::new(api::App::new(cfg, &p.signing_pkcs8, p.ca_pem, log.clone())?);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let l = tokio::net::TcpListener::bind(addr).await?;
        tracing::info!(
            "central server at https://{} (issuer {}, certificate {})",
            l.local_addr()?,
            app.cfg.issuer,
            ident.fingerprint()
        );
        log.record("central_start", &[("listen", &l.local_addr()?.to_string())]);
        let sem = Arc::new(tokio::sync::Semaphore::new(max));
        let nets = app.cfg.networks.clone();
        let denied = Arc::new(net::DenyLog::new(20, Duration::from_secs(60)));
        loop {
            let (tcp, peer) = match l.accept().await {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            // allowed_networks: before TLS (no handshake at all outside the range)
            if !nets.allows(peer.ip()) {
                drop(tcp);
                let ip = net::canonical(peer.ip()).to_string();
                match denied.note() {
                    net::DenyNote::Log => {
                        log.record("central_net_denied", &[("ip", &ip)]);
                    }
                    net::DenyNote::LogWithSuppressed(n) => {
                        log.record(
                            "central_net_denied",
                            &[("ip", &ip), ("suppressed", &n.to_string())],
                        );
                    }
                    net::DenyNote::Skip => {}
                }
                continue;
            }
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                drop(tcp);
                continue;
            };
            let acceptor = acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let t = Duration::from_secs(10);
                let fut = async {
                    // handshake and read have their own cap; handling (which
                    // may query AD) is bounded by the [ldap] timeout
                    let read = async {
                        let mut s = acceptor.accept(tcp).await.ok()?;
                        let r = http::read_request(&mut s, peer.ip()).await;
                        Some((s, r))
                    };
                    let (mut s, r) = tokio::time::timeout(t, read).await.ok()??;
                    let resp = match r {
                        Ok(req) => {
                            let app = app.clone();
                            tokio::task::spawn_blocking(move || {
                                let r = app.handle(&req);
                                tracing::debug!("{} {} -> {}", req.method, req.path, r.status);
                                r
                            })
                            .await
                            .ok()?
                        }
                        Err(code) => http::Response::error(code, "invalid request"),
                    };
                    tokio::time::timeout(t, http::write_response(&mut s, &resp))
                        .await
                        .ok()?
                        .ok()
                };
                let _ = tokio::time::timeout(Duration::from_secs(180), fut).await;
            });
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    })
}
/// Servers on the local network and whether each is registered here (matched
/// by certificate fingerprint). Nothing is registered automatically: anyone on
/// the network can answer.
fn scan(store: &Store) -> anyhow::Result<()> {
    use openvnc_security::discovery;
    let found = discovery::search(None, Duration::from_secs(2))?;
    if found.is_empty() {
        println!("no server answered");
    }
    for f in found {
        let a = f.announcement;
        let same = |fp: &str| {
            a.fingerprint
                .as_deref()
                .is_some_and(|x| x.eq_ignore_ascii_case(fp))
        };
        let known = store
            .machines
            .iter()
            .find(|(_, m)| m.fingerprint.as_deref().is_some_and(same));
        let state = known.map_or_else(
            || "not registered".into(),
            |(id, _)| format!("registered as {id}"),
        );
        println!(
            "{}\t{}\t{}:{}\t{}\t{state}",
            discovery::format_id(&a.id),
            a.name,
            f.ip,
            a.native_port.unwrap_or(a.port),
            a.fingerprint.as_deref().unwrap_or("no TLS")
        );
    }
    Ok(())
}
