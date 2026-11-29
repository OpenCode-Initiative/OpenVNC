//! Central server configuration (TOML).

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::net::Networks;

/// Configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// HTTPS address (e.g. `0.0.0.0:8443`).
    pub listen: String,
    /// State directory: CA, keys, database (`store.json`).
    pub state_dir: PathBuf,
    /// Public URL (OIDC issuer), e.g. `https://central.corp:8443`.
    pub issuer: String,
    /// Names and IPs of the HTTPS certificate. Empty: host of `issuer`.
    pub tls_names: Vec<String>,
    /// `aud` of the tickets (the servers' `oidc_client_id`).
    pub client_id: String,
    /// Ticket lifetime, in seconds.
    pub ticket_ttl: u64,
    /// Login session lifetime, in seconds.
    pub session_ttl: u64,
    /// Central audit log (JSON lines). Empty: `state_dir/audit.log`.
    pub audit_log: Option<PathBuf>,
    /// Free login failures before progressive lockout.
    pub lockout_free: u32,
    /// Concurrent HTTP connections.
    pub max_connections: usize,
    /// Local users from `store.json` may log in. Default: yes without
    /// `[ldap]`, no with `[ldap]` (turn it on to have an emergency account).
    pub local_users: Option<bool>,
    /// Who wins when the same name exists as a local user and in AD
    /// (only matters with `local_users` on and `[ldap]`). Default: `ad`.
    pub user_precedence: UserPrecedence,
    /// Allowed networks (IPv4/IPv6 CIDR). Empty: all.
    pub allowed_networks: Vec<String>,
    /// Active Directory (LDAPS).
    pub ldap: Option<LdapConfig>,
    /// Kerberos (`/api/login/negotiate`).
    pub kerberos: Option<KerberosConfig>,
    /// `allowed_networks` already parsed.
    #[serde(skip)]
    pub networks: Networks,
}

/// Precedence between a local user and an AD account with the same name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserPrecedence {
    /// AD first; the local user only counts if the account does not exist in AD.
    /// AD unavailable: fails closed (does not fall back to local).
    #[default]
    Ad,
    /// Local user first (legacy behavior).
    Local,
    /// A name that exists in both is rejected (reason `collision`).
    Deny,
}

impl UserPrecedence {
    /// Name for logging and auditing.
    pub fn as_str(self) -> &'static str {
        match self {
            UserPrecedence::Ad => "ad",
            UserPrecedence::Local => "local",
            UserPrecedence::Deny => "deny",
        }
    }
}

/// Maps an AD group to a central group.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupMap {
    /// DN of the group in AD (`CN=Support,OU=Groups,DC=corp,DC=local`).
    pub ad_group: String,
    /// Central group (the one used by grants).
    pub group: String,
    /// Members are central administrators.
    #[serde(default)]
    pub admin: bool,
}

/// Active Directory.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdapConfig {
    /// `ldaps://dc01.corp.local:636` (LDAPS only).
    pub url: String,
    /// DNS domain (`corp.local`).
    pub domain: String,
    /// NetBIOS name (`CORP`), used in `display`.
    pub netbios: String,
    /// Search base (`DC=corp,DC=local`).
    pub base_dn: String,
    /// Internal CA (PEM). Without it: system roots.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Read-only service account (DN or UPN).
    pub bind_dn: String,
    /// Environment variable holding the service account password.
    #[serde(default)]
    pub bind_password_env: String,
    /// File holding the service account password (takes precedence).
    #[serde(default)]
    pub bind_password_file: Option<PathBuf>,
    /// Group cache (s). 0: no cache.
    #[serde(default = "d_cache")]
    pub group_cache_ttl: u64,
    /// Maximum time for each LDAP operation (s).
    #[serde(default = "d_timeout")]
    pub timeout: u64,
    /// Mapped groups.
    #[serde(default)]
    pub group_map: Vec<GroupMap>,
    /// Alternative UPN suffixes accepted at login (`corp.com`), besides
    /// `domain`. The `sAMAccountName` is resolved by the service account.
    #[serde(default)]
    pub upn_suffixes: Vec<String>,
}

fn d_cache() -> u64 {
    300
}

fn d_timeout() -> u64 {
    5
}

/// Kerberos (SPNEGO).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct KerberosConfig {
    /// Enables the endpoint.
    pub enabled: bool,
    /// Keytab (Linux). On Windows the service account is used.
    pub keytab: Option<PathBuf>,
    /// Realm (`CORP.LOCAL`).
    pub realm: String,
    /// SPN (`HTTP/central.corp.local`, `@REALM` optional). When set:
    /// Linux acquires the credential for that principal only; Windows checks
    /// the ticket SPN. When absent: any SPN in the keytab or service account.
    pub spn: Option<String>,
}

impl KerberosConfig {
    /// Full SPN principal (`HTTP/host@REALM`), if configured.
    /// Used by GSSAPI (Unix); on Windows SSPI compares the native name.
    #[cfg_attr(not(any(unix, test)), allow(dead_code))]
    pub fn spn_principal(&self) -> Option<String> {
        let s = self.spn.as_deref()?;
        Some(match s.split_once('@') {
            Some((h, _)) => format!("{h}@{}", self.realm),
            None => format!("{s}@{}", self.realm),
        })
    }
}

/// `HTTP/<host>` with optional `@REALM` (equal to `realm`). Returns the SPN
/// with surrounding whitespace trimmed.
pub fn check_spn(spn: &str, realm: &str) -> Result<String> {
    let spn = spn.trim();
    let (svc, r) = match spn.split_once('@') {
        Some((s, r)) => (s, Some(r)),
        None => (spn, None),
    };
    let Some(host) = svc.strip_prefix("HTTP/") else {
        bail!("[kerberos] spn must be HTTP/<host>");
    };
    if host.is_empty()
        || host.len() > 253
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
    {
        bail!("[kerberos] spn has an invalid host");
    }
    if let Some(r) = r {
        if !r.eq_ignore_ascii_case(realm) {
            bail!("[kerberos] spn realm differs from the configured realm");
        }
    }
    Ok(spn.to_owned())
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: "127.0.0.1:5899".into(),
            state_dir: PathBuf::from("central-state"),
            issuer: "https://127.0.0.1:5899".into(),
            tls_names: vec![],
            client_id: "openvnc".into(),
            ticket_ttl: 120,
            session_ttl: 900,
            audit_log: None,
            lockout_free: 5,
            max_connections: 256,
            local_users: None,
            user_precedence: UserPrecedence::Ad,
            allowed_networks: vec![],
            ldap: None,
            kerberos: None,
            networks: Networks::default(),
        }
    }
}

impl Config {
    /// Reads and validates. Relative paths are relative to the file.
    pub fn load(path: &Path) -> Result<Self> {
        let txt =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut c: Config = toml::from_str(&txt).context("invalid configuration")?;
        let base = path.parent().unwrap_or(Path::new("."));
        if c.state_dir.is_relative() {
            c.state_dir = base.join(&c.state_dir);
        }
        if let Some(a) = &c.audit_log {
            if a.is_relative() {
                c.audit_log = Some(base.join(a));
            }
        }
        if let Some(l) = &mut c.ldap {
            if let Some(f) = &l.ca_file {
                if f.is_relative() {
                    l.ca_file = Some(base.join(f));
                }
            }
        }
        if let Some(k) = &mut c.kerberos {
            if let Some(f) = &k.keytab {
                if f.is_relative() {
                    k.keytab = Some(base.join(f));
                }
            }
        }
        c.validate()?;
        Ok(c)
    }

    /// Basic rules.
    pub fn validate(&mut self) -> Result<()> {
        self.issuer = self.issuer.trim().trim_end_matches('/').to_owned();
        if !self.issuer.starts_with("https://") {
            bail!("issuer must be https://");
        }
        if !(10..=3600).contains(&self.ticket_ttl) {
            bail!("ticket_ttl outside 10..3600 seconds");
        }
        if !(60..=86400).contains(&self.session_ttl) {
            bail!("session_ttl outside 60..86400 seconds");
        }
        if self.client_id.is_empty() {
            bail!("client_id is empty");
        }
        if self.max_connections == 0 {
            bail!("max_connections must be > 0");
        }
        if self.tls_names.is_empty() {
            self.tls_names.push(issuer_host(&self.issuer));
        }
        self.networks = Networks::parse(&self.allowed_networks)?;
        if let Some(l) = &mut self.ldap {
            l.validate()?;
        }
        if let Some(k) = &mut self.kerberos {
            if k.enabled {
                if self.ldap.is_none() {
                    bail!("[kerberos] requires [ldap] (groups and account status come from AD)");
                }
                k.realm = k.realm.trim().to_ascii_uppercase();
                if k.realm.is_empty() {
                    bail!("[kerberos] requires realm");
                }
                if let Some(s) = &k.spn {
                    k.spn = Some(check_spn(s, &k.realm)?);
                }
            }
        }
        if self.ldap.is_none() && self.local_users == Some(false) {
            bail!("local_users = false without [ldap]: nobody could log in");
        }
        Ok(())
    }

    /// Are local users enabled?
    pub fn local_enabled(&self) -> bool {
        self.local_users.unwrap_or(self.ldap.is_none())
    }

    /// Is Kerberos on?
    pub fn kerberos_on(&self) -> bool {
        self.kerberos.as_ref().is_some_and(|k| k.enabled) && self.ldap.is_some()
    }

    /// Path of the audit log.
    pub fn audit_path(&self) -> PathBuf {
        self.audit_log
            .clone()
            .unwrap_or_else(|| self.state_dir.join("audit.log"))
    }

    /// Path of the database.
    pub fn store_path(&self) -> PathBuf {
        self.state_dir.join("store.json")
    }
}

impl LdapConfig {
    /// Rules for `[ldap]`.
    pub fn validate(&mut self) -> Result<()> {
        self.url = self.url.trim().to_owned();
        let lower = self.url.to_ascii_lowercase();
        if !lower.starts_with("ldaps://") {
            bail!("[ldap] url must be ldaps:// (LDAP without TLS is not accepted)");
        }
        if lower.len() <= "ldaps://".len() || self.url.contains(char::is_whitespace) {
            bail!("[ldap] invalid url");
        }
        self.domain = self.domain.trim().to_ascii_lowercase();
        if self.domain.is_empty() || !crate::store::valid_name(&self.domain) {
            bail!("[ldap] invalid domain");
        }
        self.netbios = self.netbios.trim().to_ascii_uppercase();
        if self.netbios.is_empty() || self.netbios.len() > 15 {
            bail!("[ldap] invalid netbios");
        }
        if self.base_dn.trim().is_empty() || self.bind_dn.trim().is_empty() {
            bail!("[ldap] base_dn and bind_dn are required");
        }
        if self.bind_password_env.trim().is_empty() && self.bind_password_file.is_none() {
            bail!("[ldap] bind_password_env or bind_password_file is required");
        }
        // login makes two round trips to AD, each capped at 4x timeout; up
        // to 20 s fits within the central's 180 s per connection limit
        if !(1..=20).contains(&self.timeout) {
            bail!("[ldap] timeout outside 1..20 seconds");
        }
        if self.group_cache_ttl > 3600 {
            bail!("[ldap] group_cache_ttl above 3600 seconds");
        }
        if self.group_map.is_empty() {
            bail!("[ldap] requires at least one [[ldap.group_map]]");
        }
        let mut sufs: Vec<String> = Vec::new();
        for s in &self.upn_suffixes {
            let s = s.trim().trim_start_matches('@').to_ascii_lowercase();
            if s.is_empty() || !s.contains('.') || s.contains('@') || !crate::store::valid_name(&s)
            {
                bail!("[ldap] upn_suffixes has an invalid suffix: {s}");
            }
            if s != self.domain && !sufs.contains(&s) {
                sufs.push(s);
            }
        }
        self.upn_suffixes = sufs;
        for g in &mut self.group_map {
            g.ad_group = g.ad_group.trim().to_owned();
            if !g.ad_group.to_ascii_lowercase().starts_with("cn=") {
                bail!("[[ldap.group_map]] ad_group must be a DN (CN=...)");
            }
            if !crate::store::valid_name(&g.group) {
                bail!("[[ldap.group_map]] invalid group: {}", g.group);
            }
        }
        Ok(())
    }

    /// Service account password (read from the variable; never logged).
    pub fn bind_password(&self) -> Option<String> {
        match &self.bind_password_file {
            Some(f) => std::fs::read_to_string(f)
                .ok()
                .map(|p| p.trim_end_matches(char::is_control).to_owned()),
            None => std::env::var(&self.bind_password_env).ok(),
        }
        .filter(|p| !p.is_empty())
    }
}

/// Host of the URL (no port or brackets).
pub fn issuer_host(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let hostport = rest.split('/').next().unwrap_or(rest);
    if let Some(v6) = hostport.strip_prefix('[') {
        return v6.split(']').next().unwrap_or(v6).to_owned();
    }
    hostport.split(':').next().unwrap_or(hostport).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_derives_names() {
        let mut c = Config {
            issuer: "https://central.corp:8443/".into(),
            ..Config::default()
        };
        c.validate().unwrap();
        assert_eq!(c.issuer, "https://central.corp:8443");
        assert_eq!(c.tls_names, vec!["central.corp"]);
        assert_eq!(issuer_host("https://[::1]:8443"), "::1");
        let mut c = Config {
            issuer: "http://x".into(),
            ..Config::default()
        };
        assert!(c.validate().is_err());
    }

    fn ldap_toml(url: &str) -> String {
        format!(
            "[ldap]\nurl = \"{url}\"\ndomain = \"Corp.Local\"\nnetbios = \"corp\"\n\
             base_dn = \"DC=corp,DC=local\"\nbind_dn = \"CN=svc,DC=corp,DC=local\"\n\
             bind_password_env = \"OPENVNC_LDAP_PW\"\n\
             [[ldap.group_map]]\nad_group = \"CN=Support,OU=G,DC=corp,DC=local\"\ngroup = \"support\"\n"
        )
    }

    #[test]
    fn ldap_only_ldaps_and_defaults() {
        let mut c: Config = toml::from_str(&ldap_toml("ldaps://dc01.corp.local")).unwrap();
        c.validate().unwrap();
        let l = c.ldap.as_ref().unwrap();
        assert_eq!(l.domain, "corp.local");
        assert_eq!(l.netbios, "CORP");
        assert_eq!(l.group_cache_ttl, 300);
        assert!(!c.local_enabled());
        for u in ["ldap://dc01", "LDAP://dc01", "dc01", "ldaps://"] {
            let mut c: Config = toml::from_str(&ldap_toml(u)).unwrap();
            assert!(c.validate().is_err(), "{u}");
        }
        let mut c = Config::default();
        c.validate().unwrap();
        assert!(c.local_enabled() && !c.kerberos_on());
        c.local_users = Some(false);
        assert!(c.validate().is_err());
    }

    #[test]
    fn networks_and_kerberos_validated() {
        let mut c = Config {
            allowed_networks: vec!["10.0.0.0/8".into(), "x".into()],
            ..Config::default()
        };
        assert!(c.validate().is_err());
        let txt = format!(
            "allowed_networks = [\"10.0.0.0/8\"]\n[kerberos]\nenabled = true\nrealm = \"corp.local\"\nspn = \"HTTP/central.corp.local\"\n{}",
            ldap_toml("ldaps://dc01")
        );
        let mut c: Config = toml::from_str(&txt).unwrap();
        c.validate().unwrap();
        assert!(c.kerberos_on());
        assert_eq!(c.kerberos.as_ref().unwrap().realm, "CORP.LOCAL");
        let mut c: Config =
            toml::from_str("[kerberos]\nenabled = true\nrealm = \"A\"\nspn = \"HTTP/x\"\n")
                .unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn precedence_default_and_parse() {
        assert_eq!(Config::default().user_precedence, UserPrecedence::Ad);
        let c: Config = toml::from_str("").unwrap();
        assert_eq!(c.user_precedence, UserPrecedence::Ad);
        for (t, p) in [
            ("ad", UserPrecedence::Ad),
            ("local", UserPrecedence::Local),
            ("deny", UserPrecedence::Deny),
        ] {
            let c: Config = toml::from_str(&format!(
                "user_precedence = \"{t}\"
"
            ))
            .unwrap();
            assert_eq!(c.user_precedence, p);
            assert_eq!(p.as_str(), t);
        }
        assert!(toml::from_str::<Config>(
            "user_precedence = \"AD\"
"
        )
        .is_err());
        assert!(toml::from_str::<Config>(
            "user_precedence = \"other\"
"
        )
        .is_err());
    }

    #[test]
    fn spn_optional_and_validated() {
        let krb = |spn: &str| {
            format!(
                "[kerberos]
enabled = true
realm = \"corp.local\"
{spn}{}",
                ldap_toml("ldaps://dc01")
            )
        };
        let mut c: Config = toml::from_str(&krb("")).unwrap();
        c.validate().unwrap();
        let k = c.kerberos.as_ref().unwrap();
        assert!(k.spn.is_none() && k.spn_principal().is_none());
        for (s, p) in [
            (
                "HTTP/central.corp.local",
                "HTTP/central.corp.local@CORP.LOCAL",
            ),
            (
                " HTTP/central.corp.local@corp.local ",
                "HTTP/central.corp.local@CORP.LOCAL",
            ),
        ] {
            let mut c: Config = toml::from_str(&krb(&format!(
                "spn = \"{s}\"
"
            )))
            .unwrap();
            c.validate().unwrap();
            assert_eq!(c.kerberos.as_ref().unwrap().spn_principal().unwrap(), p);
        }
        for s in [
            "",
            "central.corp.local",
            "http/central",
            "HTTP/",
            "HTTP/a b",
            "HTTP/a/b",
            "HTTP/central@OTHER.LOCAL",
        ] {
            let mut c: Config = toml::from_str(&krb(&format!(
                "spn = \"{s}\"
"
            )))
            .unwrap();
            assert!(c.validate().is_err(), "{s}");
        }
    }

    #[test]
    fn upn_suffixes_normalized() {
        let txt = ldap_toml("ldaps://dc01").replacen(
            "[[ldap.group_map]]",
            "upn_suffixes = [\"Corp.COM\", \"@corp.com\", \"corp.local\"]
[[ldap.group_map]]",
            1,
        );
        let mut c: Config = toml::from_str(&txt).unwrap();
        c.validate().unwrap();
        assert_eq!(c.ldap.as_ref().unwrap().upn_suffixes, vec!["corp.com"]);
        for bad in ["nodot", "a@b.com", "a b.com", ""] {
            let txt = ldap_toml("ldaps://dc01").replacen(
                "[[ldap.group_map]]",
                &format!(
                    "upn_suffixes = [\"{bad}\"]
[[ldap.group_map]]"
                ),
                1,
            );
            let mut c: Config = toml::from_str(&txt).unwrap();
            assert!(c.validate().is_err(), "{bad}");
        }
    }
}
