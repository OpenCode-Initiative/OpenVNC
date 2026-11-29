//! Active Directory over LDAPS: login with a bind as the user's account,
//! revalidation with a read-only service account, nested groups
//! (rule 1.2.840.113556.1.4.1941) and account status.
//!
//! Only `ldaps://` (TLS from the first byte, no StartTLS). An empty password is
//! rejected before the bind (a simple bind with an empty password is an anonymous
//! bind that AD accepts). No password ever goes to logs, audit or errors.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, LdapError, Scope, SearchEntry};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

use crate::config::LdapConfig;
use crate::store::valid_name;

/// AD transitive membership rule (nested groups).
pub const OID_IN_CHAIN: &str = "1.2.840.113556.1.4.1941";

/// `userAccountControl`: account disabled.
pub const UAC_ACCOUNTDISABLE: u32 = 0x2;
/// `msDS-User-Account-Control-Computed`: account locked out.
pub const UAC_LOCKOUT: u32 = 0x10;
/// `msDS-User-Account-Control-Computed`: password expired.
pub const UAC_PASSWORD_EXPIRED: u32 = 0x80_0000;
/// `accountExpires` value meaning "never".
pub const NEVER: i64 = 0x7FFF_FFFF_FFFF_FFFF;
/// Seconds between 1601-01-01 (FILETIME) and 1970-01-01.
const FILETIME_UNIX_DIFF: i64 = 11_644_473_600;

/// Escapes a value for an LDAP filter (RFC 4515). Bytes outside printable
/// ASCII also become `\xx`.
pub fn escape_filter(v: &str) -> String {
    let mut o = String::with_capacity(v.len());
    for b in v.bytes() {
        match b {
            b'*' | b'(' | b')' | b'\\' | 0 => o.push_str(&format!("\\{b:02x}")),
            0x20..=0x7e => o.push(b as char),
            _ => o.push_str(&format!("\\{b:02x}")),
        }
    }
    o
}

/// Escapes an RDN value (RFC 4514).
#[cfg_attr(not(test), allow(dead_code))]
pub fn escape_dn(v: &str) -> String {
    let mut o = String::with_capacity(v.len());
    let n = v.chars().count();
    for (i, c) in v.chars().enumerate() {
        match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' => {
                o.push('\\');
                o.push(c);
            }
            '\0' => o.push_str("\\00"),
            '#' if i == 0 => o.push_str("\\#"),
            ' ' if i == 0 || i + 1 == n => o.push_str("\\ "),
            c if c.is_control() => {
                let mut b = [0u8; 4];
                for x in c.encode_utf8(&mut b).bytes() {
                    o.push_str(&format!("\\{x:02x}"));
                }
            }
            c => o.push(c),
        }
    }
    o
}

/// Accepted `sAMAccountName` (no LDAP or DN special characters).
fn valid_sam(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 20
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !s.ends_with('.')
}

/// Normalizes what the user typed (`maria`, `maria@corp.local` or
/// `CORP\maria`) into (`sAMAccountName`, canonical identity
/// `maria@corp.local`). A domain other than the configured one: `None`.
pub fn normalize(input: &str, domain: &str, netbios: &str) -> Option<(String, String)> {
    let input = input.trim();
    let sam = if let Some((d, u)) = input.split_once('\\') {
        if !d.eq_ignore_ascii_case(netbios) {
            return None;
        }
        u
    } else if let Some((u, d)) = input.split_once('@') {
        if !d.eq_ignore_ascii_case(domain) {
            return None;
        }
        u
    } else {
        input
    };
    if !valid_sam(sam) {
        return None;
    }
    let sam = sam.to_ascii_lowercase();
    let id = format!("{sam}@{}", domain.to_ascii_lowercase());
    valid_name(&id).then_some((sam, id))
}

/// Already validated login name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginName {
    /// Known `sAMAccountName` (`maria`, `CORP\maria`).
    Sam {
        /// Lowercase `sAMAccountName`.
        sam: String,
        /// Canonical identity (`maria@corp.local`).
        id: String,
    },
    /// UPN (`ana.silva@corp.com`): the real `sAMAccountName` comes from AD.
    Upn {
        /// Lowercase UPN.
        upn: String,
        /// Without a service account: (sam, id) from the part before `@`, only
        /// when the suffix is `domain` itself.
        fallback: Option<(String, String)>,
    },
}

impl LoginName {
    /// Progressive lockout key before the `sAMAccountName` is resolved.
    pub fn key(&self) -> &str {
        match self {
            LoginName::Sam { id, .. } => id,
            LoginName::Upn { upn, .. } => upn,
        }
    }
}

/// Accepted UPN local part (no LDAP special characters).
fn valid_upn_local(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !s.starts_with('.')
        && !s.ends_with('.')
}

/// UPN `local@suffix` with the suffix equal to `domain` or in `suffixes`.
fn parse_upn(
    local: &str,
    suffix: &str,
    domain: &str,
    suffixes: &[String],
    fallback: bool,
) -> Option<LoginName> {
    if !valid_upn_local(local) {
        return None;
    }
    let suffix = suffix.to_ascii_lowercase();
    let own = suffix.eq_ignore_ascii_case(domain);
    if !own && !suffixes.iter().any(|x| x.eq_ignore_ascii_case(&suffix)) {
        return None;
    }
    let upn = format!("{}@{suffix}", local.to_ascii_lowercase());
    let fallback = if own && fallback {
        normalize(local, domain, "")
    } else {
        None
    };
    Some(LoginName::Upn { upn, fallback })
}

/// Parses what the user typed: `maria` and `CORP\maria` become
/// `Sam`; `name@suffix` (suffix = `domain` or one of `upn_suffixes`) becomes
/// `Upn`. Another domain or an invalid character: `None`.
pub fn parse_login(
    input: &str,
    domain: &str,
    netbios: &str,
    suffixes: &[String],
) -> Option<LoginName> {
    let input = input.trim();
    if input.contains('\\') || !input.contains('@') {
        let (sam, id) = normalize(input, domain, netbios)?;
        return Some(LoginName::Sam { sam, id });
    }
    let (local, suffix) = input.split_once('@')?;
    if suffix.contains('@') {
        return None;
    }
    parse_upn(local, suffix, domain, suffixes, true)
}

/// Kerberos principal to login name. `maria@CORP.LOCAL` becomes
/// `Sam`; an enterprise principal (`ana.silva\@corp.com@CORP.LOCAL`)
/// becomes `Upn` without fallback. A different realm or a principal with an
/// instance (`a/b@R`): `None`.
pub fn from_principal(
    p: &str,
    realm: &str,
    domain: &str,
    suffixes: &[String],
) -> Option<LoginName> {
    let (u, r) = p.rsplit_once('@')?;
    if !r.eq_ignore_ascii_case(realm) || u.contains('/') {
        return None;
    }
    if let Some((local, suffix)) = u.split_once("\\@") {
        if local.contains(['\\', '@']) || suffix.contains(['\\', '@']) {
            return None;
        }
        return parse_upn(local, suffix, domain, suffixes, false);
    }
    // plain name only: `\` or `@` in the name do not go through `normalize`,
    // which would accept `\x` with an empty netbios
    if u.contains(['\\', '@']) {
        return None;
    }
    let (sam, id) = normalize(u, domain, "")?;
    Some(LoginName::Sam { sam, id })
}

/// Search filter by UPN (escaped value, RFC 4515).
pub fn upn_filter(upn: &str) -> String {
    format!(
        "(&(objectCategory=person)(objectClass=user)(userPrincipalName={}))",
        escape_filter(upn)
    )
}

/// Search filter by `sAMAccountName` (escaped value, RFC 4515).
pub fn sam_filter(sam: &str) -> String {
    format!(
        "(&(objectCategory=person)(objectClass=user)(sAMAccountName={}))",
        escape_filter(sam)
    )
}

/// `DOMAIN\user` for display.
pub fn display(sam: &str, netbios: &str) -> String {
    format!("{netbios}\\{sam}")
}

/// Current instant as FILETIME (100 ns since 1601).
pub fn filetime_now() -> i64 {
    let s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    (s + FILETIME_UNIX_DIFF) * 10_000_000
}

/// Account status. `Err(reason)` for an account that cannot sign in.
pub fn account_status(
    uac: u32,
    computed: u32,
    account_expires: i64,
    pwd_last_set: i64,
    now: i64,
) -> Result<(), &'static str> {
    if uac & UAC_ACCOUNTDISABLE != 0 {
        return Err("disabled");
    }
    if computed & UAC_LOCKOUT != 0 {
        return Err("locked");
    }
    if account_expires != 0 && account_expires != NEVER && account_expires <= now {
        return Err("expired");
    }
    if computed & UAC_PASSWORD_EXPIRED != 0 {
        return Err("password_expired");
    }
    if pwd_last_set == 0 {
        // "user must change password at next logon"
        return Err("password_expired");
    }
    Ok(())
}

/// Outcome of a rejected bind (rc 49) from the AD `data xxx` code.
#[derive(Debug, PartialEq, Eq)]
pub enum BindFail {
    /// Wrong username or password.
    Invalid,
    /// Correct credential, account not allowed to sign in (reason).
    Denied(&'static str),
}

/// Parses the AD diagnostic text (`... data 52e, v4563`).
pub fn bind_fail(text: &str) -> BindFail {
    let lower = text.to_ascii_lowercase();
    let code = lower
        .split("data ")
        .nth(1)
        .map(|r| {
            r.chars()
                .take_while(|c| c.is_ascii_hexdigit())
                .collect::<String>()
        })
        .unwrap_or_default();
    match code.as_str() {
        "532" | "773" => BindFail::Denied("password_expired"),
        "533" => BindFail::Denied("disabled"),
        "701" => BindFail::Denied("expired"),
        "775" => BindFail::Denied("locked"),
        "530" | "531" => BindFail::Denied("restricted"),
        _ => BindFail::Invalid,
    }
}

/// AD error.
#[derive(Debug)]
pub enum AdError {
    /// Invalid username or password (counts toward the progressive lockout).
    BadCredentials,
    /// Account rejected (reason for the audit log).
    Denied(&'static str),
    /// AD down or a network/TLS error (detail only for the log).
    Unavailable(String),
}

impl AdError {
    /// Reason for the audit log.
    pub fn reason(&self) -> &'static str {
        match self {
            AdError::BadCredentials => "invalid_credentials",
            AdError::Denied(m) => m,
            AdError::Unavailable(_) => "ad_unavailable",
        }
    }
}

/// Authenticated or revalidated AD user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdUser {
    /// Canonical identity (`maria@corp.local`).
    pub id: String,
    /// `CORP\maria`.
    pub display: String,
    /// Central server groups (from `group_map`).
    pub groups: Vec<String>,
    /// Some mapped group grants administrator.
    pub admin: bool,
}

/// Central server groups for the AD group DNs (case-insensitive).
pub fn map_groups(cfg: &LdapConfig, ad_dns: &[String]) -> (Vec<String>, bool) {
    let mut out: Vec<String> = Vec::new();
    let mut admin = false;
    for m in &cfg.group_map {
        if ad_dns.iter().any(|d| d.eq_ignore_ascii_case(&m.ad_group)) {
            if !out.contains(&m.group) {
                out.push(m.group.clone());
            }
            admin |= m.admin;
        }
    }
    out.sort();
    (out, admin)
}

fn attr<'a>(e: &'a SearchEntry, k: &str) -> Option<&'a str> {
    e.attrs
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(k))
        .and_then(|(_, v)| v.first())
        .map(String::as_str)
}

fn num(e: &SearchEntry, k: &str) -> i64 {
    attr(e, k).and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

fn unavailable(e: LdapError) -> AdError {
    AdError::Unavailable(e.to_string())
}

/// AD client.
pub struct Ad {
    cfg: LdapConfig,
    tls: Arc<rustls::ClientConfig>,
    rt: tokio::runtime::Runtime,
    cache: Mutex<HashMap<String, (Instant, AdUser)>>,
}

impl Ad {
    /// Builds the client (reads the CA; does not connect).
    pub fn new(cfg: LdapConfig) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        match &cfg.ca_file {
            Some(f) => {
                for c in CertificateDer::pem_file_iter(f)
                    .with_context(|| format!("[ldap] ca_file {}", f.display()))?
                {
                    roots
                        .add(c.context("[ldap] ca_file with invalid PEM")?)
                        .context("[ldap] invalid CA certificate")?;
                }
            }
            None => {
                for c in rustls_native_certs::load_native_certs().certs {
                    let _ = roots.add(c);
                }
            }
        }
        if roots.is_empty() {
            bail!("[ldap] no trusted CA for LDAPS");
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("openvnc-ldap")
            .enable_all()
            .build()?;
        Ok(Self {
            cfg,
            tls: Arc::new(tls),
            rt,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Connects and binds with the service account (used by `setup`).
    pub fn check(&self) -> Result<(), AdError> {
        self.rt.block_on(async { self.service().await.map(drop) })
    }

    /// Configuration.
    pub fn cfg(&self) -> &LdapConfig {
        &self.cfg
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout)
    }

    /// Runs `f` on the LDAP runtime with a total time cap.
    fn run<T>(
        &self,
        f: impl std::future::Future<Output = Result<T, AdError>> + Send,
    ) -> Result<T, AdError>
    where
        T: Send,
    {
        let t = self.timeout() * 4;
        self.rt.block_on(async move {
            tokio::time::timeout(t, f)
                .await
                .unwrap_or_else(|_| Err(AdError::Unavailable("timed out".into())))
        })
    }

    async fn connect(&self) -> Result<Ldap, AdError> {
        let s = LdapConnSettings::new()
            .set_conn_timeout(self.timeout())
            .set_config(self.tls.clone());
        let (conn, ldap) = LdapConnAsync::with_settings(s, &self.cfg.url)
            .await
            .map_err(unavailable)?;
        ldap3::drive!(conn);
        Ok(ldap)
    }

    async fn service(&self) -> Result<Ldap, AdError> {
        let Some(pw) = self.cfg.bind_password() else {
            return Err(AdError::Unavailable(
                "service account password is empty or unreadable".into(),
            ));
        };
        let mut l = self.connect().await?;
        let r = l
            .with_timeout(self.timeout())
            .simple_bind(&self.cfg.bind_dn, &pw)
            .await
            .map_err(unavailable)?;
        if r.rc != 0 {
            return Err(AdError::Unavailable(format!(
                "service account bind rejected (rc {})",
                r.rc
            )));
        }
        Ok(l)
    }

    /// User search in the base (only entries with a DN; no referrals).
    async fn find(
        &self,
        l: &mut Ldap,
        filter: &str,
        attrs: Vec<&str>,
    ) -> Result<Vec<SearchEntry>, AdError> {
        let (rs, _) = l
            .with_timeout(self.timeout())
            .search(&self.cfg.base_dn, Scope::Subtree, filter, attrs)
            .await
            .and_then(|r| r.success())
            .map_err(unavailable)?;
        Ok(rs
            .into_iter()
            .map(SearchEntry::construct)
            .filter(|e| !e.dn.is_empty())
            .collect())
    }

    /// `sAMAccountName` of the account with this UPN: `Ok(None)` if none exists.
    async fn sam_of_upn(&self, upn: &str) -> Result<Option<String>, AdError> {
        let mut l = self.service().await?;
        let found = self
            .find(&mut l, &upn_filter(upn), vec!["sAMAccountName"])
            .await;
        let _ = l.unbind().await;
        let found = found?;
        match found.len() {
            0 => Ok(None),
            1 => {
                let sam = attr(&found[0], "sAMAccountName").unwrap_or("");
                if !valid_sam(sam) {
                    return Err(AdError::Denied("invalid_sam"));
                }
                Ok(Some(sam.to_ascii_lowercase()))
            }
            _ => Err(AdError::Denied("ambiguous_upn")),
        }
    }

    /// Reads status and groups with the service account.
    async fn lookup_async(&self, sam: &str, id: &str) -> Result<AdUser, AdError> {
        let mut l = self.service().await?;
        let t = self.timeout();
        let found = match self
            .find(&mut l, &sam_filter(sam), vec!["distinguishedName"])
            .await
        {
            Ok(f) => f,
            Err(e) => {
                let _ = l.unbind().await;
                return Err(e);
            }
        };
        if found.len() != 1 {
            let _ = l.unbind().await;
            return Err(AdError::Denied("not_found"));
        }
        let dn = found[0].dn.clone();
        // constructed attribute: only returned by a base-scope search
        let (rs, _) = l
            .with_timeout(t)
            .search(
                &dn,
                Scope::Base,
                "(objectClass=*)",
                vec![
                    "userAccountControl",
                    "msDS-User-Account-Control-Computed",
                    "accountExpires",
                    "pwdLastSet",
                ],
            )
            .await
            .and_then(|r| r.success())
            .map_err(unavailable)?;
        let Some(e) = rs.into_iter().map(SearchEntry::construct).next() else {
            let _ = l.unbind().await;
            return Err(AdError::Denied("not_found"));
        };
        if let Err(m) = account_status(
            num(&e, "userAccountControl") as u32,
            num(&e, "msDS-User-Account-Control-Computed") as u32,
            num(&e, "accountExpires"),
            // attribute missing: treat as password set
            attr(&e, "pwdLastSet")
                .map(|_| num(&e, "pwdLastSet"))
                .unwrap_or(1),
            filetime_now(),
        ) {
            let _ = l.unbind().await;
            return Err(AdError::Denied(m));
        }
        let wanted: String = self
            .cfg
            .group_map
            .iter()
            .map(|g| format!("(distinguishedName={})", escape_filter(&g.ad_group)))
            .collect();
        let gf = format!(
            "(&(objectClass=group)(member:{OID_IN_CHAIN}:={})(|{wanted}))",
            escape_filter(&dn)
        );
        let (rs, _) = l
            .with_timeout(t)
            .search(
                &self.cfg.base_dn,
                Scope::Subtree,
                &gf,
                vec!["distinguishedName"],
            )
            .await
            .and_then(|r| r.success())
            .map_err(unavailable)?;
        let _ = l.unbind().await;
        let dns: Vec<String> = rs
            .into_iter()
            .map(SearchEntry::construct)
            .map(|e| e.dn)
            .filter(|d| !d.is_empty())
            .collect();
        let (groups, admin) = map_groups(&self.cfg, &dns);
        if groups.is_empty() {
            return Err(AdError::Denied("no_group"));
        }
        Ok(AdUser {
            id: id.to_owned(),
            display: display(sam, &self.cfg.netbios),
            groups,
            admin,
        })
    }

    fn store_cache(&self, u: &AdUser) {
        if self.cfg.group_cache_ttl == 0 {
            return;
        }
        let mut c = self.cache.lock().unwrap();
        if c.len() > 10_000 {
            let ttl = Duration::from_secs(self.cfg.group_cache_ttl);
            c.retain(|_, (t, _)| t.elapsed() < ttl);
        }
        c.insert(u.id.clone(), (Instant::now(), u.clone()));
    }

    fn drop_cache(&self, id: &str) {
        self.cache.lock().unwrap().remove(id);
    }

    /// Login name from what the user typed.
    pub fn parse(&self, input: &str) -> Option<LoginName> {
        parse_login(
            input,
            &self.cfg.domain,
            &self.cfg.netbios,
            &self.cfg.upn_suffixes,
        )
    }

    /// (`sAMAccountName`, canonical identity). A UPN is resolved by the service
    /// account (`userPrincipalName`); without the service account password,
    /// uses the part before `@` when the suffix is `domain`.
    pub fn resolve(&self, name: &LoginName) -> Result<(String, String), AdError> {
        let (upn, fallback) = match name {
            LoginName::Sam { sam, id } => return Ok((sam.clone(), id.clone())),
            LoginName::Upn { upn, fallback } => (upn, fallback),
        };
        if self.cfg.bind_password().is_none() {
            return fallback.clone().ok_or_else(|| {
                AdError::Unavailable("UPN with no service account to resolve it".into())
            });
        }
        match self.run(self.sam_of_upn(upn))? {
            Some(sam) => {
                let id = format!("{sam}@{}", self.cfg.domain);
                if !valid_name(&id) {
                    return Err(AdError::Denied("invalid_sam"));
                }
                Ok((sam, id))
            }
            None => Err(AdError::Denied("not_found")),
        }
    }

    /// Does the account exist in AD? (for `user_precedence`; service account).
    pub fn exists(&self, name: &LoginName) -> Result<bool, AdError> {
        match name {
            LoginName::Sam { sam, .. } => self.run(async {
                let mut l = self.service().await?;
                let f = self.find(&mut l, &sam_filter(sam), vec!["1.1"]).await;
                let _ = l.unbind().await;
                Ok(!f?.is_empty())
            }),
            LoginName::Upn { upn, .. } => Ok(self.run(self.sam_of_upn(upn))?.is_some()),
        }
    }

    /// Login with username and password: bind as the account itself, then status
    /// and groups via the service account (always queries AD, no cache).
    pub fn login_as(&self, sam: &str, id: &str, password: &str) -> Result<AdUser, AdError> {
        // an empty password becomes an anonymous bind in AD: reject before connecting
        if password.is_empty() {
            return Err(AdError::BadCredentials);
        }
        let who = display(sam, &self.cfg.netbios);
        let r = self.run(async {
            let mut l = self.connect().await?;
            let r = l
                .with_timeout(self.timeout())
                .simple_bind(&who, password)
                .await
                .map_err(unavailable)?;
            let _ = l.unbind().await;
            match r.rc {
                0 => Ok(()),
                49 => match bind_fail(&r.text) {
                    BindFail::Invalid => Err(AdError::BadCredentials),
                    BindFail::Denied(m) => Err(AdError::Denied(m)),
                },
                rc => Err(AdError::Unavailable(format!("bind rejected (rc {rc})"))),
            }
        });
        if let Err(e) = r {
            self.drop_cache(id);
            return Err(e);
        }
        self.fresh(sam, id)
    }

    fn fresh(&self, sam: &str, id: &str) -> Result<AdUser, AdError> {
        match self.run(self.lookup_async(sam, id)) {
            Ok(u) => {
                self.store_cache(&u);
                Ok(u)
            }
            Err(e) => {
                self.drop_cache(id);
                Err(e)
            }
        }
    }

    /// Revalidates a canonical identity (uses the `group_cache_ttl` cache).
    pub fn revalidate(&self, id: &str) -> Result<AdUser, AdError> {
        let Some((sam, id)) = normalize(id, &self.cfg.domain, &self.cfg.netbios) else {
            return Err(AdError::Denied("not_found"));
        };
        if self.cfg.group_cache_ttl > 0 {
            let ttl = Duration::from_secs(self.cfg.group_cache_ttl);
            if let Some((t, u)) = self.cache.lock().unwrap().get(&id) {
                if t.elapsed() < ttl {
                    return Ok(u.clone());
                }
            }
        }
        self.fresh(&sam, &id)
    }

    /// User already authenticated by Kerberos: fresh status and groups.
    pub fn after_kerberos(&self, sam: &str, id: &str) -> Result<AdUser, AdError> {
        self.fresh(sam, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GroupMap;

    #[test]
    fn filter_escape_rfc4515() {
        assert_eq!(escape_filter("maria"), "maria");
        assert_eq!(escape_filter("*)(uid=*"), "\\2a\\29\\28uid=\\2a");
        assert_eq!(escape_filter("a\\b"), "a\\5cb");
        assert_eq!(escape_filter("a\0b"), "a\\00b");
        assert_eq!(escape_filter("jo\u{e3}o"), "jo\\c3\\a3o");
        assert_eq!(
            escape_filter("CN=Silva\\, Ana (IT),DC=x"),
            "CN=Silva\\5c, Ana \\28IT\\29,DC=x"
        );
    }

    #[test]
    fn dn_escape_rfc4514() {
        assert_eq!(escape_dn("Silva, Ana"), "Silva\\, Ana");
        assert_eq!(escape_dn("#x"), "\\#x");
        assert_eq!(escape_dn(" a "), "\\ a\\ ");
        assert_eq!(
            escape_dn("a+b=c;d<e>\"f\\"),
            "a\\+b\\=c\\;d\\<e\\>\\\"f\\\\"
        );
        assert_eq!(escape_dn("a\0"), "a\\00");
        assert_eq!(escape_dn("a#b"), "a#b");
    }

    #[test]
    fn normalizes_identity() {
        let n = |s| normalize(s, "corp.local", "CORP");
        let ok = Some(("maria".to_string(), "maria@corp.local".to_string()));
        assert_eq!(n("maria"), ok);
        assert_eq!(n(" Maria "), ok);
        assert_eq!(n("MARIA@Corp.Local"), ok);
        assert_eq!(n("corp\\maria"), ok);
        assert_eq!(n("OTHER\\maria"), None);
        assert_eq!(n("maria@other.local"), None);
        for bad in [
            "",
            "a*",
            "a(b",
            "a b",
            "a@b@corp.local",
            "x\\y\\z",
            "a,b",
            "abc.",
        ] {
            assert_eq!(n(bad), None, "{bad}");
        }
        assert_eq!(n(&"a".repeat(21)), None);
        assert_eq!(display("maria", "CORP"), "CORP\\maria");
        let sufs = vec!["corp.com".to_string()];
        let fp = |p| from_principal(p, "CORP.LOCAL", "corp.local", &sufs);
        let sam = Some(LoginName::Sam {
            sam: "maria".into(),
            id: "maria@corp.local".into(),
        });
        assert_eq!(fp("Maria@CORP.LOCAL"), sam);
        assert_eq!(fp("maria@OTHER"), None);
        // enterprise principal: UPN resolved in AD, no fallback
        assert_eq!(
            fp("Ana.Silva\\@Corp.com@CORP.LOCAL"),
            Some(LoginName::Upn {
                upn: "ana.silva@corp.com".into(),
                fallback: None,
            })
        );
        assert_eq!(
            fp("ana\\@corp.local@CORP.LOCAL"),
            Some(LoginName::Upn {
                upn: "ana@corp.local".into(),
                fallback: None,
            })
        );
        for p in [
            "HTTP/x@CORP.LOCAL",
            "\\maria@CORP.LOCAL",
            "maria@corp.local@CORP.LOCAL",
            "ana\\@other.com@CORP.LOCAL",
            "a\\@b\\@corp.com@CORP.LOCAL",
            "\\@corp.com@CORP.LOCAL",
        ] {
            assert_eq!(fp(p), None, "{p}");
        }
    }

    #[test]
    fn upn_login() {
        let sufs = vec!["corp.com".to_string()];
        let pl = |s| parse_login(s, "corp.local", "CORP", &sufs);
        let sam = Some(LoginName::Sam {
            sam: "maria".into(),
            id: "maria@corp.local".into(),
        });
        assert_eq!(pl("Maria"), sam);
        assert_eq!(pl("CORP\\maria"), sam);
        // domain suffix: lookup by UPN, fallback from the local part
        let n = pl("Maria@Corp.Local").unwrap();
        assert_eq!(
            n,
            LoginName::Upn {
                upn: "maria@corp.local".into(),
                fallback: Some(("maria".into(), "maria@corp.local".into())),
            }
        );
        assert_eq!(n.key(), "maria@corp.local");
        // local part longer than a sAMAccountName: UPN without fallback
        let long_upn = format!("{}@corp.local", "a".repeat(30));
        assert_eq!(
            pl(&long_upn),
            Some(LoginName::Upn {
                upn: long_upn.clone(),
                fallback: None,
            })
        );
        // alternative suffix: only via the AD lookup
        assert_eq!(
            pl(" Ana.Silva@CORP.COM "),
            Some(LoginName::Upn {
                upn: "ana.silva@corp.com".into(),
                fallback: None,
            })
        );
        for bad in [
            "ana@other.com",
            "a@b@corp.com",
            "a*@corp.com",
            "a)(x@corp.com",
            "@corp.com",
            ".a@corp.com",
            "OTHER\\maria",
        ] {
            assert_eq!(pl(bad), None, "{bad}");
        }
        assert_eq!(
            upn_filter("ana.silva@corp.com"),
            "(&(objectCategory=person)(objectClass=user)(userPrincipalName=ana.silva@corp.com))"
        );
        assert_eq!(
            upn_filter("a*)(x@y"),
            "(&(objectCategory=person)(objectClass=user)(userPrincipalName=a\\2a\\29\\28x@y))"
        );
        assert_eq!(
            sam_filter("maria"),
            "(&(objectCategory=person)(objectClass=user)(sAMAccountName=maria))"
        );
    }

    #[test]
    fn account_status_reasons() {
        let now = filetime_now();
        assert_eq!(account_status(0x200, 0, 0, 1, now), Ok(()));
        assert_eq!(account_status(0x200, 0, NEVER, 1, now), Ok(()));
        assert_eq!(account_status(0x200, 0, now + 10_000_000, 1, now), Ok(()));
        assert_eq!(account_status(0x202, 0, 0, 1, now), Err("disabled"));
        assert_eq!(account_status(0x200, 0x10, 0, 1, now), Err("locked"));
        assert_eq!(
            account_status(0x200, 0x80_0000, 0, 1, now),
            Err("password_expired")
        );
        assert_eq!(account_status(0x200, 0, now - 1, 1, now), Err("expired"));
        assert_eq!(account_status(0x200, 0, 0, 0, now), Err("password_expired"));
        // 2020-01-01 as FILETIME
        let t2020 = (1_577_836_800 + FILETIME_UNIX_DIFF) * 10_000_000;
        assert!(now > t2020);
    }

    #[test]
    fn bind_codes() {
        let t = |c: &str| {
            bind_fail(&format!(
                "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data {c}, v4563"
            ))
        };
        assert_eq!(t("52e"), BindFail::Invalid);
        assert_eq!(t("775"), BindFail::Denied("locked"));
        assert_eq!(t("533"), BindFail::Denied("disabled"));
        assert_eq!(t("532"), BindFail::Denied("password_expired"));
        assert_eq!(t("773"), BindFail::Denied("password_expired"));
        assert_eq!(t("701"), BindFail::Denied("expired"));
        assert_eq!(bind_fail(""), BindFail::Invalid);
    }

    #[test]
    fn maps_groups_case_insensitively() {
        let cfg = LdapConfig {
            url: "ldaps://dc".into(),
            domain: "corp.local".into(),
            netbios: "CORP".into(),
            base_dn: "DC=corp,DC=local".into(),
            ca_file: None,
            bind_dn: "svc".into(),
            bind_password_env: "X".into(),
            bind_password_file: None,
            group_cache_ttl: 300,
            timeout: 5,
            upn_suffixes: vec![],
            group_map: vec![
                GroupMap {
                    ad_group: "CN=Support,OU=G,DC=corp,DC=local".into(),
                    group: "support".into(),
                    admin: false,
                },
                GroupMap {
                    ad_group: "CN=IT-Admins,OU=G,DC=corp,DC=local".into(),
                    group: "admins".into(),
                    admin: true,
                },
            ],
        };
        let (g, a) = map_groups(&cfg, &["cn=support,ou=g,dc=CORP,dc=local".into()]);
        assert_eq!(g, vec!["support"]);
        assert!(!a);
        let (g, a) = map_groups(
            &cfg,
            &[
                "CN=IT-Admins,OU=G,DC=corp,DC=local".into(),
                "CN=Support,OU=G,DC=corp,DC=local".into(),
            ],
        );
        assert_eq!(g, vec!["admins", "support"]);
        assert!(a);
        assert!(map_groups(&cfg, &["CN=Other,DC=x".into()]).0.is_empty());
        // an empty password and an identity from another domain do not connect
        let ad = Ad::new(LdapConfig {
            ca_file: None,
            ..cfg
        });
        if let Ok(ad) = ad {
            assert!(matches!(
                ad.login_as("maria", "maria@corp.local", ""),
                Err(AdError::BadCredentials)
            ));
            assert_eq!(ad.parse("OTHER\\maria"), None);
            let n = ad.parse("maria").unwrap();
            assert_eq!(
                ad.resolve(&n).unwrap(),
                ("maria".into(), "maria@corp.local".into())
            );
        }
    }
}
