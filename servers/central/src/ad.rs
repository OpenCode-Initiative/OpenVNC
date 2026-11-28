//! Active Directory por LDAPS: login com bind da conta do usuario,
//! revalidacao com conta de servico so leitura, grupos aninhados
//! (regra 1.2.840.113556.1.4.1941) e status da conta.
//!
//! So `ldaps://` (TLS desde o primeiro byte, sem StartTLS). Senha vazia e
//! recusada antes do bind (bind simples com senha vazia e um bind anonimo
//! que o AD aceita). Nenhuma senha vai para log, auditoria ou erro.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, LdapError, Scope, SearchEntry};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

use crate::config::LdapConfig;
use crate::store::valid_name;

/// Regra de pertinencia transitiva do AD (grupos aninhados).
pub const OID_IN_CHAIN: &str = "1.2.840.113556.1.4.1941";

/// `userAccountControl`: conta desabilitada.
pub const UAC_ACCOUNTDISABLE: u32 = 0x2;
/// `msDS-User-Account-Control-Computed`: conta bloqueada.
pub const UAC_LOCKOUT: u32 = 0x10;
/// `msDS-User-Account-Control-Computed`: senha expirada.
pub const UAC_PASSWORD_EXPIRED: u32 = 0x80_0000;
/// `accountExpires` que significa "nunca".
pub const NEVER: i64 = 0x7FFF_FFFF_FFFF_FFFF;
/// Segundos entre 1601-01-01 (FILETIME) e 1970-01-01.
const FILETIME_UNIX_DIFF: i64 = 11_644_473_600;

/// Escapa um valor para filtro LDAP (RFC 4515). Bytes fora do ASCII
/// imprimivel tambem viram `\xx`.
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

/// Escapa um valor de RDN (RFC 4514).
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

/// `sAMAccountName` aceito (sem caracteres especiais de LDAP ou de DN).
fn valid_sam(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 20
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !s.ends_with('.')
}

/// Normaliza o que o usuario digitou (`maria`, `maria@empresa.local` ou
/// `EMPRESA\maria`) para (`sAMAccountName`, identidade canonica
/// `maria@empresa.local`). Dominio diferente do configurado: `None`.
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

/// Nome de login ja validado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginName {
    /// `sAMAccountName` conhecido (`maria`, `EMPRESA\maria`).
    Sam {
        /// `sAMAccountName` em minusculas.
        sam: String,
        /// Identidade canonica (`maria@empresa.local`).
        id: String,
    },
    /// UPN (`ana.silva@empresa.com`): o `sAMAccountName` real vem do AD.
    Upn {
        /// UPN em minusculas.
        upn: String,
        /// Sem conta de servico: (sam, id) pela parte antes do `@`, so
        /// quando o sufixo e o proprio `domain`.
        fallback: Option<(String, String)>,
    },
}

impl LoginName {
    /// Chave do bloqueio progressivo antes de resolver o `sAMAccountName`.
    pub fn key(&self) -> &str {
        match self {
            LoginName::Sam { id, .. } => id,
            LoginName::Upn { upn, .. } => upn,
        }
    }
}

/// Parte local de um UPN aceita (sem caracteres especiais de LDAP).
fn valid_upn_local(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !s.starts_with('.')
        && !s.ends_with('.')
}

/// UPN `local@sufixo` com sufixo igual ao `domain` ou em `suffixes`.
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

/// Interpreta o que o usuario digitou: `maria` e `EMPRESA\maria` viram
/// `Sam`; `algo@sufixo` (sufixo = `domain` ou um de `upn_suffixes`) vira
/// `Upn`. Outro dominio ou caractere invalido: `None`.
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

/// Principal Kerberos para o nome de login. `maria@EMPRESA.LOCAL` vira
/// `Sam`; principal empresarial (`ana.silva\@empresa.com@EMPRESA.LOCAL`)
/// vira `Upn` sem fallback. Realm diferente ou principal com instancia
/// (`a/b@R`): `None`.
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
    // so o nome simples: `\` ou `@` no nome nao passam pelo `normalize`,
    // que aceitaria `\x` com netbios vazio
    if u.contains(['\\', '@']) {
        return None;
    }
    let (sam, id) = normalize(u, domain, "")?;
    Some(LoginName::Sam { sam, id })
}

/// Filtro de busca por UPN (valor escapado, RFC 4515).
pub fn upn_filter(upn: &str) -> String {
    format!(
        "(&(objectCategory=person)(objectClass=user)(userPrincipalName={}))",
        escape_filter(upn)
    )
}

/// Filtro de busca por `sAMAccountName` (valor escapado, RFC 4515).
pub fn sam_filter(sam: &str) -> String {
    format!(
        "(&(objectCategory=person)(objectClass=user)(sAMAccountName={}))",
        escape_filter(sam)
    )
}

/// `DOMINIO\usuario` para exibir.
pub fn display(sam: &str, netbios: &str) -> String {
    format!("{netbios}\\{sam}")
}

/// Instante atual em FILETIME (100 ns desde 1601).
pub fn filetime_now() -> i64 {
    let s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    (s + FILETIME_UNIX_DIFF) * 10_000_000
}

/// Status da conta. `Err(motivo)` para conta que nao pode entrar.
pub fn account_status(
    uac: u32,
    computed: u32,
    account_expires: i64,
    pwd_last_set: i64,
    now: i64,
) -> Result<(), &'static str> {
    if uac & UAC_ACCOUNTDISABLE != 0 {
        return Err("desabilitada");
    }
    if computed & UAC_LOCKOUT != 0 {
        return Err("bloqueada");
    }
    if account_expires != 0 && account_expires != NEVER && account_expires <= now {
        return Err("expirada");
    }
    if computed & UAC_PASSWORD_EXPIRED != 0 {
        return Err("senha_expirada");
    }
    if pwd_last_set == 0 {
        // "o usuario deve trocar a senha no proximo logon"
        return Err("senha_expirada");
    }
    Ok(())
}

/// Resultado de um bind recusado (rc 49) pelo codigo `data xxx` do AD.
#[derive(Debug, PartialEq, Eq)]
pub enum BindFail {
    /// Usuario ou senha errados.
    Invalid,
    /// Credencial certa, conta sem permissao de entrar (motivo).
    Denied(&'static str),
}

/// Interpreta o texto de diagnostico do AD (`... data 52e, v4563`).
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
        "532" | "773" => BindFail::Denied("senha_expirada"),
        "533" => BindFail::Denied("desabilitada"),
        "701" => BindFail::Denied("expirada"),
        "775" => BindFail::Denied("bloqueada"),
        "530" | "531" => BindFail::Denied("restrita"),
        _ => BindFail::Invalid,
    }
}

/// Erro do AD.
#[derive(Debug)]
pub enum AdError {
    /// Usuario ou senha invalidos (conta para o bloqueio progressivo).
    BadCredentials,
    /// Conta recusada (motivo para a auditoria).
    Denied(&'static str),
    /// AD fora do ar ou erro de rede/TLS (detalhe so para o log).
    Unavailable(String),
}

impl AdError {
    /// Motivo para a auditoria.
    pub fn reason(&self) -> &'static str {
        match self {
            AdError::BadCredentials => "credencial_invalida",
            AdError::Denied(m) => m,
            AdError::Unavailable(_) => "ad_indisponivel",
        }
    }
}

/// Usuario do AD autenticado ou revalidado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdUser {
    /// Identidade canonica (`maria@empresa.local`).
    pub id: String,
    /// `EMPRESA\maria`.
    pub display: String,
    /// Grupos do central (do `group_map`).
    pub groups: Vec<String>,
    /// Algum grupo mapeado da administrador.
    pub admin: bool,
}

/// Grupos do central para os DNs de grupos do AD (sem diferenca de caixa).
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

/// Cliente do AD.
pub struct Ad {
    cfg: LdapConfig,
    tls: Arc<rustls::ClientConfig>,
    rt: tokio::runtime::Runtime,
    cache: Mutex<HashMap<String, (Instant, AdUser)>>,
}

impl Ad {
    /// Monta o cliente (le a CA; nao conecta).
    pub fn new(cfg: LdapConfig) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        match &cfg.ca_file {
            Some(f) => {
                for c in CertificateDer::pem_file_iter(f)
                    .with_context(|| format!("[ldap] ca_file {}", f.display()))?
                {
                    roots
                        .add(c.context("[ldap] ca_file com PEM invalido")?)
                        .context("[ldap] certificado da CA invalido")?;
                }
            }
            None => {
                for c in rustls_native_certs::load_native_certs().certs {
                    let _ = roots.add(c);
                }
            }
        }
        if roots.is_empty() {
            bail!("[ldap] nenhuma CA confiavel para o LDAPS");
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

    /// Configuracao.
    pub fn cfg(&self) -> &LdapConfig {
        &self.cfg
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout)
    }

    /// Roda `f` no runtime do LDAP com teto de tempo total.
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
                .unwrap_or_else(|_| Err(AdError::Unavailable("tempo esgotado".into())))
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
            return Err(AdError::Unavailable(format!(
                "variavel {} da conta de servico vazia",
                self.cfg.bind_password_env
            )));
        };
        let mut l = self.connect().await?;
        let r = l
            .with_timeout(self.timeout())
            .simple_bind(&self.cfg.bind_dn, &pw)
            .await
            .map_err(unavailable)?;
        if r.rc != 0 {
            return Err(AdError::Unavailable(format!(
                "bind da conta de servico recusado (rc {})",
                r.rc
            )));
        }
        Ok(l)
    }

    /// Busca de usuarios na base (so entradas com DN; sem referrals).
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

    /// `sAMAccountName` da conta com esse UPN: `Ok(None)` se nao existe.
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
                    return Err(AdError::Denied("sam_invalido"));
                }
                Ok(Some(sam.to_ascii_lowercase()))
            }
            _ => Err(AdError::Denied("upn_ambiguo")),
        }
    }

    /// Le status e grupos com a conta de servico.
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
            return Err(AdError::Denied("nao_encontrada"));
        }
        let dn = found[0].dn.clone();
        // atributo construido: so vem em busca de escopo base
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
            return Err(AdError::Denied("nao_encontrada"));
        };
        if let Err(m) = account_status(
            num(&e, "userAccountControl") as u32,
            num(&e, "msDS-User-Account-Control-Computed") as u32,
            num(&e, "accountExpires"),
            // sem o atributo: trata como senha definida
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
            return Err(AdError::Denied("sem_grupo"));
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

    /// Nome de login a partir do que o usuario digitou.
    pub fn parse(&self, input: &str) -> Option<LoginName> {
        parse_login(
            input,
            &self.cfg.domain,
            &self.cfg.netbios,
            &self.cfg.upn_suffixes,
        )
    }

    /// (`sAMAccountName`, identidade canonica). UPN e resolvido pela conta
    /// de servico (`userPrincipalName`); sem a senha da conta de servico,
    /// usa a parte antes do `@` quando o sufixo e o `domain`.
    pub fn resolve(&self, name: &LoginName) -> Result<(String, String), AdError> {
        let (upn, fallback) = match name {
            LoginName::Sam { sam, id } => return Ok((sam.clone(), id.clone())),
            LoginName::Upn { upn, fallback } => (upn, fallback),
        };
        if self.cfg.bind_password().is_none() {
            return fallback.clone().ok_or_else(|| {
                AdError::Unavailable("UPN sem conta de servico para resolver".into())
            });
        }
        match self.run(self.sam_of_upn(upn))? {
            Some(sam) => {
                let id = format!("{sam}@{}", self.cfg.domain);
                if !valid_name(&id) {
                    return Err(AdError::Denied("sam_invalido"));
                }
                Ok((sam, id))
            }
            None => Err(AdError::Denied("nao_encontrada")),
        }
    }

    /// A conta existe no AD? (para `user_precedence`; conta de servico).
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

    /// Login com usuario e senha: bind da propria conta e depois status e
    /// grupos pela conta de servico (sempre consulta o AD, sem cache).
    pub fn login_as(&self, sam: &str, id: &str, password: &str) -> Result<AdUser, AdError> {
        // senha vazia vira bind anonimo no AD: recusa antes de conectar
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
                rc => Err(AdError::Unavailable(format!("bind recusado (rc {rc})"))),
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

    /// Revalida uma identidade canonica (usa o cache de `group_cache_ttl`).
    pub fn revalidate(&self, id: &str) -> Result<AdUser, AdError> {
        let Some((sam, id)) = normalize(id, &self.cfg.domain, &self.cfg.netbios) else {
            return Err(AdError::Denied("nao_encontrada"));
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

    /// Usuario ja autenticado por Kerberos: status e grupos frescos.
    pub fn after_kerberos(&self, sam: &str, id: &str) -> Result<AdUser, AdError> {
        self.fresh(sam, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GroupMap;

    #[test]
    fn escape_de_filtro_rfc4515() {
        assert_eq!(escape_filter("maria"), "maria");
        assert_eq!(escape_filter("*)(uid=*"), "\\2a\\29\\28uid=\\2a");
        assert_eq!(escape_filter("a\\b"), "a\\5cb");
        assert_eq!(escape_filter("a\0b"), "a\\00b");
        assert_eq!(escape_filter("jo\u{e3}o"), "jo\\c3\\a3o");
        assert_eq!(
            escape_filter("CN=Silva\\, Ana (TI),DC=x"),
            "CN=Silva\\5c, Ana \\28TI\\29,DC=x"
        );
    }

    #[test]
    fn escape_de_dn_rfc4514() {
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
    fn normaliza_identidade() {
        let n = |s| normalize(s, "empresa.local", "EMPRESA");
        let ok = Some(("maria".to_string(), "maria@empresa.local".to_string()));
        assert_eq!(n("maria"), ok);
        assert_eq!(n(" Maria "), ok);
        assert_eq!(n("MARIA@Empresa.Local"), ok);
        assert_eq!(n("empresa\\maria"), ok);
        assert_eq!(n("OUTRO\\maria"), None);
        assert_eq!(n("maria@outro.local"), None);
        for bad in [
            "",
            "a*",
            "a(b",
            "a b",
            "a@b@empresa.local",
            "x\\y\\z",
            "a,b",
            "abc.",
        ] {
            assert_eq!(n(bad), None, "{bad}");
        }
        assert_eq!(n(&"a".repeat(21)), None);
        assert_eq!(display("maria", "EMPRESA"), "EMPRESA\\maria");
        let sufs = vec!["empresa.com".to_string()];
        let fp = |p| from_principal(p, "EMPRESA.LOCAL", "empresa.local", &sufs);
        let sam = Some(LoginName::Sam {
            sam: "maria".into(),
            id: "maria@empresa.local".into(),
        });
        assert_eq!(fp("Maria@EMPRESA.LOCAL"), sam);
        assert_eq!(fp("maria@OUTRO"), None);
        // principal empresarial: UPN resolvido no AD, sem fallback
        assert_eq!(
            fp("Ana.Silva\\@Empresa.com@EMPRESA.LOCAL"),
            Some(LoginName::Upn {
                upn: "ana.silva@empresa.com".into(),
                fallback: None,
            })
        );
        assert_eq!(
            fp("ana\\@empresa.local@EMPRESA.LOCAL"),
            Some(LoginName::Upn {
                upn: "ana@empresa.local".into(),
                fallback: None,
            })
        );
        for p in [
            "HTTP/x@EMPRESA.LOCAL",
            "\\maria@EMPRESA.LOCAL",
            "maria@empresa.local@EMPRESA.LOCAL",
            "ana\\@outro.com@EMPRESA.LOCAL",
            "a\\@b\\@empresa.com@EMPRESA.LOCAL",
            "\\@empresa.com@EMPRESA.LOCAL",
        ] {
            assert_eq!(fp(p), None, "{p}");
        }
    }

    #[test]
    fn login_por_upn() {
        let sufs = vec!["empresa.com".to_string()];
        let pl = |s| parse_login(s, "empresa.local", "EMPRESA", &sufs);
        let sam = Some(LoginName::Sam {
            sam: "maria".into(),
            id: "maria@empresa.local".into(),
        });
        assert_eq!(pl("Maria"), sam);
        assert_eq!(pl("EMPRESA\\maria"), sam);
        // sufixo do dominio: busca pelo UPN, fallback pela parte local
        let n = pl("Maria@Empresa.Local").unwrap();
        assert_eq!(
            n,
            LoginName::Upn {
                upn: "maria@empresa.local".into(),
                fallback: Some(("maria".into(), "maria@empresa.local".into())),
            }
        );
        assert_eq!(n.key(), "maria@empresa.local");
        // parte local maior que um sAMAccountName: UPN sem fallback
        let longo = format!("{}@empresa.local", "a".repeat(30));
        assert_eq!(
            pl(&longo),
            Some(LoginName::Upn {
                upn: longo.clone(),
                fallback: None,
            })
        );
        // sufixo alternativo: so pela busca no AD
        assert_eq!(
            pl(" Ana.Silva@EMPRESA.COM "),
            Some(LoginName::Upn {
                upn: "ana.silva@empresa.com".into(),
                fallback: None,
            })
        );
        for bad in [
            "ana@outro.com",
            "a@b@empresa.com",
            "a*@empresa.com",
            "a)(x@empresa.com",
            "@empresa.com",
            ".a@empresa.com",
            "OUTRO\\maria",
        ] {
            assert_eq!(pl(bad), None, "{bad}");
        }
        assert_eq!(
            upn_filter("ana.silva@empresa.com"),
            "(&(objectCategory=person)(objectClass=user)(userPrincipalName=ana.silva@empresa.com))"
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
    fn status_da_conta() {
        let now = filetime_now();
        assert_eq!(account_status(0x200, 0, 0, 1, now), Ok(()));
        assert_eq!(account_status(0x200, 0, NEVER, 1, now), Ok(()));
        assert_eq!(account_status(0x200, 0, now + 10_000_000, 1, now), Ok(()));
        assert_eq!(account_status(0x202, 0, 0, 1, now), Err("desabilitada"));
        assert_eq!(account_status(0x200, 0x10, 0, 1, now), Err("bloqueada"));
        assert_eq!(
            account_status(0x200, 0x80_0000, 0, 1, now),
            Err("senha_expirada")
        );
        assert_eq!(account_status(0x200, 0, now - 1, 1, now), Err("expirada"));
        assert_eq!(account_status(0x200, 0, 0, 0, now), Err("senha_expirada"));
        // 2020-01-01 em FILETIME
        let t2020 = (1_577_836_800 + FILETIME_UNIX_DIFF) * 10_000_000;
        assert!(now > t2020);
    }

    #[test]
    fn codigos_do_bind() {
        let t = |c: &str| {
            bind_fail(&format!(
                "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data {c}, v4563"
            ))
        };
        assert_eq!(t("52e"), BindFail::Invalid);
        assert_eq!(t("775"), BindFail::Denied("bloqueada"));
        assert_eq!(t("533"), BindFail::Denied("desabilitada"));
        assert_eq!(t("532"), BindFail::Denied("senha_expirada"));
        assert_eq!(t("773"), BindFail::Denied("senha_expirada"));
        assert_eq!(t("701"), BindFail::Denied("expirada"));
        assert_eq!(bind_fail(""), BindFail::Invalid);
    }

    #[test]
    fn mapeia_grupos_sem_caixa() {
        let cfg = LdapConfig {
            url: "ldaps://dc".into(),
            domain: "empresa.local".into(),
            netbios: "EMPRESA".into(),
            base_dn: "DC=empresa,DC=local".into(),
            ca_file: None,
            bind_dn: "svc".into(),
            bind_password_env: "X".into(),
            group_cache_ttl: 300,
            timeout: 5,
            upn_suffixes: vec![],
            group_map: vec![
                GroupMap {
                    ad_group: "CN=Suporte,OU=G,DC=empresa,DC=local".into(),
                    group: "suporte".into(),
                    admin: false,
                },
                GroupMap {
                    ad_group: "CN=TI-Admins,OU=G,DC=empresa,DC=local".into(),
                    group: "admins".into(),
                    admin: true,
                },
            ],
        };
        let (g, a) = map_groups(&cfg, &["cn=suporte,ou=g,dc=EMPRESA,dc=local".into()]);
        assert_eq!(g, vec!["suporte"]);
        assert!(!a);
        let (g, a) = map_groups(
            &cfg,
            &[
                "CN=TI-Admins,OU=G,DC=empresa,DC=local".into(),
                "CN=Suporte,OU=G,DC=empresa,DC=local".into(),
            ],
        );
        assert_eq!(g, vec!["admins", "suporte"]);
        assert!(a);
        assert!(map_groups(&cfg, &["CN=Outro,DC=x".into()]).0.is_empty());
        // senha vazia e identidade de outro dominio nao conectam
        let ad = Ad::new(LdapConfig {
            ca_file: None,
            ..cfg
        });
        if let Ok(ad) = ad {
            assert!(matches!(
                ad.login_as("maria", "maria@empresa.local", ""),
                Err(AdError::BadCredentials)
            ));
            assert_eq!(ad.parse("OUTRO\\maria"), None);
            let n = ad.parse("maria").unwrap();
            assert_eq!(
                ad.resolve(&n).unwrap(),
                ("maria".into(), "maria@empresa.local".into())
            );
        }
    }
}
