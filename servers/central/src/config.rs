//! Configuracao do servidor central (TOML).

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::net::Networks;

/// Arquivo de configuracao.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Endereco HTTPS (ex.: `0.0.0.0:8443`).
    pub listen: String,
    /// Diretorio de estado: CA, chaves, banco (`store.json`).
    pub state_dir: PathBuf,
    /// URL publica (emissor OIDC), ex.: `https://central.empresa:8443`.
    pub issuer: String,
    /// Nomes e IPs do certificado HTTPS. Vazio: host do `issuer`.
    pub tls_names: Vec<String>,
    /// `aud` dos tickets (o `oidc_client_id` dos servidores).
    pub client_id: String,
    /// Validade do ticket, em segundos.
    pub ticket_ttl: u64,
    /// Validade da sessao de login, em segundos.
    pub session_ttl: u64,
    /// Log de auditoria central (JSON lines). Vazio: `state_dir/audit.log`.
    pub audit_log: Option<PathBuf>,
    /// Falhas de login livres antes do bloqueio progressivo.
    pub lockout_free: u32,
    /// Conexoes HTTP simultaneas.
    pub max_connections: usize,
    /// Usuarios locais do `store.json` podem entrar. Padrao: sim sem
    /// `[ldap]`, nao com `[ldap]` (ligue para ter uma conta de emergencia).
    pub local_users: Option<bool>,
    /// Redes aceitas (CIDR IPv4/IPv6). Vazio: todas.
    pub allowed_networks: Vec<String>,
    /// Active Directory (LDAPS).
    pub ldap: Option<LdapConfig>,
    /// Kerberos (`/api/login/negotiate`).
    pub kerberos: Option<KerberosConfig>,
    /// `allowed_networks` ja interpretado.
    #[serde(skip)]
    pub networks: Networks,
}

/// Mapeia um grupo do AD para um grupo do central.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupMap {
    /// DN do grupo no AD (`CN=Suporte,OU=Grupos,DC=empresa,DC=local`).
    pub ad_group: String,
    /// Grupo do central (o dos grants).
    pub group: String,
    /// Membros sao administradores do central.
    #[serde(default)]
    pub admin: bool,
}

/// Active Directory.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdapConfig {
    /// `ldaps://dc01.empresa.local:636` (so LDAPS).
    pub url: String,
    /// Dominio DNS (`empresa.local`).
    pub domain: String,
    /// Nome NetBIOS (`EMPRESA`), usado em `display`.
    pub netbios: String,
    /// Base de busca (`DC=empresa,DC=local`).
    pub base_dn: String,
    /// CA interna (PEM). Sem ela: raizes do sistema.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Conta de servico so leitura (DN ou UPN).
    pub bind_dn: String,
    /// Variavel de ambiente com a senha da conta de servico.
    pub bind_password_env: String,
    /// Cache de grupos (s). 0: sem cache.
    #[serde(default = "d_cache")]
    pub group_cache_ttl: u64,
    /// Tempo maximo de cada operacao LDAP (s).
    #[serde(default = "d_timeout")]
    pub timeout: u64,
    /// Grupos mapeados.
    #[serde(default)]
    pub group_map: Vec<GroupMap>,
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
    /// Liga o endpoint.
    pub enabled: bool,
    /// Keytab (Linux). No Windows vale a conta do servico.
    pub keytab: Option<PathBuf>,
    /// Realm (`EMPRESA.LOCAL`).
    pub realm: String,
    /// SPN (`HTTP/central.empresa.local`).
    pub spn: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: "0.0.0.0:8443".into(),
            state_dir: PathBuf::from("central-state"),
            issuer: "https://127.0.0.1:8443".into(),
            tls_names: vec![],
            client_id: "openvnc".into(),
            ticket_ttl: 120,
            session_ttl: 900,
            audit_log: None,
            lockout_free: 5,
            max_connections: 256,
            local_users: None,
            allowed_networks: vec![],
            ldap: None,
            kerberos: None,
            networks: Networks::default(),
        }
    }
}

impl Config {
    /// Le e valida. Caminhos relativos sao relativos ao arquivo.
    pub fn load(path: &Path) -> Result<Self> {
        let txt =
            std::fs::read_to_string(path).with_context(|| format!("lendo {}", path.display()))?;
        let mut c: Config = toml::from_str(&txt).context("configuracao invalida")?;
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

    /// Regras basicas.
    pub fn validate(&mut self) -> Result<()> {
        self.issuer = self.issuer.trim().trim_end_matches('/').to_owned();
        if !self.issuer.starts_with("https://") {
            bail!("issuer precisa ser https://");
        }
        if !(10..=3600).contains(&self.ticket_ttl) {
            bail!("ticket_ttl fora de 10..3600 segundos");
        }
        if !(60..=86400).contains(&self.session_ttl) {
            bail!("session_ttl fora de 60..86400 segundos");
        }
        if self.client_id.is_empty() {
            bail!("client_id vazio");
        }
        if self.max_connections == 0 {
            bail!("max_connections precisa ser > 0");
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
                    bail!("[kerberos] exige [ldap] (grupos e status da conta vem do AD)");
                }
                k.realm = k.realm.trim().to_ascii_uppercase();
                if k.realm.is_empty() || !k.spn.starts_with("HTTP/") {
                    bail!("[kerberos] precisa de realm e de spn HTTP/<host>");
                }
            }
        }
        if self.ldap.is_none() && self.local_users == Some(false) {
            bail!("local_users = false sem [ldap]: ninguem conseguiria entrar");
        }
        Ok(())
    }

    /// Usuarios locais habilitados?
    pub fn local_enabled(&self) -> bool {
        self.local_users.unwrap_or(self.ldap.is_none())
    }

    /// Kerberos ligado?
    pub fn kerberos_on(&self) -> bool {
        self.kerberos.as_ref().is_some_and(|k| k.enabled) && self.ldap.is_some()
    }

    /// Caminho do log de auditoria.
    pub fn audit_path(&self) -> PathBuf {
        self.audit_log
            .clone()
            .unwrap_or_else(|| self.state_dir.join("audit.log"))
    }

    /// Caminho do banco.
    pub fn store_path(&self) -> PathBuf {
        self.state_dir.join("store.json")
    }
}

impl LdapConfig {
    /// Regras do `[ldap]`.
    pub fn validate(&mut self) -> Result<()> {
        self.url = self.url.trim().to_owned();
        let lower = self.url.to_ascii_lowercase();
        if !lower.starts_with("ldaps://") {
            bail!("[ldap] url precisa ser ldaps:// (LDAP sem TLS nao e aceito)");
        }
        if lower.len() <= "ldaps://".len() || self.url.contains(char::is_whitespace) {
            bail!("[ldap] url invalida");
        }
        self.domain = self.domain.trim().to_ascii_lowercase();
        if self.domain.is_empty() || !crate::store::valid_name(&self.domain) {
            bail!("[ldap] domain invalido");
        }
        self.netbios = self.netbios.trim().to_ascii_uppercase();
        if self.netbios.is_empty() || self.netbios.len() > 15 {
            bail!("[ldap] netbios invalido");
        }
        if self.base_dn.trim().is_empty() || self.bind_dn.trim().is_empty() {
            bail!("[ldap] base_dn e bind_dn sao obrigatorios");
        }
        if self.bind_password_env.trim().is_empty() {
            bail!("[ldap] bind_password_env e obrigatorio");
        }
        // login faz duas idas ao AD com teto de 4x timeout cada; ate 20 s
        // cabe no limite de 180 s por conexao do central
        if !(1..=20).contains(&self.timeout) {
            bail!("[ldap] timeout fora de 1..20 segundos");
        }
        if self.group_cache_ttl > 3600 {
            bail!("[ldap] group_cache_ttl acima de 3600 segundos");
        }
        if self.group_map.is_empty() {
            bail!("[ldap] precisa de ao menos um [[ldap.group_map]]");
        }
        for g in &mut self.group_map {
            g.ad_group = g.ad_group.trim().to_owned();
            if !g.ad_group.to_ascii_lowercase().starts_with("cn=") {
                bail!("[[ldap.group_map]] ad_group precisa ser um DN (CN=...)");
            }
            if !crate::store::valid_name(&g.group) {
                bail!("[[ldap.group_map]] group invalido: {}", g.group);
            }
        }
        Ok(())
    }

    /// Senha da conta de servico (lida da variavel; nunca logada).
    pub fn bind_password(&self) -> Option<String> {
        std::env::var(&self.bind_password_env)
            .ok()
            .filter(|p| !p.is_empty())
    }
}

/// Host do URL (sem porta nem colchetes).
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
    fn valida_e_deriva_nomes() {
        let mut c = Config {
            issuer: "https://central.empresa:8443/".into(),
            ..Config::default()
        };
        c.validate().unwrap();
        assert_eq!(c.issuer, "https://central.empresa:8443");
        assert_eq!(c.tls_names, vec!["central.empresa"]);
        assert_eq!(issuer_host("https://[::1]:8443"), "::1");
        let mut c = Config {
            issuer: "http://x".into(),
            ..Config::default()
        };
        assert!(c.validate().is_err());
    }

    fn ldap_toml(url: &str) -> String {
        format!(
            "[ldap]\nurl = \"{url}\"\ndomain = \"Empresa.Local\"\nnetbios = \"empresa\"\n\
             base_dn = \"DC=empresa,DC=local\"\nbind_dn = \"CN=svc,DC=empresa,DC=local\"\n\
             bind_password_env = \"OPENVNC_LDAP_PW\"\n\
             [[ldap.group_map]]\nad_group = \"CN=Suporte,OU=G,DC=empresa,DC=local\"\ngroup = \"suporte\"\n"
        )
    }

    #[test]
    fn ldap_so_ldaps_e_padroes() {
        let mut c: Config = toml::from_str(&ldap_toml("ldaps://dc01.empresa.local")).unwrap();
        c.validate().unwrap();
        let l = c.ldap.as_ref().unwrap();
        assert_eq!(l.domain, "empresa.local");
        assert_eq!(l.netbios, "EMPRESA");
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
    fn redes_e_kerberos_validados() {
        let mut c = Config {
            allowed_networks: vec!["10.0.0.0/8".into(), "x".into()],
            ..Config::default()
        };
        assert!(c.validate().is_err());
        let txt = format!(
            "allowed_networks = [\"10.0.0.0/8\"]\n[kerberos]\nenabled = true\nrealm = \"empresa.local\"\nspn = \"HTTP/central.empresa.local\"\n{}",
            ldap_toml("ldaps://dc01")
        );
        let mut c: Config = toml::from_str(&txt).unwrap();
        c.validate().unwrap();
        assert!(c.kerberos_on());
        assert_eq!(c.kerberos.as_ref().unwrap().realm, "EMPRESA.LOCAL");
        let mut c: Config =
            toml::from_str("[kerberos]\nenabled = true\nrealm = \"A\"\nspn = \"HTTP/x\"\n")
                .unwrap();
        assert!(c.validate().is_err());
    }
}
