//! Rotas HTTP do servidor central: descoberta OIDC, JWKS, login, catalogo,
//! tickets, fluxo de codigo de dispositivo e auditoria.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use openvnc_security::audit::AuditLog;
use openvnc_security::oidc::SCOPE_MACHINE;
use openvnc_security::passhash;

use crate::ad::{self, Ad, AdError, LoginName};
use crate::config::{Config, UserPrecedence};
use crate::http::{html_escape, Request, Response};
use crate::negotiate::{self, NegError};
use crate::store::{valid_name, Store};
use crate::token::{random_token, Signer, TicketReq};

/// Resultado da consulta ao AD quando o nome existe nos dois lados.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    NotAsked,
    Exists,
    Missing,
    Unavailable,
}

/// Para onde vai um login por senha.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Local,
    Ad,
    Deny,
    Unavailable,
    /// precisa consultar o AD antes de decidir
    NeedProbe,
}

impl Route {
    fn as_str(self) -> &'static str {
        match self {
            Route::Local => "local",
            Route::Ad => "ad",
            Route::Deny => "negado",
            Route::Unavailable => "ad_indisponivel",
            Route::NeedProbe => "consultar_ad",
        }
    }
}

/// Decide entre usuario local e AD (`user_precedence`), sem efeitos.
/// `ad_name`: o nome tem forma de conta do AD. Na duvida (AD fora do ar),
/// fecha: nunca cai para o local quando a conta pode existir no AD.
fn route(
    prec: UserPrecedence,
    ad_on: bool,
    local_exists: bool,
    ad_name: bool,
    probe: Probe,
) -> Route {
    if !ad_on {
        return Route::Local;
    }
    if !local_exists {
        return Route::Ad;
    }
    if !ad_name || prec == UserPrecedence::Local {
        return Route::Local;
    }
    match probe {
        Probe::NotAsked => Route::NeedProbe,
        Probe::Exists if prec == UserPrecedence::Deny => Route::Deny,
        Probe::Exists => Route::Ad,
        Probe::Missing => Route::Local,
        Probe::Unavailable => Route::Unavailable,
    }
}

/// Validade do codigo de dispositivo.
const DEVICE_TTL: Duration = Duration::from_secs(600);
/// Intervalo de consulta anunciado.
const DEVICE_INTERVAL: u64 = 2;
/// Maximo de codigos pendentes.
const MAX_DEVICES: usize = 1024;
/// Maximo de sessoes.
const MAX_SESSIONS: usize = 10_000;
/// Tamanho maximo de um evento remoto.
const MAX_EVENT: usize = 8 * 1024;
/// Maximo de conexoes salvas por usuario.
const MAX_CATALOG: usize = 500;
/// Tamanho maximo de um campo de texto de uma conexao salva.
const MAX_FIELD: usize = 512;
/// Campos aceitos numa conexao salva (senha nunca e guardada no central).
const CATALOG_FIELDS: [&str; 9] = [
    "name",
    "host",
    "port",
    "user",
    "security",
    "tls",
    "files_port",
    "fast",
    "shared",
];

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn key_of(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

/// Teto do bloqueio por usuario+IP e por IP (segundos).
const LOCK_MAX: u64 = 900;
/// Teto do bloqueio global por usuario (segundos): curto, para que um
/// atacante nao consiga travar a conta de outra pessoa por muito tempo.
const LOCK_USER_MAX: u64 = 60;

/// Bloqueio progressivo por chave (usuario+IP, IP ou usuario).
pub struct Lockout {
    free: u32,
    max: u64,
    map: HashMap<String, (u32, Option<Instant>)>,
}

impl Lockout {
    /// `free` falhas sem bloqueio, teto padrao de 15 min.
    pub fn new(free: u32) -> Self {
        Self::with_max(free, LOCK_MAX)
    }

    /// `free` falhas sem bloqueio, bloqueio de no maximo `max` segundos.
    pub fn with_max(free: u32, max: u64) -> Self {
        Self {
            free,
            max: max.max(1),
            map: HashMap::new(),
        }
    }

    /// Segundos restantes de bloqueio.
    pub fn blocked(&self, k: &str) -> Option<u64> {
        let (_, until) = self.map.get(k)?;
        let left = until.as_ref()?.checked_duration_since(Instant::now())?;
        Some(left.as_secs().max(1))
    }

    /// Registra falha.
    pub fn fail(&mut self, k: &str) {
        if self.map.len() > 50_000 {
            let now = Instant::now();
            self.map.retain(|_, (_, u)| u.is_some_and(|u| u > now));
        }
        let e = self.map.entry(k.to_owned()).or_insert((0, None));
        e.0 += 1;
        if e.0 > self.free {
            let n = (e.0 - self.free - 1).min(10);
            let secs = (30u64 << n).min(self.max);
            e.1 = Some(Instant::now() + Duration::from_secs(secs));
        }
    }

    /// Sucesso zera.
    pub fn ok(&mut self, k: &str) {
        self.map.remove(k);
    }
}

/// Os tres bloqueios do login.
struct Locks {
    /// Usuario+IP: o par que esta errando a senha.
    pair: Lockout,
    /// So IP, mais forte: pega quem testa varios usuarios do mesmo IP.
    ip: Lockout,
    /// So usuario, global e curto: freia ataque distribuido sem deixar
    /// qualquer um travar a conta alheia por muito tempo.
    user: Lockout,
}

impl Locks {
    fn new(free: u32) -> Self {
        let free = free.max(1);
        Self {
            pair: Lockout::new(free),
            ip: Lockout::new(free.saturating_mul(3)),
            user: Lockout::with_max(free.saturating_mul(4), LOCK_USER_MAX),
        }
    }
}

struct Sess {
    user: String,
    /// `local`, `ldap` ou `kerberos`.
    via: &'static str,
    exp: Instant,
}

struct Device {
    user_code: String,
    machine: String,
    client_id: String,
    exp: Instant,
    approved: Option<(String, &'static str)>,
    denied: bool,
    last_poll: Option<Instant>,
}

struct Loaded {
    store: Store,
    mtime: Option<SystemTime>,
}

/// Estado compartilhado do servidor.
pub struct App {
    /// Configuracao.
    pub cfg: Config,
    store_path: PathBuf,
    loaded: Mutex<Loaded>,
    signer: Signer,
    /// CA em PEM.
    pub ca_pem: String,
    /// Auditoria central.
    pub audit: Arc<AuditLog>,
    sessions: Mutex<HashMap<[u8; 32], Sess>>,
    devices: Mutex<HashMap<[u8; 32], Device>>,
    lockout: Mutex<Locks>,
    dummy_hash: String,
    ad: Option<Ad>,
    kerberos: Option<negotiate::Acceptor>,
}

/// Identidade autenticada e revalidada.
struct Who {
    /// `alice` (local) ou `maria@empresa.local` (AD).
    user: String,
    /// `alice` ou `EMPRESA\maria`.
    display: String,
    /// Grupos do central.
    groups: Vec<String>,
    admin: bool,
    /// `local`, `ldap` ou `kerberos`.
    via: &'static str,
}

impl Who {
    fn from_ad(u: ad::AdUser, via: &'static str) -> Self {
        Self {
            user: u.id,
            display: u.display,
            groups: u.groups,
            admin: u.admin,
            via,
        }
    }
}

enum Auth {
    Ok(Who),
    Fail(Response),
}

/// Nome digitado no login: `alice`, `maria@empresa.local` ou `EMPRESA\maria`.
fn login_name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(|c| c.is_control() || c.is_whitespace())
}

impl App {
    /// Monta o estado.
    pub fn new(
        cfg: Config,
        signing_pkcs8: &[u8],
        ca_pem: String,
        audit: Arc<AuditLog>,
    ) -> anyhow::Result<Self> {
        let store_path = cfg.store_path();
        let store = Store::load(&store_path)?;
        let mtime = std::fs::metadata(&store_path)
            .and_then(|m| m.modified())
            .ok();
        let ad = match &cfg.ldap {
            Some(l) => Some(Ad::new(l.clone())?),
            None => None,
        };
        let kerberos = match (&cfg.kerberos, cfg.kerberos_on()) {
            (Some(k), true) => Some(negotiate::Acceptor::new(k)?),
            _ => None,
        };
        Ok(Self {
            ad,
            kerberos,
            lockout: Mutex::new(Locks::new(cfg.lockout_free)),
            cfg,
            store_path,
            loaded: Mutex::new(Loaded { store, mtime }),
            signer: Signer::new(signing_pkcs8)?,
            ca_pem,
            audit,
            sessions: Mutex::new(HashMap::new()),
            devices: Mutex::new(HashMap::new()),
            dummy_hash: passhash::hash(&random_token(16)).map_err(anyhow::Error::msg)?,
        })
    }

    /// Copia do banco, relida se o arquivo mudou.
    pub fn store(&self) -> Store {
        let mut g = self.loaded.lock().unwrap();
        let mt = std::fs::metadata(&self.store_path)
            .and_then(|m| m.modified())
            .ok();
        if mt != g.mtime {
            match Store::load(&self.store_path) {
                Ok(s) => {
                    g.store = s;
                    g.mtime = mt;
                    tracing::info!("banco recarregado");
                }
                Err(e) => tracing::warn!("banco invalido, mantendo o anterior: {e:#}"),
            }
        }
        g.store.clone()
    }

    fn rec(&self, event: &str, fields: &[(&str, &str)]) {
        self.audit.record(event, fields);
    }

    /// Evento de login. Nunca recebe a senha.
    #[allow(clippy::too_many_arguments)]
    fn audit_login(
        &self,
        user: &str,
        display: &str,
        ip: IpAddr,
        via: &str,
        flow: &str,
        result: &str,
        reason: &str,
    ) {
        self.rec(
            "central_login",
            &[
                ("user", user),
                ("display", display),
                ("ip", &ip.to_string()),
                ("via", via),
                ("flow", flow),
                ("result", result),
                ("reason", reason),
            ],
        );
    }

    /// Segundos de bloqueio para usuario+IP, IP ou usuario.
    fn blocked(&self, user: &str, ip: IpAddr) -> Option<u64> {
        let ip_s = ip.to_string();
        let l = self.lockout.lock().unwrap();
        l.pair
            .blocked(&format!("{user}|{ip_s}"))
            .or_else(|| l.ip.blocked(&ip_s))
            .or_else(|| l.user.blocked(user))
    }

    /// Conta sucesso ou falha nos bloqueios.
    fn mark(&self, user: &str, ip: IpAddr, ok: bool) {
        let ip_s = ip.to_string();
        let kp = format!("{user}|{ip_s}");
        let mut l = self.lockout.lock().unwrap();
        if ok {
            // o bloqueio so por IP nao zera: senao um login valido do
            // atacante liberaria a varredura de outros usuarios
            l.pair.ok(&kp);
            l.user.ok(user);
        } else {
            l.pair.fail(&kp);
            l.ip.fail(&ip_s);
            l.user.fail(user);
        }
    }

    fn too_many(s: u64) -> Response {
        Response::error(429, &format!("muitas tentativas, aguarde {s} s"))
    }

    /// Confere usuario local e senha com bloqueio progressivo (Argon2).
    fn check_password(
        &self,
        user: &str,
        password: &str,
        ip: IpAddr,
        flow: &str,
    ) -> Result<(), Response> {
        if let Some(s) = self.blocked(user, ip) {
            self.audit_login(user, user, ip, "local", flow, "bloqueado", "bloqueada");
            return Err(Self::too_many(s));
        }
        let st = self.store();
        let u = st.users.get(user).filter(|_| self.cfg.local_enabled());
        // usuario inexistente tambem paga o Argon2 (nao revela existencia)
        let hash = u.map(|u| u.hash.as_str()).unwrap_or(&self.dummy_hash);
        let good = passhash::verify(password.as_bytes(), hash) && u.is_some_and(|u| !u.disabled);
        self.mark(user, ip, good);
        if good {
            self.audit_login(user, user, ip, "local", flow, "ok", "");
            Ok(())
        } else {
            let why = if u.is_some_and(|u| u.disabled) {
                "desabilitada"
            } else {
                "credencial_invalida"
            };
            self.audit_login(user, user, ip, "local", flow, "falha", why);
            Err(Response::error(401, "usuario ou senha invalidos"))
        }
    }

    /// Decisao de `user_precedence` (auditoria e log; nunca a senha).
    fn precedence_event(
        &self,
        user: &str,
        ip: IpAddr,
        flow: &str,
        prec: UserPrecedence,
        r: Route,
        why: &str,
    ) {
        let decision = r.as_str();
        tracing::info!(
            "precedencia {} para {user}: {decision} ({why})",
            prec.as_str()
        );
        self.rec(
            "central_user_precedence",
            &[
                ("user", user),
                ("ip", &ip.to_string()),
                ("flow", flow),
                ("precedence", prec.as_str()),
                ("decision", decision),
                ("reason", why),
            ],
        );
    }

    /// Login por senha: usuario local ou AD conforme `user_precedence`.
    fn authenticate(&self, input: &str, pw: &str, ip: IpAddr, flow: &str) -> Result<Who, Response> {
        let local =
            self.cfg.local_enabled() && valid_name(input) && self.store().users.contains_key(input);
        let ad = self.ad.as_ref();
        let name = ad.and_then(|a| a.parse(input));
        let prec = self.cfg.user_precedence;
        let mut r = route(prec, ad.is_some(), local, name.is_some(), Probe::NotAsked);
        if r == Route::NeedProbe {
            // nome nos dois lados: consulta o AD antes de escolher
            if let Some(s) = self.blocked(input, ip) {
                self.audit_login(input, input, ip, "local", flow, "bloqueado", "bloqueada");
                return Err(Self::too_many(s));
            }
            let probe = match (ad, &name) {
                (Some(a), Some(n)) => match a.exists(n) {
                    Ok(true) | Err(AdError::Denied(_)) => Probe::Exists,
                    Ok(false) => Probe::Missing,
                    Err(AdError::Unavailable(e)) => {
                        tracing::warn!("AD indisponivel ao conferir {input}: {e}");
                        Probe::Unavailable
                    }
                    Err(AdError::BadCredentials) => Probe::Unavailable,
                },
                _ => Probe::Unavailable,
            };
            r = route(prec, true, true, true, probe);
            let why = match r {
                Route::Local => "ausente_no_ad",
                Route::Ad => "existe_no_ad",
                Route::Deny => "colisao",
                Route::Unavailable | Route::NeedProbe => "ad_indisponivel",
            };
            self.precedence_event(input, ip, flow, prec, r, why);
        } else if local && name.is_some() {
            self.precedence_event(input, ip, flow, prec, r, "local_explicito");
        }
        let ad = match (r, ad) {
            (Route::Local, _) | (Route::Ad, None) => {
                self.check_password(input, pw, ip, flow)?;
                return self.resolve(input, "local");
            }
            (Route::Deny, _) => {
                // conta para o bloqueio (cada tentativa consulta o AD)
                self.mark(input, ip, false);
                self.audit_login(input, input, ip, "local", flow, "falha", "colisao");
                return Err(Response::error(401, "usuario ou senha invalidos"));
            }
            (Route::Unavailable | Route::NeedProbe, _) => {
                self.audit_login(input, input, ip, "local", flow, "falha", "ad_indisponivel");
                return Err(Response::error(
                    503,
                    "diretorio indisponivel, tente de novo",
                ));
            }
            (Route::Ad, Some(ad)) => ad,
        };
        let c = ad.cfg();
        let Some(name) = name else {
            self.mark(input, ip, false);
            self.audit_login(
                input,
                input,
                ip,
                "ldap",
                flow,
                "falha",
                "credencial_invalida",
            );
            return Err(Response::error(401, "usuario ou senha invalidos"));
        };
        let key = name.key().to_owned();
        if let Some(s) = self.blocked(&key, ip) {
            self.audit_login(&key, &key, ip, "ldap", flow, "bloqueado", "bloqueada");
            return Err(Self::too_many(s));
        }
        // UPN: sAMAccountName real pela conta de servico
        let (sam, id) = match ad.resolve(&name) {
            Ok(v) => v,
            Err(AdError::Unavailable(e)) => {
                tracing::warn!("AD indisponivel ao resolver {key}: {e}");
                self.audit_login(&key, &key, ip, "ldap", flow, "falha", "ad_indisponivel");
                return Err(Response::error(
                    503,
                    "diretorio indisponivel, tente de novo",
                ));
            }
            Err(e) => {
                self.mark(&key, ip, false);
                self.audit_login(&key, &key, ip, "ldap", flow, "falha", e.reason());
                return Err(Response::error(401, "usuario ou senha invalidos"));
            }
        };
        let disp = ad::display(&sam, &c.netbios);
        if id != key {
            if let Some(s) = self.blocked(&id, ip) {
                self.audit_login(&id, &disp, ip, "ldap", flow, "bloqueado", "bloqueada");
                return Err(Self::too_many(s));
            }
        }
        match ad.login_as(&sam, &id, pw) {
            Ok(u) => {
                self.mark(&id, ip, true);
                self.audit_login(&u.id, &u.display, ip, "ldap", flow, "ok", "");
                Ok(Who::from_ad(u, "ldap"))
            }
            Err(AdError::Unavailable(e)) => {
                tracing::warn!("AD indisponivel no login de {id}: {e}");
                self.audit_login(&id, &disp, ip, "ldap", flow, "falha", "ad_indisponivel");
                Err(Response::error(
                    503,
                    "diretorio indisponivel, tente de novo",
                ))
            }
            Err(e) => {
                self.mark(&id, ip, false);
                self.audit_login(&id, &disp, ip, "ldap", flow, "falha", e.reason());
                Err(Response::error(401, "usuario ou senha invalidos"))
            }
        }
    }

    /// Revalida uma identidade ja autenticada (sessao ou ticket).
    fn resolve(&self, user: &str, via: &'static str) -> Result<Who, Response> {
        if via == "local" {
            let st = self.store();
            return match st.users.get(user) {
                Some(u) if !u.disabled && self.cfg.local_enabled() => Ok(Who {
                    user: user.to_owned(),
                    display: user.to_owned(),
                    groups: st.groups_of(user),
                    admin: u.admin,
                    via,
                }),
                _ => Err(Response::error(401, "usuario desativado")),
            };
        }
        let Some(ad) = &self.ad else {
            return Err(Response::error(401, "sessao invalida"));
        };
        match ad.revalidate(user) {
            Ok(u) => Ok(Who::from_ad(u, via)),
            Err(e) => {
                if let AdError::Unavailable(d) = &e {
                    tracing::warn!("AD indisponivel ao revalidar {user}: {d}");
                }
                self.rec(
                    "central_revalidate",
                    &[
                        ("user", user),
                        ("via", via),
                        ("result", "negado"),
                        ("reason", e.reason()),
                    ],
                );
                Err(match e {
                    AdError::Unavailable(_) => {
                        Response::error(503, "diretorio indisponivel, tente de novo")
                    }
                    _ => Response::error(401, "usuario desativado"),
                })
            }
        }
    }

    fn effective(&self, who: &Who, machine: &str) -> Option<crate::store::Effective> {
        let st = self.store();
        if who.via == "local" {
            st.effective(&who.user, machine)
        } else {
            st.effective_for(&who.user, &who.groups, machine)
        }
    }

    fn session_user(&self, r: &Request) -> Auth {
        let Some(tok) = r
            .header("authorization")
            .and_then(|h| h.strip_prefix("Bearer "))
        else {
            return Auth::Fail(Response::error(401, "sessao ausente"));
        };
        let mut s = self.sessions.lock().unwrap();
        let now = Instant::now();
        s.retain(|_, v| v.exp > now);
        let Some(sess) = s.get(&key_of(tok.trim())) else {
            return Auth::Fail(Response::error(401, "sessao invalida ou expirada"));
        };
        let (user, via) = (sess.user.clone(), sess.via);
        drop(s);
        // usuario removido, desativado ou fora dos grupos perde a sessao
        match self.resolve(&user, via) {
            Ok(w) => Auth::Ok(w),
            Err(e) => Auth::Fail(e),
        }
    }

    /// Cria a sessao e responde o JSON do login.
    fn new_session(&self, who: &Who) -> Response {
        let tok = random_token(32);
        let mut s = self.sessions.lock().unwrap();
        let now = Instant::now();
        s.retain(|_, v| v.exp > now);
        if s.len() >= MAX_SESSIONS {
            return Response::error(503, "sessoes demais");
        }
        s.insert(
            key_of(&tok),
            Sess {
                user: who.user.clone(),
                via: who.via,
                exp: now + Duration::from_secs(self.cfg.session_ttl),
            },
        );
        Response::json(
            200,
            &json!({"session": tok, "user": who.user, "display": who.display, "expires_in": self.cfg.session_ttl}),
        )
    }

    fn discovery(&self) -> Value {
        let i = &self.cfg.issuer;
        json!({
            "issuer": i,
            "jwks_uri": format!("{i}/jwks"),
            "token_endpoint": format!("{i}/oauth/token"),
            "device_authorization_endpoint": format!("{i}/oauth/device"),
            "grant_types_supported": ["urn:ietf:params:oauth:grant-type:device_code"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "response_types_supported": ["id_token"],
            "subject_types_supported": ["public"],
            "claims_supported": ["sub", "preferred_username", "groups", "openvnc_machine", "openvnc_perms", "openvnc_ask"],
        })
    }

    fn issue(
        &self,
        user: &str,
        via: &'static str,
        machine: &str,
        flow: &str,
        ip: IpAddr,
    ) -> Result<String, Response> {
        let deny = |reason: &str| {
            self.rec(
                "central_ticket",
                &[
                    ("user", user),
                    ("machine", machine),
                    ("via", via),
                    ("flow", flow),
                    ("ip", &ip.to_string()),
                    ("result", "negado"),
                    ("reason", reason),
                ],
            );
        };
        // revalida a conta (AD: status e grupos) antes de cada ticket
        let who = self
            .resolve(user, via)
            .inspect_err(|_| deny("revalidacao"))?;
        let Some(eff) = self.effective(&who, machine) else {
            deny("sem_permissao");
            return Err(Response::error(403, "sem permissao para esta maquina"));
        };
        let t = self
            .signer
            .ticket(&TicketReq {
                issuer: &self.cfg.issuer,
                audience: &self.cfg.client_id,
                user: &who.user,
                groups: &who.groups,
                machine,
                perms: &eff.perms,
                ask: eff.ask,
                now: unix_now(),
                ttl: self.cfg.ticket_ttl,
            })
            .map_err(|_| Response::error(500, "falha ao emitir o ticket"))?;
        let perms = eff.perms.join(",");
        let ask = eff.ask.map(|a| a.to_string()).unwrap_or_default();
        self.rec(
            "central_ticket",
            &[
                ("user", &who.user),
                ("display", &who.display),
                ("machine", machine),
                ("perms", &perms),
                ("ask", &ask),
                ("via", via),
                ("flow", flow),
                ("ip", &ip.to_string()),
                ("result", "ok"),
            ],
        );
        Ok(t)
    }

    /// Atende uma requisicao (bloqueante: pode rodar Argon2).
    pub fn handle(&self, r: &Request) -> Response {
        let m = r.method.as_str();
        match (m, r.path.as_str()) {
            ("GET", "/.well-known/openid-configuration") => Response::json(200, &self.discovery()),
            ("GET", "/jwks") => Response::json(200, &self.signer.jwks()),
            ("GET", "/ca.pem") => Response::text(200, "application/x-pem-file", self.ca_pem.clone()),
            ("GET", "/health") => Response::json(200, &json!({"ok": true})),
            ("POST", "/api/login") => self.api_login(r),
            ("POST", "/api/login/negotiate") => self.api_negotiate(r),
            ("POST", "/api/logout") => {
                if let Some(tok) = r.header("authorization").and_then(|h| h.strip_prefix("Bearer ")) {
                    self.sessions.lock().unwrap().remove(&key_of(tok.trim()));
                }
                Response::json(200, &json!({"ok": true}))
            }
            ("GET", "/api/machines") => self.api_machines(r),
            ("GET", "/api/catalog") => self.api_catalog_get(r),
            ("PUT", "/api/catalog") => self.api_catalog_put(r),
            ("POST", "/api/ticket") => self.api_ticket(r),
            ("POST", "/api/audit") => self.api_audit_in(r),
            ("GET", "/api/audit") => self.api_audit_out(r),
            ("POST", "/oauth/device") => self.device_start(r),
            ("POST", "/oauth/token") => self.device_token(r),
            ("GET", "/device") => self.device_page(r.query_get("user_code").unwrap_or_default(), None),
            ("POST", "/device") => self.device_submit(r),
            ("GET", "/") => Response::html(200, page("OpenVNC Central", "<p>Servidor central OpenVNC. Para aprovar um login, abra <a href=\"/device\">/device</a>.</p>")),
            (_, p) if known(p) => Response::error(405, "metodo nao permitido"),
            _ => Response::error(404, "nao encontrado"),
        }
    }

    fn json_body(r: &Request) -> Result<Value, Response> {
        serde_json::from_slice(&r.body).map_err(|_| Response::error(400, "JSON invalido"))
    }

    fn api_login(&self, r: &Request) -> Response {
        let v = match Self::json_body(r) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let user = v.get("user").and_then(Value::as_str).unwrap_or("").trim();
        let pw = v.get("password").and_then(Value::as_str).unwrap_or("");
        if !login_name_ok(user) || pw.is_empty() || pw.len() > 1024 {
            return Response::error(400, "usuario ou senha ausentes");
        }
        match self.authenticate(user, pw, r.peer, "api") {
            Ok(w) => self.new_session(&w),
            Err(e) => e,
        }
    }

    /// `POST /api/login/negotiate`: Kerberos (SPNEGO) em uma ida.
    fn api_negotiate(&self, r: &Request) -> Response {
        let Some(acc) = &self.kerberos else {
            return Response::error(404, "nao encontrado");
        };
        let challenge = |st: u16, msg: &str| {
            Response::error(st, msg).with_header("WWW-Authenticate", "Negotiate".into())
        };
        let body = String::from_utf8_lossy(&r.body);
        let body = body.trim();
        if !body.is_empty()
            && serde_json::from_str::<Value>(body)
                .map(|v| !v.is_object())
                .unwrap_or(true)
        {
            return Response::error(400, "corpo deve ser vazio ou {}");
        }
        let flow = "api";
        let tok = match negotiate::parse_header(r.header("authorization")) {
            Ok(t) => t,
            Err(NegError::NotKerberos) => return challenge(401, "apenas Kerberos e aceito"),
            Err(_) => return challenge(401, "credencial Negotiate ausente ou invalida"),
        };
        if let Some(s) = self.blocked(&r.peer.to_string(), r.peer) {
            self.audit_login("?", "?", r.peer, "kerberos", flow, "bloqueado", "bloqueada");
            return Self::too_many(s);
        }
        let acc = match acc.accept(&tok) {
            Ok(a) => a,
            Err(NegError::Unavailable(d)) => {
                tracing::warn!("Kerberos indisponivel: {d}");
                return Response::error(503, "Kerberos indisponivel");
            }
            Err(NegError::Rejected(d)) => {
                tracing::info!("ticket Kerberos recusado de {}: {d}", r.peer);
                let ip = r.peer.to_string();
                self.lockout.lock().unwrap().ip.fail(&ip);
                self.audit_login(
                    "?",
                    "?",
                    r.peer,
                    "kerberos",
                    flow,
                    "falha",
                    "ticket_recusado",
                );
                return challenge(401, "ticket Kerberos recusado");
            }
            Err(_) => return challenge(401, "apenas Kerberos e aceito"),
        };
        let (Some(ad), Some(k)) = (&self.ad, &self.cfg.kerberos) else {
            return Response::error(404, "nao encontrado");
        };
        let c = ad.cfg();
        // SSPI devolve DOMINIO\usuario; GSSAPI devolve usuario@REALM
        let parsed = if acc.name.contains('\\') {
            ad::normalize(&acc.name, &c.domain, &c.netbios)
                .map(|(sam, id)| LoginName::Sam { sam, id })
        } else {
            ad::from_principal(&acc.name, &k.realm, &c.domain, &c.upn_suffixes)
        };
        let Some(name) = parsed else {
            self.audit_login(
                &acc.name,
                &acc.name,
                r.peer,
                "kerberos",
                flow,
                "falha",
                "realm_invalido",
            );
            return challenge(401, "principal fora do dominio configurado");
        };
        // principal com UPN: sAMAccountName real pela conta de servico
        let (sam, id) = match ad.resolve(&name) {
            Ok(v) => v,
            Err(AdError::Unavailable(d)) => {
                let key = name.key();
                tracing::warn!("AD indisponivel ao resolver o principal {key}: {d}");
                self.audit_login(
                    key,
                    key,
                    r.peer,
                    "kerberos",
                    flow,
                    "falha",
                    "ad_indisponivel",
                );
                return Response::error(503, "diretorio indisponivel, tente de novo");
            }
            Err(e) => {
                let key = name.key();
                self.audit_login(key, key, r.peer, "kerberos", flow, "falha", e.reason());
                return challenge(401, "conta sem acesso ao central");
            }
        };
        let disp = ad::display(&sam, &c.netbios);
        match ad.after_kerberos(&sam, &id) {
            Ok(u) => {
                self.audit_login(&u.id, &u.display, r.peer, "kerberos", flow, "ok", "");
                let resp = self.new_session(&Who::from_ad(u, "kerberos"));
                match acc.mutual {
                    Some(m) if resp.status == 200 => {
                        resp.with_header("WWW-Authenticate", negotiate::mutual_header(&m))
                    }
                    _ => resp,
                }
            }
            Err(AdError::Unavailable(d)) => {
                tracing::warn!("AD indisponivel no Kerberos de {id}: {d}");
                self.audit_login(
                    &id,
                    &disp,
                    r.peer,
                    "kerberos",
                    flow,
                    "falha",
                    "ad_indisponivel",
                );
                Response::error(503, "diretorio indisponivel, tente de novo")
            }
            Err(e) => {
                self.audit_login(&id, &disp, r.peer, "kerberos", flow, "falha", e.reason());
                challenge(401, "conta sem acesso ao central")
            }
        }
    }

    fn api_machines(&self, r: &Request) -> Response {
        let who = match self.session_user(r) {
            Auth::Ok(u) => u,
            Auth::Fail(e) => return e,
        };
        let user = &who.user;
        let st = self.store();
        let list: Vec<Value> = st
            .machines
            .iter()
            .filter_map(|(id, m)| {
                let e = self.effective(&who, id)?;
                Some(json!({
                    "id": id, "name": m.name, "address": m.address, "port": m.port,
                    "fingerprint": m.fingerprint.clone().unwrap_or_default(), "perms": e.perms,
                }))
            })
            .collect();
        Response::json(200, &json!({"user": user, "machines": list}))
    }

    /// Arquivo das conexoes salvas do usuario (nome em hex: sem `..` nem `/`).
    fn catalog_path(&self, user: &str) -> PathBuf {
        let dir = self
            .store_path
            .parent()
            .map(|p| p.join("catalogs"))
            .unwrap_or_else(|| PathBuf::from("catalogs"));
        let hex: String = user.bytes().map(|b| format!("{b:02x}")).collect();
        dir.join(format!("{hex}.json"))
    }

    fn api_catalog_get(&self, r: &Request) -> Response {
        let user = match self.session_user(r) {
            Auth::Ok(w) => w,
            Auth::Fail(e) => return e,
        };
        let entries = std::fs::read(self.catalog_path(&user.user))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .map(|v| clean_catalog(&v))
            .unwrap_or_default();
        Response::json(200, &json!({"user": user.user, "entries": entries}))
    }

    fn api_catalog_put(&self, r: &Request) -> Response {
        let user = match self.session_user(r) {
            Auth::Ok(w) => w,
            Auth::Fail(e) => return e,
        };
        let v = match Self::json_body(r) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let Some(list) = v.get("entries").and_then(Value::as_array) else {
            return Response::error(400, "faltou entries");
        };
        if list.len() > MAX_CATALOG {
            return Response::error(400, "conexoes demais");
        }
        let entries = clean_catalog(&v);
        let user = user.user;
        let path = self.catalog_path(&user);
        let res = (|| -> std::io::Result<()> {
            if let Some(d) = path.parent() {
                std::fs::create_dir_all(d)?;
            }
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, serde_json::to_vec(&json!({"entries": entries}))?)?;
            std::fs::rename(&tmp, &path)
        })();
        if let Err(e) = res {
            tracing::warn!("catalogo de {user}: {e}");
            return Response::error(500, "falha ao gravar o catalogo");
        }
        self.rec(
            "catalog_save",
            &[("user", &user), ("count", &entries.len().to_string())],
        );
        Response::json(200, &json!({"ok": true, "count": entries.len()}))
    }

    fn api_ticket(&self, r: &Request) -> Response {
        let user = match self.session_user(r) {
            Auth::Ok(w) => w,
            Auth::Fail(e) => return e,
        };
        let v = match Self::json_body(r) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let machine = v.get("machine").and_then(Value::as_str).unwrap_or("");
        if !valid_name(machine) {
            return Response::error(400, "maquina invalida");
        }
        match self.issue(&user.user, user.via, machine, "api", r.peer) {
            Ok(t) => Response::json(
                200,
                &json!({"ticket": t, "expires_in": self.cfg.ticket_ttl}),
            ),
            Err(e) => e,
        }
    }

    /// `Authorization: Machine <id> <segredo>`.
    fn api_audit_in(&self, r: &Request) -> Response {
        let Some((id, secret)) = r
            .header("authorization")
            .and_then(|h| h.strip_prefix("Machine "))
            .and_then(|h| h.trim().split_once(' '))
        else {
            return Response::error(401, "credencial da maquina ausente");
        };
        let st = self.store();
        if !valid_name(id) || !st.machine_secret_ok(id, secret.trim()) {
            self.rec(
                "central_audit_in",
                &[
                    ("machine", if valid_name(id) { id } else { "?" }),
                    ("ip", &r.peer.to_string()),
                    ("result", "negado"),
                ],
            );
            return Response::error(401, "credencial da maquina invalida");
        }
        let txt = String::from_utf8_lossy(&r.body);
        let mut n = 0;
        for line in txt.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if line.len() > MAX_EVENT
                || serde_json::from_str::<Value>(line)
                    .map(|v| !v.is_object())
                    .unwrap_or(true)
            {
                continue;
            }
            self.rec(
                "remote",
                &[
                    ("machine", id),
                    ("ip", &r.peer.to_string()),
                    ("entry", line),
                ],
            );
            n += 1;
        }
        Response::json(200, &json!({"accepted": n}))
    }

    fn api_audit_out(&self, r: &Request) -> Response {
        let user = match self.session_user(r) {
            Auth::Ok(w) => w,
            Auth::Fail(e) => return e,
        };
        if !user.admin {
            return Response::error(403, "apenas administradores");
        }
        let limit: usize = r
            .query_get("limit")
            .and_then(|l| l.parse().ok())
            .unwrap_or(200)
            .clamp(1, 5000);
        let txt = std::fs::read_to_string(self.cfg.audit_path()).unwrap_or_default();
        let lines: Vec<&str> = txt.lines().collect();
        let start = lines.len().saturating_sub(limit);
        let ev: Vec<Value> = lines[start..]
            .iter()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        Response::json(200, &json!({"events": ev}))
    }

    fn device_start(&self, r: &Request) -> Response {
        let f = r.form();
        let get = |k: &str| {
            f.iter()
                .find(|(a, _)| a == k)
                .map(|(_, v)| v.as_str())
                .unwrap_or("")
        };
        let client_id = get("client_id");
        if client_id != self.cfg.client_id {
            return Response::json(400, &json!({"error": "invalid_client"}));
        }
        let Some(machine) = get("scope")
            .split(' ')
            .find_map(|s| s.strip_prefix(SCOPE_MACHINE))
        else {
            return Response::json(
                400,
                &json!({"error": "invalid_scope", "error_description": "escopo sem openvnc:machine:<id>"}),
            );
        };
        if !valid_name(machine) {
            return Response::json(400, &json!({"error": "invalid_scope"}));
        }
        let device_code = random_token(32);
        let user_code = {
            let raw = random_token(12)
                .to_ascii_uppercase()
                .replace(['-', '_', '0', 'O', '1', 'I'], "X");
            format!("{}-{}", &raw[..4], &raw[4..8])
        };
        let mut d = self.devices.lock().unwrap();
        let now = Instant::now();
        d.retain(|_, v| v.exp > now);
        if d.len() >= MAX_DEVICES {
            return Response::json(503, &json!({"error": "temporarily_unavailable"}));
        }
        d.insert(
            key_of(&device_code),
            Device {
                user_code: user_code.clone(),
                machine: machine.to_owned(),
                client_id: client_id.to_owned(),
                exp: now + DEVICE_TTL,
                approved: None,
                denied: false,
                last_poll: None,
            },
        );
        let i = &self.cfg.issuer;
        Response::json(
            200,
            &json!({
                "device_code": device_code, "user_code": user_code,
                "verification_uri": format!("{i}/device"),
                "verification_uri_complete": format!("{i}/device?user_code={user_code}"),
                "expires_in": DEVICE_TTL.as_secs(), "interval": DEVICE_INTERVAL,
            }),
        )
    }

    fn device_token(&self, r: &Request) -> Response {
        let f = r.form();
        let get = |k: &str| {
            f.iter()
                .find(|(a, _)| a == k)
                .map(|(_, v)| v.as_str())
                .unwrap_or("")
        };
        if get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" {
            return Response::json(400, &json!({"error": "unsupported_grant_type"}));
        }
        let k = key_of(get("device_code"));
        let (user, via, machine) = {
            let mut d = self.devices.lock().unwrap();
            let Some(dev) = d.get_mut(&k) else {
                return Response::json(400, &json!({"error": "expired_token"}));
            };
            if dev.client_id != get("client_id") {
                return Response::json(400, &json!({"error": "invalid_client"}));
            }
            if dev.exp < Instant::now() {
                d.remove(&k);
                return Response::json(400, &json!({"error": "expired_token"}));
            }
            if dev.denied {
                d.remove(&k);
                return Response::json(400, &json!({"error": "access_denied"}));
            }
            let Some((user, via)) = dev.approved.clone() else {
                let fast = dev.last_poll.is_some_and(|t| {
                    t.elapsed() < Duration::from_millis(DEVICE_INTERVAL * 1000 - 500)
                });
                dev.last_poll = Some(Instant::now());
                let e = if fast {
                    "slow_down"
                } else {
                    "authorization_pending"
                };
                return Response::json(400, &json!({"error": e}));
            };
            let machine = dev.machine.clone();
            // codigo de uso unico
            d.remove(&k);
            (user, via, machine)
        };
        match self.issue(&user, via, &machine, "device", r.peer) {
            Ok(t) => Response::json(
                200,
                &json!({"id_token": t, "token_type": "Bearer", "expires_in": self.cfg.ticket_ttl}),
            ),
            Err(_) => Response::json(400, &json!({"error": "access_denied"})),
        }
    }

    /// Maquina e client_id de um codigo pendente.
    fn device_info(&self, code: &str) -> Option<(String, String)> {
        let d = self.devices.lock().unwrap();
        let now = Instant::now();
        d.values()
            .find(|v| v.user_code == code && v.exp > now && v.approved.is_none() && !v.denied)
            .map(|v| (v.machine.clone(), v.client_id.clone()))
    }

    /// Passo 1: so o codigo. Passo 2 (codigo valido): mostra a maquina e o
    /// client_id do pedido ANTES de qualquer aprovacao e exige confirmacao
    /// explicita, para o usuario nao aprovar as cegas um codigo enviado
    /// por outra pessoa (phishing de codigo de dispositivo).
    fn device_page(&self, code: String, msg: Option<&str>) -> Response {
        let code: String = code
            .trim()
            .to_ascii_uppercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(16)
            .collect();
        let m = msg
            .map(|m| format!("<p class=\"m\">{}</p>", html_escape(m)))
            .unwrap_or_default();
        let info = if code.is_empty() {
            None
        } else {
            self.device_info(&code)
        };
        let Some((machine, client_id)) = info else {
            let m = if m.is_empty() && !code.is_empty() {
                "<p class=\"m\">Codigo invalido ou expirado.</p>".to_owned()
            } else {
                m
            };
            return Response::html(
                200,
                page(
                    "Aprovar acesso",
                    &format!(
                        "{m}<form method=\"get\" action=\"/device\">\
                         <label>Codigo<input name=\"user_code\" required></label>\
                         <button>Continuar</button></form>"
                    ),
                ),
            );
        };
        let (code, machine, client_id) = (
            html_escape(&code),
            html_escape(&machine),
            html_escape(&client_id),
        );
        Response::html(
            200,
            page(
                "Aprovar acesso",
                &format!(
                    "{m}<p>Um aplicativo pediu acesso remoto em seu nome:</p>\
                     <ul><li>Maquina: <b>{machine}</b></li><li>Aplicativo (client_id): <b>{client_id}</b></li>\
                     <li>Codigo: <b>{code}</b></li></ul>\
                     <p class=\"m\">So aprove se foi voce quem iniciou esta conexao agora, para esta maquina.</p>\
                     <form method=\"post\" action=\"/device\">\
                     <input type=\"hidden\" name=\"user_code\" value=\"{code}\">\
                     <input type=\"hidden\" name=\"machine\" value=\"{machine}\">\
                     <label>Usuario<input name=\"user\" autocomplete=\"username\" required></label>\
                     <label>Senha<input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>\
                     <label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" style=\"display:inline;width:auto\"> \
                     Confirmo que quero acessar a maquina {machine}</label>\
                     <button name=\"action\" value=\"approve\">Aprovar</button> \
                     <button name=\"action\" value=\"deny\">Negar</button></form>"
                ),
            ),
        )
    }

    fn device_submit(&self, r: &Request) -> Response {
        let f = r.form();
        let get = |k: &str| {
            f.iter()
                .find(|(a, _)| a == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let code = get("user_code").trim().to_ascii_uppercase();
        let user = get("user").trim().to_owned();
        let pw = get("password");
        let approve = get("action") != "deny";
        // aprovacao so depois de exibir a maquina e com confirmacao explicita
        if approve {
            let shown = self.device_info(&code).map(|(m, _)| m);
            if shown.is_none() || shown.as_deref() != Some(get("machine").as_str()) {
                return self.device_page(code, Some("Confira a maquina antes de aprovar."));
            }
            if get("confirm") != "yes" {
                return self.device_page(code, Some("Marque a confirmacao para aprovar."));
            }
        }
        if !login_name_ok(&user) || pw.is_empty() || pw.len() > 1024 {
            return self.device_page(code, Some("Informe usuario e senha."));
        }
        let who = match self.authenticate(&user, &pw, r.peer, "device") {
            Ok(w) => w,
            Err(e) => {
                let msg = match e.status {
                    429 => "Muitas tentativas. Aguarde e tente de novo.",
                    503 => "Diretorio indisponivel. Tente de novo em instantes.",
                    _ => "Usuario ou senha invalidos.",
                };
                return self.device_page(code, Some(msg));
            }
        };
        let mut d = self.devices.lock().unwrap();
        let now = Instant::now();
        let Some(dev) = d
            .values_mut()
            .find(|v| v.user_code == code && v.exp > now && v.approved.is_none())
        else {
            return self.device_page(String::new(), Some("Codigo invalido ou expirado."));
        };
        if !approve {
            dev.denied = true;
            return Response::html(
                200,
                page(
                    "Acesso negado",
                    "<p>Pedido negado. Pode fechar esta janela.</p>",
                ),
            );
        }
        let machine = dev.machine.clone();
        if self.effective(&who, &machine).is_none() {
            dev.denied = true;
            drop(d);
            self.rec(
                "central_ticket",
                &[
                    ("user", &who.user),
                    ("machine", &machine),
                    ("via", "device"),
                    ("ip", &r.peer.to_string()),
                    ("result", "negado"),
                ],
            );
            return Response::html(
                403,
                page(
                    "Sem permissao",
                    "<p>Seu usuario nao tem acesso a esta maquina.</p>",
                ),
            );
        }
        dev.approved = Some((who.user, who.via));
        Response::html(
            200,
            page(
                "Acesso aprovado",
                &format!(
                    "<p>Acesso a <b>{}</b> aprovado. Pode fechar esta janela.</p>",
                    html_escape(&machine)
                ),
            ),
        )
    }
}

/// Filtra as conexoes salvas: so campos conhecidos, texto curto ou booleano,
/// nunca senha.
fn clean_catalog(v: &Value) -> Vec<Value> {
    let Some(list) = v.get("entries").and_then(Value::as_array) else {
        return Vec::new();
    };
    list.iter()
        .take(MAX_CATALOG)
        .filter_map(|e| {
            let o = e.as_object()?;
            let mut out = serde_json::Map::new();
            for k in CATALOG_FIELDS {
                match o.get(k) {
                    Some(Value::String(s)) if s.len() <= MAX_FIELD => {
                        out.insert(k.into(), Value::String(s.clone()));
                    }
                    Some(Value::Bool(b)) => {
                        out.insert(k.into(), Value::Bool(*b));
                    }
                    _ => {}
                }
            }
            let host = out.get("host").and_then(Value::as_str).unwrap_or("");
            (!host.is_empty()).then_some(Value::Object(out))
        })
        .collect()
}

fn known(p: &str) -> bool {
    matches!(
        p,
        "/.well-known/openid-configuration"
            | "/jwks"
            | "/ca.pem"
            | "/health"
            | "/api/login"
            | "/api/login/negotiate"
            | "/api/logout"
            | "/api/machines"
            | "/api/catalog"
            | "/api/ticket"
            | "/api/audit"
            | "/oauth/device"
            | "/oauth/token"
            | "/device"
            | "/"
    )
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{t}</title><style>body{{font-family:system-ui,sans-serif;max-width:28rem;margin:3rem auto;padding:0 1rem}}\
         label{{display:block;margin:.6rem 0}}input{{display:block;width:100%;padding:.4rem;box-sizing:border-box}}\
         button{{padding:.5rem 1rem;margin-top:.6rem}}.m{{color:#a40}}</style></head>\
         <body><h1>{t}</h1>{body}</body></html>",
        t = html_escape(title)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedencia_local_ad() {
        use Probe::*;
        use UserPrecedence::{Ad as PA, Deny as PD, Local as PL};
        for p in [PA, PL, PD] {
            // sem AD: sempre local
            assert_eq!(route(p, false, true, true, NotAsked), Route::Local);
            // sem usuario local: sempre AD
            assert_eq!(route(p, true, false, true, NotAsked), Route::Ad);
            // nome que nao e de conta do AD: local
            assert_eq!(route(p, true, true, false, NotAsked), Route::Local);
        }
        // "local": comportamento antigo, sem consultar o AD
        for pr in [NotAsked, Exists, Missing, Unavailable] {
            assert_eq!(route(PL, true, true, true, pr), Route::Local);
        }
        for p in [PA, PD] {
            assert_eq!(route(p, true, true, true, NotAsked), Route::NeedProbe);
            assert_eq!(route(p, true, true, true, Missing), Route::Local);
            // AD fora do ar: fecha
            assert_eq!(route(p, true, true, true, Unavailable), Route::Unavailable);
        }
        assert_eq!(route(PA, true, true, true, Exists), Route::Ad);
        assert_eq!(route(PD, true, true, true, Exists), Route::Deny);
    }

    #[test]
    fn catalogo_descarta_senha_e_campos_estranhos() {
        let v = json!({"entries": [
            {"name": "PC", "host": "10.0.0.5:5901", "password": "segredo", "fast": true, "x": 1},
            {"name": "sem host"},
            {"host": "a", "user": "x".repeat(MAX_FIELD + 1)},
        ]});
        let c = clean_catalog(&v);
        assert_eq!(c.len(), 2);
        assert_eq!(
            c[0],
            json!({"name": "PC", "host": "10.0.0.5:5901", "fast": true})
        );
        assert_eq!(c[1], json!({"host": "a"}));
    }

    #[test]
    fn bloqueio_progressivo() {
        let mut l = Lockout::new(2);
        l.fail("u:a");
        l.fail("u:a");
        assert!(l.blocked("u:a").is_none());
        l.fail("u:a");
        let s = l.blocked("u:a").unwrap();
        assert!((25..=30).contains(&s), "{s}");
        l.fail("u:a");
        assert!(l.blocked("u:a").unwrap() > 30);
        for _ in 0..20 {
            l.fail("u:a");
        }
        assert!(l.blocked("u:a").unwrap() <= 900);
        l.ok("u:a");
        assert!(l.blocked("u:a").is_none());
    }

    #[test]
    fn bloqueio_por_usuario_e_curto_e_por_par_independe() {
        let mut l = Locks::new(2);
        // atacante em 10.0.0.9 erra a senha de alice muitas vezes
        for _ in 0..30 {
            l.pair.fail("alice|10.0.0.9");
            l.ip.fail("10.0.0.9");
            l.user.fail("alice");
        }
        assert!(l.pair.blocked("alice|10.0.0.9").unwrap() > 60);
        assert!(l.ip.blocked("10.0.0.9").unwrap() > 60);
        // alice de outro IP fica no maximo LOCK_USER_MAX bloqueada
        assert!(l.pair.blocked("alice|10.0.0.5").is_none());
        assert!(l.ip.blocked("10.0.0.5").is_none());
        assert!(l.user.blocked("alice").unwrap() <= LOCK_USER_MAX);
    }
}
