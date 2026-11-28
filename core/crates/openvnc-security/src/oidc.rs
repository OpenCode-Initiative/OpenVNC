//! SSO login via OpenID Connect.
//!
//! - Client: device authorization flow (RFC 8628). The user approves in the
//!   browser (Entra ID, Okta, Keycloak, Google...) and the client receives an
//!   ID token, which goes as the `AuthRequest` secret.
//! - Server: [`Verifier`] checks the signature (RS256/ES256 with the provider's
//!   JWKS keys), `iss`, `aud`, `exp`/`nbf`, required groups and rejects
//!   reuse of the same token. With [`Verifier::with_replay_store`] the replay
//!   cache goes to disk and stays in effect after a restart.
//!
//! The HTTP calls are blocking; use them in `spawn_blocking`.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use ring::signature;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Clock skew allowed on `exp`/`nbf`/`iat`.
const LEEWAY: u64 = 60;
/// Minimum interval between JWKS fetches (protects against made-up kids).
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(60);

/// OIDC error (message without secrets).
#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn err<T>(m: impl Into<String>) -> Result<T, Error> {
    Err(Error(m.into()))
}

/// HTTP client with the public roots, the system ones (installed corporate
/// CA) and, optionally, an extra CA (PEM).
pub fn http_agent(ca_pem: Option<&[u8]>) -> Result<ureq::Agent, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for c in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(c);
    }
    if let Some(pem) = ca_pem {
        let mut n = 0;
        use rustls::pki_types::pem::PemObject;
        for c in rustls::pki_types::CertificateDer::pem_slice_iter(pem) {
            let c = c.map_err(|e| Error(format!("invalid OIDC CA: {e}")))?;
            roots
                .add(c)
                .map_err(|e| Error(format!("invalid OIDC CA: {e}")))?;
            n += 1;
        }
        if n == 0 {
            return err("OIDC CA has no certificates");
        }
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| Error(e.to_string()))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(ureq::AgentBuilder::new()
        .tls_config(Arc::new(tls))
        .timeout(Duration::from_secs(10))
        .redirects(0)
        .build())
}

/// HTTPS only (or http for loopback, useful in tests).
fn check_url(u: &str) -> Result<(), Error> {
    let ok = u.starts_with("https://")
        || u.starts_with("http://127.0.0.1")
        || u.starts_with("http://localhost")
        || u.starts_with("http://[::1]");
    if ok {
        Ok(())
    } else {
        err(format!("OIDC URL must be https: {u}"))
    }
}

fn get_json(agent: &ureq::Agent, url: &str) -> Result<Value, Error> {
    check_url(url)?;
    agent
        .get(url)
        .call()
        .map_err(|e| Error(format!("GET {url}: {e}")))?
        .into_json()
        .map_err(|e| Error(format!("GET {url}: invalid JSON: {e}")))
}

/// Provider endpoints (`.well-known/openid-configuration`).
#[derive(Debug, Clone)]
pub struct Discovery {
    /// Declared issuer (must match the configured one).
    pub issuer: String,
    /// Public keys.
    pub jwks_uri: String,
    /// Start of the device flow (may be missing).
    pub device_authorization_endpoint: Option<String>,
    /// Exchange of the code for tokens.
    pub token_endpoint: String,
}

impl Discovery {
    /// Fetches and checks that the declared `issuer` is the expected one.
    pub fn fetch(agent: &ureq::Agent, issuer: &str) -> Result<Self, Error> {
        let issuer = issuer.trim_end_matches('/');
        let v = get_json(agent, &format!("{issuer}/.well-known/openid-configuration"))?;
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        let declared = s("issuer").ok_or_else(|| Error("discovery has no issuer".into()))?;
        if declared.trim_end_matches('/') != issuer {
            return err(format!("issuer mismatch: {declared}"));
        }
        let d = Discovery {
            issuer: declared,
            jwks_uri: s("jwks_uri").ok_or_else(|| Error("discovery has no jwks_uri".into()))?,
            device_authorization_endpoint: s("device_authorization_endpoint"),
            token_endpoint: s("token_endpoint")
                .ok_or_else(|| Error("discovery has no token_endpoint".into()))?,
        };
        check_url(&d.jwks_uri)?;
        check_url(&d.token_endpoint)?;
        if let Some(u) = &d.device_authorization_endpoint {
            check_url(u)?;
        }
        Ok(d)
    }
}

/// Public verification key.
#[derive(Clone)]
enum Key {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    P256(Vec<u8>),
}

/// Key set by `kid`.
#[derive(Clone, Default)]
pub struct Jwks(HashMap<String, Key>);

impl Jwks {
    /// Parses a JWKS document (ignores keys of unsupported types).
    pub fn parse(v: &Value) -> Self {
        let mut m = HashMap::new();
        let keys = v
            .get("keys")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for k in keys {
            let s = |f: &str| k.get(f).and_then(Value::as_str);
            if s("use").is_some_and(|u| u != "sig") {
                continue;
            }
            let kid = s("kid").unwrap_or("").to_owned();
            let d = |f: &str| s(f).and_then(|x| B64.decode(x).ok());
            let key = match s("kty") {
                Some("RSA") => match (d("n"), d("e")) {
                    (Some(n), Some(e)) => Key::Rsa { n, e },
                    _ => continue,
                },
                Some("EC") if s("crv") == Some("P-256") => match (d("x"), d("y")) {
                    (Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => {
                        let mut p = vec![4u8];
                        p.extend(x);
                        p.extend(y);
                        Key::P256(p)
                    }
                    _ => continue,
                },
                _ => continue,
            };
            m.insert(kid, key);
        }
        Jwks(m)
    }

    /// Number of keys.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Empty?
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// What the server requires from the token.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Expected `iss`.
    pub issuer: String,
    /// Expected `aud` (client id).
    pub audience: String,
    /// Claim with the user name (e.g. `preferred_username`, `email`, `upn`).
    pub user_claim: String,
    /// Claim with the groups (list of strings).
    pub groups_claim: String,
    /// If not empty, the user must be in at least one of these groups.
    pub allowed_groups: Vec<String>,
    /// OpenVNC central server: id of this machine. When set, the token
    /// must carry `openvnc_machine` equal to it and the
    /// `openvnc_perms` list (ticket issued by the central server).
    pub machine: Option<String>,
}

/// Central server claim with the ticket's machine id.
pub const CLAIM_MACHINE: &str = "openvnc_machine";
/// Central server claim with the session permissions.
pub const CLAIM_PERMS: &str = "openvnc_perms";
/// Central server claim: `true` requires approval by the local user.
pub const CLAIM_ASK: &str = "openvnc_ask";
/// Prefix of the scope that requests a ticket for a machine in the device
/// authorization flow (`openvnc:machine:<id>`).
pub const SCOPE_MACHINE: &str = "openvnc:machine:";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Decoded and verified token.
#[derive(Debug, Clone)]
pub struct Identity {
    /// Value of `user_claim`.
    pub user: String,
    /// `exp`.
    pub exp: u64,
    /// `openvnc_machine` (central server ticket).
    pub machine: Option<String>,
    /// `openvnc_perms` (central server ticket).
    pub perms: Option<Vec<String>>,
    /// `openvnc_ask` (central server ticket).
    pub ask: Option<bool>,
    /// Replay key: `iss` + `jti` when there is a `jti`; otherwise the SHA-256 of
    /// `header.payload` (never of the signature, which is malleable in ES256).
    replay_key: [u8; 32],
}

/// Replay cache key. The signature is left out: in ECDSA, `(r, s)` and
/// `(r, n - s)` are both valid, and a hash of the whole token would allow
/// replaying the same ticket with a swapped signature.
fn replay_key(iss: &str, jti: Option<&str>, signed: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    match jti {
        Some(j) => {
            h.update(b"jti\0");
            h.update(iss.trim_end_matches('/').as_bytes());
            h.update(b"\0");
            h.update(j.as_bytes());
        }
        None => {
            h.update(b"msg\0");
            h.update(signed);
        }
    }
    h.finalize().into()
}

/// Verifies the JWT against the keys and the policy, at time `t`.
/// `Err(None)` means unknown `kid` (worth fetching the JWKS again).
fn verify_at(token: &str, jwks: &Jwks, p: &Policy, t: u64) -> Result<Identity, Option<Error>> {
    let bad = |m: &str| Some(Error(m.into()));
    let mut parts = token.split('.');
    let (Some(h), Some(b), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad("token is not a JWT"));
    };
    let header: Value = B64
        .decode(h)
        .ok()
        .and_then(|x| serde_json::from_slice(&x).ok())
        .ok_or_else(|| bad("invalid JWT header").unwrap())?;
    let sig = B64.decode(s).map_err(|_| bad("invalid signature"))?;
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    let kid = header.get("kid").and_then(Value::as_str).unwrap_or("");
    let key = jwks.0.get(kid).ok_or(None)?;
    let msg = &token.as_bytes()[..h.len() + 1 + b.len()];
    // the algorithm comes from the key, never from the header alone (prevents "alg: none" and
    // algorithm swapping)
    let ok = match (alg, key) {
        ("RS256", Key::Rsa { n, e }) => signature::RsaPublicKeyComponents { n, e }
            .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, &sig)
            .is_ok(),
        ("ES256", Key::P256(pt)) => {
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, pt)
                .verify(msg, &sig)
                .is_ok()
        }
        _ => return Err(bad("algorithm not accepted for the key")),
    };
    if !ok {
        return Err(bad("signature does not match"));
    }
    let c: Value = B64
        .decode(b)
        .ok()
        .and_then(|x| serde_json::from_slice(&x).ok())
        .ok_or_else(|| bad("invalid claims").unwrap())?;
    let num = |k: &str| c.get(k).and_then(Value::as_u64);
    let iss = c.get("iss").and_then(Value::as_str).unwrap_or("");
    if iss.trim_end_matches('/') != p.issuer.trim_end_matches('/') {
        return Err(bad("iss does not match"));
    }
    let aud_ok = match c.get("aud") {
        Some(Value::String(a)) => *a == p.audience,
        Some(Value::Array(a)) => a.iter().any(|x| x.as_str() == Some(&p.audience)),
        _ => false,
    };
    if !aud_ok {
        return Err(bad("aud does not match"));
    }
    if let Some(azp) = c.get("azp").and_then(Value::as_str) {
        if azp != p.audience {
            return Err(bad("azp does not match"));
        }
    }
    let exp = num("exp").ok_or_else(|| bad("token has no exp").unwrap())?;
    if exp + LEEWAY < t {
        return Err(bad("token expired"));
    }
    if num("nbf").is_some_and(|n| n > t + LEEWAY) || num("iat").is_some_and(|n| n > t + LEEWAY) {
        return Err(bad("token not yet valid"));
    }
    if !p.allowed_groups.is_empty() {
        let groups: Vec<&str> = c
            .get(&p.groups_claim)
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if !p
            .allowed_groups
            .iter()
            .any(|g| groups.contains(&g.as_str()))
        {
            return Err(bad("user is not in the allowed groups"));
        }
    }
    let machine = c
        .get(CLAIM_MACHINE)
        .and_then(Value::as_str)
        .map(str::to_owned);
    let perms: Option<Vec<String>> = c.get(CLAIM_PERMS).and_then(Value::as_array).map(|a| {
        a.iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    });
    let jti = c
        .get("jti")
        .and_then(Value::as_str)
        .filter(|j| !j.is_empty() && j.len() <= 256);
    if let Some(want) = &p.machine {
        if machine.as_deref() != Some(want.as_str()) {
            return Err(bad("ticket issued for another machine"));
        }
        if perms.is_none() {
            return Err(bad("ticket has no permissions"));
        }
        // the central server always issues a jti; without it replay detection is not reliable
        if jti.is_none() {
            return Err(bad("ticket has no jti"));
        }
    }
    let user = c
        .get(&p.user_claim)
        .and_then(Value::as_str)
        .filter(|u| !u.is_empty() && u.len() <= 256 && !u.chars().any(char::is_control))
        .ok_or_else(|| bad("token has no valid user").unwrap())?;
    Ok(Identity {
        user: user.to_owned(),
        exp,
        machine,
        perms,
        ask: c.get(CLAIM_ASK).and_then(Value::as_bool),
        replay_key: replay_key(iss, jti, msg),
    })
}

/// Verifies `token` against already known keys at time `t` (no network and
/// no replay control). Used in tests and tools.
pub fn verify_offline(token: &str, jwks: &Jwks, p: &Policy, t: u64) -> Result<Identity, Error> {
    verify_at(token, jwks, p, t).map_err(|e| e.unwrap_or_else(|| Error("unknown key (kid)".into())))
}

struct VerifierState {
    jwks: Jwks,
    fetched: Option<Instant>,
    /// replay key (see [`replay_key`]) -> exp (rejects reuse).
    seen: HashMap<[u8; 32], u64>,
    /// On-disk copy of the replay cache (None = memory only).
    disk: Option<ReplayFile>,
    /// The file existed and was lost: reject everything (fail closed).
    disk_broken: bool,
}

/// Maximum number of tokens remembered at once; beyond that new tokens are
/// rejected until the old ones expire (fail closed, no unbounded growth).
const MAX_REPLAY: usize = 100_000;
/// First line of the replay cache file.
const REPLAY_HEADER: &str = "openvnc-oidc-replay 1";

/// On-disk replay cache: one `<hex key> <exp>` line per token,
/// appended (and written with `sync_data`) before accepting the token. The
/// file is compacted (live entries only, written to `.tmp` and atomically
/// swapped) on open and when the lines exceed twice the live entries.
struct ReplayFile {
    path: PathBuf,
    file: std::fs::File,
    /// Data lines in the file (live or not).
    lines: usize,
}

fn hex32(k: &[u8; 32]) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(k)
}

/// Reads the replay cache; invalid lines (truncated write) are ignored
/// and expired entries discarded. Missing file = empty cache; any other
/// read error fails (without the cache, an old token could come back).
fn load_replay(path: &Path, t: u64) -> Result<HashMap<[u8; 32], u64>, Error> {
    let text = match std::fs::read(path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return err(format!("reading the replay cache {}: {e}", path.display())),
    };
    let mut seen = HashMap::new();
    for line in text.lines().filter(|l| *l != REPLAY_HEADER) {
        let mut it = line.split(' ');
        let (Some(k), Some(exp), None) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        let (Some(k), Ok(exp)) = (unhex32(k), exp.parse::<u64>()) else {
            continue;
        };
        if exp.saturating_add(LEEWAY) >= t {
            seen.insert(k, exp);
        }
    }
    Ok(seen)
}

impl ReplayFile {
    /// Rewrites the file with `seen` only and reopens it for appending.
    fn compact(path: &Path, seen: &HashMap<[u8; 32], u64>) -> Result<Self, Error> {
        let io = |e: std::io::Error| Error(format!("writing the replay cache: {e}"));
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        let mut body = String::with_capacity(seen.len() * 80 + 32);
        body.push_str(REPLAY_HEADER);
        body.push('\n');
        for (k, exp) in seen {
            body.push_str(&format!("{} {exp}\n", hex32(k)));
        }
        let tmp = path.with_extension("tmp");
        {
            let mut f = std::fs::File::create(&tmp).map_err(io)?;
            f.write_all(body.as_bytes()).map_err(io)?;
            f.sync_all().map_err(io)?;
        }
        std::fs::rename(&tmp, path).map_err(io)?;
        let file = std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .map_err(io)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            lines: seen.len(),
        })
    }

    /// Appends an entry and waits for it to reach the disk.
    fn append(&mut self, k: &[u8; 32], exp: u64) -> std::io::Result<()> {
        self.file
            .write_all(format!("{} {exp}\n", hex32(k)).as_bytes())?;
        self.file.sync_data()?;
        self.lines += 1;
        Ok(())
    }
}

impl VerifierState {
    /// Records the token; rejects reuse, a full cache and write failures.
    fn remember(&mut self, key: [u8; 32], exp: u64, t: u64) -> Result<(), Error> {
        self.seen.retain(|_, e| e.saturating_add(LEEWAY) >= t);
        if self.seen.contains_key(&key) {
            return err("token already used (replay rejected)");
        }
        if self.seen.len() >= MAX_REPLAY {
            return err("replay cache full; try again in a few minutes");
        }
        if self.disk_broken {
            return err("token rejected: on-disk replay cache unavailable");
        }
        self.seen.insert(key, exp);
        let Some(d) = self.disk.as_mut() else {
            return Ok(());
        };
        // the token is already marked in memory; without a copy on disk it would
        // be accepted again after a restart, so it is rejected now
        if let Err(e) = d.append(&key, exp) {
            return err(format!(
                "token rejected: replay cache not written to {}: {e}",
                d.path.display()
            ));
        }
        if d.lines > 2 * self.seen.len() + 1024 {
            // close the file before swapping it (Windows)
            let old = self.disk.take().expect("disk present");
            let ReplayFile { path, file, lines } = old;
            drop(file);
            match ReplayFile::compact(&path, &self.seen) {
                Ok(n) => self.disk = Some(n),
                Err(e) => {
                    // the token is already in the old file: keep using it
                    eprintln!("warning: {}", e.0);
                    let file = std::fs::OpenOptions::new().append(true).open(&path);
                    match file {
                        Ok(file) => self.disk = Some(ReplayFile { path, file, lines }),
                        Err(e) => {
                            // without a file there is no way to remember after a
                            // restart: the next tokens will be rejected
                            eprintln!("warning: replay cache unavailable: {e}");
                            self.disk_broken = true;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Server verifier (shareable across connections).
pub struct Verifier {
    policy: Policy,
    /// Host binding in generic SSO mode (see [`Verifier::require_host_binding`]).
    host_binding: Option<String>,
    agent: ureq::Agent,
    state: Mutex<VerifierState>,
}

impl Verifier {
    /// Creates without network access; the keys are fetched on first use.
    pub fn new(policy: Policy, ca_pem: Option<&[u8]>) -> Result<Self, Error> {
        check_url(&policy.issuer)?;
        // host binding can also come from the environment, without changing the configuration
        let host_binding = std::env::var(ENV_HOST_BINDING)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if policy.machine.is_none() && host_binding.is_none() {
            // no tracing in this crate: stderr only
            eprintln!(
                "warning: generic SSO without host binding: an ID token with aud \"{}\" is valid \
                 on any host with the same audience (see docs/security.md; set {ENV_HOST_BINDING})",
                policy.audience
            );
        }
        Ok(Self {
            policy,
            host_binding,
            agent: http_agent(ca_pem)?,
            state: Mutex::new(VerifierState {
                jwks: Jwks::default(),
                fetched: None,
                seen: HashMap::new(),
                disk: None,
                disk_broken: false,
            }),
        })
    }

    /// Stores the replay cache in `path` (for example
    /// `<state_dir>/oidc-replay`): tokens already accepted stay rejected
    /// after the server restarts, until they expire. If the write fails
    /// during a verification, the token is rejected (fail closed). The file should
    /// live in a folder owned by the service only; one process per file.
    pub fn with_replay_store(self, path: impl Into<PathBuf>) -> Result<Self, Error> {
        let path = path.into();
        let seen = load_replay(&path, now())?;
        let disk = ReplayFile::compact(&path, &seen)?;
        {
            let mut st = self.state.lock().unwrap();
            st.seen.extend(seen);
            st.disk = Some(disk);
        }
        Ok(self)
    }

    /// Configured policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Requires host binding in generic SSO mode: the token must carry
    /// `openvnc_machine` equal to `id` or have `id` (or `<audience>:<id>`)
    /// among the `aud` values. Without this, a token issued for one host
    /// can be replayed on another that accepts the same audience.
    pub fn require_host_binding(mut self, id: impl Into<String>) -> Self {
        let id = id.into();
        self.host_binding = Some(id.trim().to_owned()).filter(|s| !s.is_empty());
        self
    }

    fn refresh(&self) -> Result<(), Error> {
        {
            let st = self.state.lock().unwrap();
            if st.fetched.is_some_and(|t| t.elapsed() < JWKS_MIN_REFRESH) {
                return Ok(());
            }
        }
        let d = Discovery::fetch(&self.agent, &self.policy.issuer)?;
        let jwks = Jwks::parse(&get_json(&self.agent, &d.jwks_uri)?);
        let mut st = self.state.lock().unwrap();
        st.jwks = jwks;
        st.fetched = Some(Instant::now());
        Ok(())
    }

    /// Verifies the ID token (blocking: may fetch the JWKS).
    pub fn verify(&self, token: &[u8]) -> Result<Identity, Error> {
        let token = std::str::from_utf8(token).map_err(|_| Error("token is not UTF-8".into()))?;
        let t = now();
        let first = {
            let st = self.state.lock().unwrap();
            if st.fetched.is_none() {
                None
            } else {
                Some(verify_at(token, &st.jwks, &self.policy, t))
            }
        };
        let r = match first {
            Some(Err(None)) | None => {
                self.refresh()?;
                let st = self.state.lock().unwrap();
                verify_at(token, &st.jwks, &self.policy, t)
            }
            Some(r) => r,
        };
        let id = r.map_err(|e| e.unwrap_or_else(|| Error("unknown key (kid)".into())))?;
        if let Some(want) = &self.host_binding {
            if !host_bound(token, &self.policy.audience, want) {
                return err("token is not bound to this host");
            }
        }
        let mut st = self.state.lock().unwrap();
        st.remember(id.replay_key, id.exp, t)?;
        Ok(id)
    }
}

/// Environment variable with this host's id for host binding in
/// generic SSO mode (see [`Verifier::require_host_binding`]).
pub const ENV_HOST_BINDING: &str = "OPENVNC_OIDC_HOST_ID";

/// Is the (already verified) token bound to host `id`?
fn host_bound(token: &str, audience: &str, id: &str) -> bool {
    let Some(c) = token
        .split('.')
        .nth(1)
        .and_then(|b| B64.decode(b).ok())
        .and_then(|x| serde_json::from_slice::<Value>(&x).ok())
    else {
        return false;
    };
    if c.get(CLAIM_MACHINE).and_then(Value::as_str) == Some(id) {
        return true;
    }
    let scoped = format!("{audience}:{id}");
    let hit = |a: &str| a == id || a == scoped;
    match c.get("aud") {
        Some(Value::String(a)) => hit(a),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).any(hit),
        _ => false,
    }
}

/// Consecutive network failures allowed while waiting for the token.
const MAX_NET_FAILS: u32 = 5;

fn warn_retry(n: u32, e: &ureq::Error) {
    // no tracing in this crate: stderr only, and the message carries no secrets
    eprintln!("warning: network failure fetching the token ({n}/{MAX_NET_FAILS}), retrying: {e}");
}

/// Code for the user to approve in the browser.
#[derive(Debug, Clone)]
pub struct DeviceCode {
    /// Short code the user types.
    pub user_code: String,
    /// Approval page.
    pub verification_uri: String,
    /// Page with the code already filled in (when the provider supplies it).
    pub verification_uri_complete: Option<String>,
    /// Lifetime, in seconds.
    pub expires_in: u64,
}

/// Device code login. `show` receives the code to display;
/// `cancel` is checked on every wait. Returns the ID token.
pub fn device_login(
    issuer: &str,
    client_id: &str,
    scope: &str,
    ca_pem: Option<&[u8]>,
    show: &mut dyn FnMut(&DeviceCode),
    cancel: &dyn Fn() -> bool,
) -> Result<String, Error> {
    let agent = http_agent(ca_pem)?;
    let d = Discovery::fetch(&agent, issuer)?;
    let Some(dev_url) = &d.device_authorization_endpoint else {
        return err("the provider does not offer device code login");
    };
    let scope = if scope.split(' ').any(|s| s == "openid") {
        scope.to_owned()
    } else {
        format!("openid {scope}").trim().to_owned()
    };
    let v: Value = agent
        .post(dev_url)
        .send_form(&[("client_id", client_id), ("scope", &scope)])
        .map_err(|e| Error(format!("login start: {e}")))?
        .into_json()
        .map_err(|e| Error(format!("login start: {e}")))?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    let device_code =
        s("device_code").ok_or_else(|| Error("response has no device_code".into()))?;
    let code = DeviceCode {
        user_code: s("user_code").ok_or_else(|| Error("response has no user_code".into()))?,
        verification_uri: s("verification_uri")
            .or_else(|| s("verification_url"))
            .ok_or_else(|| Error("response has no verification_uri".into()))?,
        verification_uri_complete: s("verification_uri_complete"),
        expires_in: v.get("expires_in").and_then(Value::as_u64).unwrap_or(600),
    };
    show(&code);
    let mut interval = v
        .get("interval")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .max(1);
    let deadline = Instant::now() + Duration::from_secs(code.expires_in.min(1800));
    // consecutive network failures tolerated (e.g. a one-off timeout, os error 10060)
    let mut net_fails = 0u32;
    loop {
        for _ in 0..interval * 10 {
            if cancel() {
                return err("login canceled");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if Instant::now() > deadline {
            return err("the code expired");
        }
        let r = agent.post(&d.token_endpoint).send_form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", &device_code),
            ("client_id", client_id),
        ]);
        let body: Value = match r {
            Ok(resp) => resp.into_json().map_err(|e| Error(e.to_string()))?,
            Err(ureq::Error::Status(_, resp)) => resp.into_json().unwrap_or(Value::Null),
            Err(e) => {
                net_fails += 1;
                if net_fails > MAX_NET_FAILS {
                    return err(format!("token: {e}"));
                }
                warn_retry(net_fails, &e);
                continue;
            }
        };
        net_fails = 0;
        if let Some(t) = body.get("id_token").and_then(Value::as_str) {
            return Ok(t.to_owned());
        }
        match body.get("error").and_then(Value::as_str) {
            Some("authorization_pending") => {}
            Some("slow_down") => interval += 5,
            Some("access_denied") => return err("login denied by the provider"),
            Some("expired_token") => return err("the code expired"),
            Some(e) => return err(format!("provider refused: {e}")),
            None => return err("response has no id_token (does the scope include openid?)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    fn policy() -> Policy {
        Policy {
            issuer: "https://idp.test/realms/ti".into(),
            audience: "openvnc".into(),
            user_claim: "preferred_username".into(),
            groups_claim: "groups".into(),
            allowed_groups: vec![],
            machine: None,
        }
    }

    fn setup() -> (EcdsaKeyPair, Jwks) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pt = kp.public_key().as_ref();
        let jwks = Jwks::parse(&serde_json::json!({"keys": [{
            "kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig",
            "x": B64.encode(&pt[1..33]), "y": B64.encode(&pt[33..65]),
        }]}));
        (kp, jwks)
    }

    fn sign(kp: &EcdsaKeyPair, header: Value, claims: Value) -> String {
        let m = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let sig = kp.sign(&SystemRandom::new(), m.as_bytes()).unwrap();
        format!("{m}.{}", B64.encode(sig.as_ref()))
    }

    fn claims(t: u64) -> Value {
        serde_json::json!({
            "iss": "https://idp.test/realms/ti", "aud": "openvnc", "azp": "openvnc",
            "exp": t + 300, "iat": t, "preferred_username": "alice", "groups": ["support"],
        })
    }

    #[test]
    fn accepts_valid_token_and_rejects_tampered() {
        let (kp, jwks) = setup();
        let t = 1_800_000_000;
        let h = serde_json::json!({"alg": "ES256", "kid": "k1"});
        let tok = sign(&kp, h.clone(), claims(t));
        assert_eq!(verify_at(&tok, &jwks, &policy(), t).unwrap().user, "alice");
        // swap the payload keeping the signature
        let mut c = claims(t);
        c["preferred_username"] = "root".into();
        let forged = format!(
            "{}.{}.{}",
            tok.split('.').next().unwrap(),
            B64.encode(c.to_string()),
            tok.split('.').nth(2).unwrap()
        );
        assert!(verify_at(&forged, &jwks, &policy(), t).is_err());
    }

    #[test]
    fn rejects_alg_none_iss_aud_exp_kid() {
        let (kp, jwks) = setup();
        let t = 1_800_000_000;
        let h = serde_json::json!({"alg": "ES256", "kid": "k1"});
        let none = format!(
            "{}.{}.",
            B64.encode(r#"{"alg":"none","kid":"k1"}"#),
            B64.encode(claims(t).to_string())
        );
        assert!(verify_at(&none, &jwks, &policy(), t).is_err());
        for (k, v) in [
            ("iss", Value::from("https://other.test")),
            ("aud", Value::from("other")),
            ("azp", Value::from("other")),
            ("exp", Value::from(t - 1000)),
            ("nbf", Value::from(t + 1000)),
        ] {
            let mut c = claims(t);
            c[k] = v;
            assert!(
                verify_at(&sign(&kp, h.clone(), c), &jwks, &policy(), t).is_err(),
                "{k}"
            );
        }
        let other = sign(
            &kp,
            serde_json::json!({"alg": "ES256", "kid": "x"}),
            claims(t),
        );
        assert!(matches!(verify_at(&other, &jwks, &policy(), t), Err(None)));
        let rs = sign(
            &kp,
            serde_json::json!({"alg": "RS256", "kid": "k1"}),
            claims(t),
        );
        assert!(verify_at(&rs, &jwks, &policy(), t).is_err());
    }

    #[test]
    fn required_groups() {
        let (kp, jwks) = setup();
        let t = 1_800_000_000;
        let h = serde_json::json!({"alg": "ES256", "kid": "k1"});
        let tok = sign(&kp, h, claims(t));
        let mut p = policy();
        p.allowed_groups = vec!["admins".into()];
        assert!(verify_at(&tok, &jwks, &p, t).is_err());
        p.allowed_groups.push("support".into());
        assert!(verify_at(&tok, &jwks, &p, t).is_ok());
    }

    #[test]
    fn central_ticket_machine_and_permissions() {
        let (kp, jwks) = setup();
        let t = 1_800_000_000;
        let h = serde_json::json!({"alg": "ES256", "kid": "k1"});
        let mut c = claims(t);
        c[CLAIM_MACHINE] = "pc-01".into();
        c[CLAIM_PERMS] = serde_json::json!(["view", "control"]);
        c[CLAIM_ASK] = true.into();
        c["jti"] = "t1".into();
        let tok = sign(&kp, h.clone(), c.clone());
        let mut p = policy();
        p.machine = Some("pc-01".into());
        let id = verify_at(&tok, &jwks, &p, t).unwrap();
        assert_eq!(id.machine.as_deref(), Some("pc-01"));
        assert_eq!(id.perms.unwrap(), vec!["view", "control"]);
        assert_eq!(id.ask, Some(true));
        p.machine = Some("pc-02".into());
        assert!(verify_at(&tok, &jwks, &p, t).is_err());
        // plain token (no central server claims) is not valid when the machine is required
        let plain = sign(&kp, h, claims(t));
        p.machine = Some("pc-01".into());
        assert!(verify_at(&plain, &jwks, &p, t).is_err());
        assert!(verify_at(&plain, &jwks, &policy(), t)
            .unwrap()
            .perms
            .is_none());
    }

    #[test]
    fn verifier_rejects_token_reuse() {
        let (kp, jwks) = setup();
        let v = Verifier::new(policy(), None).unwrap();
        {
            let mut st = v.state.lock().unwrap();
            st.jwks = jwks;
            st.fetched = Some(Instant::now());
        }
        let h = serde_json::json!({"alg": "ES256", "kid": "k1"});
        let tok = sign(&kp, h, claims(now()));
        assert_eq!(v.verify(tok.as_bytes()).unwrap().user, "alice");
        assert!(v.verify(tok.as_bytes()).is_err());
    }

    fn verifier(p: Policy, jwks: Jwks) -> Verifier {
        let v = Verifier::new(p, None).unwrap();
        {
            let mut st = v.state.lock().unwrap();
            st.jwks = jwks;
            st.fetched = Some(Instant::now());
        }
        v
    }

    #[test]
    fn reuse_rejected_after_restart() {
        let (kp, jwks) = setup();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join("oidc-replay");
        let h = serde_json::json!({"alg": "ES256", "kid": "k1"});
        let tok = sign(&kp, h.clone(), claims(now()));
        let other = sign(&kp, h, claims(now() + 1));
        {
            let v = verifier(policy(), jwks.clone())
                .with_replay_store(&path)
                .unwrap();
            assert_eq!(v.verify(tok.as_bytes()).unwrap().user, "alice");
        }
        // "restart": new verifier, same file
        let v = verifier(policy(), jwks.clone())
            .with_replay_store(&path)
            .unwrap();
        let e = v.verify(tok.as_bytes()).unwrap_err();
        assert!(e.0.contains("replay"), "{e}");
        assert!(v.verify(other.as_bytes()).is_ok());
        // without the file (memory only) the token would be valid again
        let mem = verifier(policy(), jwks);
        assert!(mem.verify(tok.as_bytes()).is_ok());
    }

    #[test]
    fn disk_cache_drops_expired_and_bad_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oidc-replay");
        let t = now();
        let live = [7u8; 32];
        let old = [9u8; 32];
        let text = format!(
            "{REPLAY_HEADER}\n{} {}\n{} {}\ngarbage\n{} abc\n{}",
            hex32(&live),
            t + 300,
            hex32(&old),
            t - LEEWAY - 10,
            hex32(&[1u8; 32]),
            &hex32(&[2u8; 32])[..40], // line cut in the middle
        );
        std::fs::write(&path, text).unwrap();
        let seen = load_replay(&path, t).unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen.get(&live), Some(&(t + 300)));
        // on open, the file is compacted with only the live entry
        let v = Verifier::new(policy(), None)
            .unwrap()
            .with_replay_store(&path)
            .unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            written,
            format!("{REPLAY_HEADER}\n{} {}\n", hex32(&live), t + 300)
        );
        assert!(!path.with_extension("tmp").exists());
        // the loaded key is rejected
        let mut st = v.state.lock().unwrap();
        assert!(st.remember(live, t + 300, t).is_err());
        assert!(st.remember([3u8; 32], t + 300, t).is_ok());
        drop(st);
        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(written.lines().count(), 3);
    }

    #[test]
    fn replay_cache_has_limit() {
        let v = Verifier::new(policy(), None).unwrap();
        let mut st = v.state.lock().unwrap();
        let t = now();
        for i in 0..MAX_REPLAY as u32 {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&i.to_le_bytes());
            st.seen.insert(k, t + 300);
        }
        let e = st.remember([0xffu8; 32], t + 300, t).unwrap_err();
        assert!(e.0.contains("full"), "{e}");
        // expired entries free up space
        assert!(st
            .remember([0xffu8; 32], t + 300, t + 300 + LEEWAY + 1)
            .is_ok());
    }

    /// Swaps `s` for `n - s` (malleable ES256 signature, still valid).
    fn malleate(tok: &str) -> String {
        // P-256 group order
        const N: [u8; 32] = [
            0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2,
            0xFC, 0x63, 0x25, 0x51,
        ];
        let (m, s) = tok.rsplit_once('.').unwrap();
        let mut sig = B64.decode(s).unwrap();
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = N[i] as i16 - sig[32 + i] as i16 - borrow;
            borrow = (d < 0) as i16;
            sig[32 + i] = (d + 256 * borrow) as u8;
        }
        format!("{m}.{}", B64.encode(sig))
    }

    #[test]
    fn reuse_with_malleable_signature_is_rejected() {
        let (kp, jwks) = setup();
        let h = serde_json::json!({"alg": "ES256", "kid": "k1"});
        // no jti (generic IdP): key is header.payload
        let v = verifier(policy(), jwks.clone());
        let tok = sign(&kp, h.clone(), claims(now()));
        let alt = malleate(&tok);
        assert_ne!(tok, alt);
        assert!(verify_offline(&alt, &jwks, &policy(), now()).is_ok());
        assert!(v.verify(tok.as_bytes()).is_ok());
        assert!(v.verify(alt.as_bytes()).is_err());
        // with jti: key is iss + jti, even when re-signed with another payload
        let mut c = claims(now());
        c["jti"] = "abc".into();
        assert!(v.verify(sign(&kp, h.clone(), c.clone()).as_bytes()).is_ok());
        c["iat"] = (now() - 1).into();
        assert!(v.verify(sign(&kp, h, c).as_bytes()).is_err());
    }

    #[test]
    fn central_ticket_requires_jti() {
        let (kp, jwks) = setup();
        let t = 1_800_000_000;
        let h = serde_json::json!({"alg": "ES256", "kid": "k1"});
        let mut c = claims(t);
        c[CLAIM_MACHINE] = "pc-01".into();
        c[CLAIM_PERMS] = serde_json::json!(["view"]);
        let mut p = policy();
        p.machine = Some("pc-01".into());
        assert!(verify_at(&sign(&kp, h.clone(), c.clone()), &jwks, &p, t).is_err());
        c["jti"] = "x1".into();
        assert!(verify_at(&sign(&kp, h, c), &jwks, &p, t).is_ok());
    }

    #[test]
    fn host_binding_in_generic_sso() {
        let (kp, jwks) = setup();
        let h = serde_json::json!({"alg": "ES256", "kid": "k1"});
        let v = verifier(policy(), jwks).require_host_binding("pc-01");
        // generic token without binding: rejected
        assert!(v
            .verify(sign(&kp, h.clone(), claims(now())).as_bytes())
            .is_err());
        // claim openvnc_machine
        let mut c = claims(now());
        c[CLAIM_MACHINE] = "pc-01".into();
        assert!(v.verify(sign(&kp, h.clone(), c).as_bytes()).is_ok());
        // per-machine aud
        let mut c = claims(now());
        c["aud"] = serde_json::json!(["openvnc", "openvnc:pc-01"]);
        assert!(v.verify(sign(&kp, h.clone(), c).as_bytes()).is_ok());
        // other host
        let mut c = claims(now());
        c["aud"] = serde_json::json!(["openvnc", "openvnc:pc-02"]);
        assert!(v.verify(sign(&kp, h, c).as_bytes()).is_err());
    }
}
