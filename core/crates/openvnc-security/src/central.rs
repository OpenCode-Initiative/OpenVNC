//! Client for the OpenVNC central server (enterprise, on-premises).
//!
//! Flow: [`Central::login`] with user and password returns a short-lived session;
//! [`Central::machines`] lists the machines allowed for the user and
//! [`Central::ticket`] requests a ticket (short-lived ES256 JWT) for one
//! of them. The ticket goes as the OIDC secret in the native protocol and the
//! machine's server checks it with [`crate::oidc::Verifier`].
//!
//! The HTTP calls are blocking; use them in `spawn_blocking`.

use serde_json::Value;
use zeroize::Zeroizing;

use crate::oidc::{http_agent, Error};

/// Catalog machine, with the user's permissions on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// Stable id (goes in the ticket).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Host or IP.
    pub address: String,
    /// Native protocol port.
    pub port: u16,
    /// SHA-256 fingerprint of the server certificate (may be missing).
    pub fingerprint: Option<String>,
    /// Permissions (`view`, `control`, `files`, `clipboard`).
    pub perms: Vec<String>,
}

/// Session open on the central server (the token never shows up in `Debug`).
pub struct Session {
    token: Zeroizing<String>,
    /// Authenticated user.
    pub user: String,
    /// Lifetime, in seconds.
    pub expires_in: u64,
    /// Display name (`COMPANY\jdoe`), when the central server provides it.
    pub display: Option<String>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Session({}, ***)", self.user)
    }
}

/// Central server client.
pub struct Central {
    base: String,
    agent: ureq::Agent,
}

fn api_err(what: &str, e: ureq::Error) -> Error {
    match e {
        ureq::Error::Status(code, resp) => {
            let msg = resp
                .into_json::<Value>()
                .ok()
                .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_else(|| format!("HTTP {code}"));
            Error(format!("{what}: {msg}"))
        }
        e => Error(format!("{what}: {e}")),
    }
}

impl Central {
    /// `url` must be `https://` (the central server only speaks HTTPS). `ca_pem` is the
    /// central server's CA, if it is not installed on the system.
    pub fn new(url: &str, ca_pem: Option<&[u8]>) -> Result<Self, Error> {
        let base = url.trim().trim_end_matches('/').to_owned();
        if !base.starts_with("https://") {
            return Err(Error(format!("central server URL must be https: {base}")));
        }
        Ok(Self {
            base,
            agent: http_agent(ca_pem)?,
        })
    }

    /// Base URL.
    pub fn url(&self) -> &str {
        &self.base
    }

    /// Authenticates with user and password.
    pub fn login(&self, user: &str, password: &str) -> Result<Session, Error> {
        let v: Value = self
            .agent
            .post(&format!("{}/api/login", self.base))
            .send_json(serde_json::json!({"user": user, "password": password}))
            .map_err(|e| api_err("login", e))?
            .into_json()
            .map_err(|e| Error(format!("login: {e}")))?;
        session_from_json(&v, user, "login")
    }

    /// Authenticates with the system session account (Kerberos via SPNEGO, no
    /// password). Error if the central server does not accept Kerberos; see
    /// [`Central::login_negotiate_opt`] to tell that case apart.
    pub fn login_negotiate(&self) -> Result<Session, Error> {
        self.login_negotiate_opt()?
            .ok_or_else(|| Error("Kerberos login: central server has no Kerberos".into()))
    }

    /// Like [`Central::login_negotiate`], but `Ok(None)` when the central server
    /// has no Kerberos (HTTP 404 or 501): the client quietly falls back to user
    /// and password.
    pub fn login_negotiate_opt(&self) -> Result<Option<Session>, Error> {
        let host = crate::negotiate::spn_host(&self.base)?;
        let mut ctx = crate::negotiate::ClientContext::new(&host)?;
        let token = ctx
            .step(None)?
            .ok_or_else(|| Error("Kerberos login: SSPI/GSSAPI produced no token".into()))?;
        let r = self
            .agent
            .post(&format!("{}/api/login/negotiate", self.base))
            .set(
                "Authorization",
                &format!("Negotiate {}", crate::negotiate::encode(&token)),
            )
            .send_json(serde_json::json!({}));
        let resp = match r {
            Ok(r) => r,
            Err(ureq::Error::Status(404 | 501, _)) => return Ok(None),
            Err(e) => return Err(api_err("Kerberos login", e)),
        };
        // mutual authentication: the server token completes the context
        if let Some(t) = resp
            .header("WWW-Authenticate")
            .and_then(crate::negotiate::parse_www_authenticate)
        {
            ctx.step(Some(&t))?;
        }
        if !ctx.is_complete() {
            return Err(Error(
                "Kerberos login: server did not confirm its identity (mutual auth)".into(),
            ));
        }
        let v: Value = resp
            .into_json()
            .map_err(|e| Error(format!("Kerberos login: {e}")))?;
        session_from_json(&v, "", "Kerberos login").map(Some)
    }

    fn bearer(s: &Session) -> String {
        format!("Bearer {}", s.token.as_str())
    }

    /// Ends the session on the central server (best effort).
    pub fn logout(&self, s: &Session) {
        let _ = self
            .agent
            .post(&format!("{}/api/logout", self.base))
            .set("Authorization", &Self::bearer(s))
            .call();
    }

    /// Machines allowed for the session user.
    pub fn machines(&self, s: &Session) -> Result<Vec<Machine>, Error> {
        let v: Value = self
            .agent
            .get(&format!("{}/api/machines", self.base))
            .set("Authorization", &Self::bearer(s))
            .call()
            .map_err(|e| api_err("catalog", e))?
            .into_json()
            .map_err(|e| Error(format!("catalog: {e}")))?;
        Ok(parse_machines(&v))
    }

    /// Ticket (JWT) to connect to `machine`.
    pub fn ticket(&self, s: &Session, machine: &str) -> Result<String, Error> {
        let v: Value = self
            .agent
            .post(&format!("{}/api/ticket", self.base))
            .set("Authorization", &Self::bearer(s))
            .send_json(serde_json::json!({"machine": machine}))
            .map_err(|e| api_err("ticket", e))?
            .into_json()
            .map_err(|e| Error(format!("ticket: {e}")))?;
        v.get("ticket")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error("ticket: response has no ticket".into()))
    }

    /// The user's saved connections (JSON list, no passwords).
    pub fn catalog_get(&self, s: &Session) -> Result<Vec<Value>, Error> {
        let v: Value = self
            .agent
            .get(&format!("{}/api/catalog", self.base))
            .set("Authorization", &Self::bearer(s))
            .call()
            .map_err(|e| api_err("saved connections", e))?
            .into_json()
            .map_err(|e| Error(format!("saved connections: {e}")))?;
        Ok(v.get("entries")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    /// Stores the user's saved connections (the central server discards passwords).
    pub fn catalog_put(&self, s: &Session, entries: &[Value]) -> Result<(), Error> {
        self.agent
            .put(&format!("{}/api/catalog", self.base))
            .set("Authorization", &Self::bearer(s))
            .send_json(serde_json::json!({"entries": entries}))
            .map_err(|e| api_err("saved connections", e))?;
        Ok(())
    }

    /// Orders for this machine (`GET /api/control`).
    pub fn control(&self, machine: &str, secret: &str) -> Result<ControlState, Error> {
        let text = self
            .agent
            .get(&format!("{}/api/control", self.base))
            .set("Authorization", &format!("Machine {machine} {secret}"))
            .call()
            .map_err(|e| api_err("control", e))?
            .into_string()
            .map_err(|e| Error(format!("control: {e}")))?;
        let v: Value = serde_json::from_str(&text).map_err(|e| Error(format!("control: {e}")))?;
        let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
        Ok(ControlState {
            kick: n("kick"),
            renew: n("renew"),
            grace: n("grace"),
            message: v.get("message").and_then(Value::as_str).map(str::to_owned),
            blocked: v
                .get("blocked")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// Optional features the central server announces in its discovery
    /// document (`openvnc_features`): `manage`, `policy`. Empty for a
    /// central server that predates them.
    pub fn features(&self) -> Result<Vec<String>, Error> {
        let v: Value = self
            .agent
            .get(&format!("{}/.well-known/openid-configuration", self.base))
            .call()
            .map_err(|e| api_err("discovery", e))?
            .into_json()
            .map_err(|e| Error(format!("discovery: {e}")))?;
        Ok(parse_features(&v))
    }

    /// Asks whether the session user may manage `machine` (`action`:
    /// `settings` or `stop`). The central server records the answer in its
    /// audit log. Use only when [`Central::features`] lists `manage`.
    pub fn manage(&self, s: &Session, machine: &str, action: &str) -> Result<Manager, Error> {
        let v: Value = self
            .agent
            .post(&format!("{}/api/manage", self.base))
            .set("Authorization", &Self::bearer(s))
            .send_json(serde_json::json!({"machine": machine, "action": action}))
            .map_err(|e| api_err("management", e))?
            .into_json()
            .map_err(|e| Error(format!("management: {e}")))?;
        if v.get("allowed").and_then(Value::as_bool) != Some(true) {
            return Err(Error("management: not allowed".into()));
        }
        let t = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        Ok(Manager {
            user: t("user"),
            display: t("display"),
        })
    }

    /// Settings the central server imposes on this machine
    /// (`GET /api/policy`), already checked with [`crate::policy::clean`].
    /// Use only when [`Central::features`] lists `policy`.
    pub fn policy(&self, machine: &str, secret: &str) -> Result<crate::policy::Policy, Error> {
        let v: Value = self
            .agent
            .get(&format!("{}/api/policy", self.base))
            .set("Authorization", &format!("Machine {machine} {secret}"))
            .call()
            .map_err(|e| api_err("policy", e))?
            .into_json()
            .map_err(|e| Error(format!("policy: {e}")))?;
        let settings = v
            .get("settings")
            .ok_or_else(|| Error("policy: response has no settings".into()))?;
        Ok(crate::policy::clean(settings).0)
    }

    /// Sends audit lines (one JSON per line) authenticated by the machine
    /// secret.
    pub fn send_audit(&self, machine: &str, secret: &str, lines: &str) -> Result<(), Error> {
        self.agent
            .post(&format!("{}/api/audit", self.base))
            .set("Authorization", &format!("Machine {machine} {secret}"))
            .set("Content-Type", "application/x-ndjson")
            .send_string(lines)
            .map_err(|e| api_err("audit", e))?;
        Ok(())
    }
}

/// Orders of the central server to a machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ControlState {
    /// Changes when everyone must be disconnected.
    pub kick: u64,
    /// Changes when everyone must sign in again.
    pub renew: u64,
    /// Seconds left before the renewal takes effect.
    pub grace: u64,
    /// Text to show while waiting.
    pub message: Option<String>,
    /// Blocked logins.
    pub blocked: Vec<String>,
}

/// Who was allowed to manage the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manager {
    /// Account id (`jdoe@corp.local` or a local user).
    pub user: String,
    /// Display name (`COMPANY\jdoe`), may be empty.
    pub display: String,
}

/// `openvnc_features` of a discovery document.
pub fn parse_features(v: &Value) -> Vec<String> {
    v.get("openvnc_features")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Session from the `/api/login` or `/api/login/negotiate` response.
fn session_from_json(v: &Value, user: &str, what: &str) -> Result<Session, Error> {
    let token = v
        .get("session")
        .and_then(Value::as_str)
        .ok_or_else(|| Error(format!("{what}: response has no session")))?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    Ok(Session {
        token: Zeroizing::new(token.to_owned()),
        user: s("user").unwrap_or_else(|| user.to_owned()),
        expires_in: v.get("expires_in").and_then(Value::as_u64).unwrap_or(0),
        display: s("display").filter(|d| !d.is_empty()),
    })
}

/// Parses the `/api/machines` response.
pub fn parse_machines(v: &Value) -> Vec<Machine> {
    v.get("machines")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|m| {
                    let s = |k: &str| m.get(k).and_then(Value::as_str).map(str::to_owned);
                    Some(Machine {
                        id: s("id")?,
                        name: s("name").unwrap_or_default(),
                        address: s("address")?,
                        port: u16::try_from(m.get("port")?.as_u64()?).ok()?,
                        fingerprint: s("fingerprint").filter(|f| !f.is_empty()),
                        perms: m
                            .get("perms")
                            .and_then(Value::as_array)
                            .map(|p| {
                                p.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_https_and_parses_catalog() {
        assert!(Central::new("http://central.test", None).is_err());
        let v = serde_json::json!({"machines": [
            {"id": "pc-01", "name": "Finance", "address": "10.0.0.5", "port": 5901,
             "fingerprint": "AA:BB", "perms": ["view", "control"]},
            {"id": "no-address"},
            {"id": "bad-port", "address": "x", "port": 70000},
        ]});
        let m = parse_machines(&v);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].port, 5901);
        assert_eq!(m[0].perms, vec!["view", "control"]);
    }

    #[test]
    fn session_from_login() {
        let v = serde_json::json!({"session": "abc", "user": "jdoe", "expires_in": 600,
            "display": r"COMPANY\jdoe"});
        let s = session_from_json(&v, "", "login").unwrap();
        assert_eq!(s.user, "jdoe");
        assert_eq!(s.display.as_deref(), Some(r"COMPANY\jdoe"));
        assert!(!format!("{s:?}").contains("abc"));
        assert!(session_from_json(&serde_json::json!({}), "x", "login").is_err());
        let s = session_from_json(&serde_json::json!({"session": "t"}), "x", "login").unwrap();
        assert_eq!((s.user.as_str(), s.display), ("x", None));
    }

    #[test]
    fn features_of_old_and_new_central_servers() {
        assert!(parse_features(&serde_json::json!({"issuer": "https://c"})).is_empty());
        let v = serde_json::json!({"openvnc_features": ["manage", "policy", 3]});
        assert_eq!(parse_features(&v), vec!["manage", "policy"]);
    }

    #[test]
    fn negotiate_rejects_ip() {
        let c = Central::new("https://10.0.0.5:8443", None).unwrap();
        let e = c.login_negotiate().unwrap_err();
        assert!(e.0.contains("IP"), "{e}");
    }
}
