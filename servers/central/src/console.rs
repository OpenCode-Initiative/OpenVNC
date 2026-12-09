//! Web management console: static page and the `/api/admin/*` endpoints.
//!
//! The session travels in the `Authorization` header (never in a cookie), so
//! other sites cannot act on behalf of the administrator. Passwords, secrets
//! and hashes are never logged, and hashes are never sent to the browser.

use serde_json::{json, Value};

use super::{unix_now, App, Auth, Request, Response, Who};
use crate::store::{parse_perms, sha256_hex, valid_name, Machine, Store, User, ALL_MACHINES};

const HTML: &str = include_str!("console/index.html");
const CSS: &str = include_str!("console/console.css");
const JS: &str = include_str!("console/console.js");

/// Serializes the read, change, write cycle of the database.
static WRITE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Static files of the console.
pub(super) fn asset(path: &str) -> Response {
    let (ctype, body) = match path {
        "/console.css" => ("text/css; charset=utf-8", CSS),
        "/console.js" => ("text/javascript; charset=utf-8", JS),
        _ => ("text/html; charset=utf-8", HTML),
    };
    let mut r = Response::text(200, ctype, body.to_owned());
    // the other security headers are added to every response by `http`
    r.headers.push((
        "Content-Security-Policy",
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
            .to_owned(),
    ));
    r
}

type Outcome = Result<(Value, String), &'static str>;

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("").trim()
}

fn name<'a>(v: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    let s = text(v, key);
    valid_name(s)
        .then_some(s)
        .ok_or("invalid name: letters, digits and . _ - @, up to 64")
}

fn field(v: &Value, key: &str) -> Result<String, &'static str> {
    let s = text(v, key);
    if s.len() > 200 || s.chars().any(char::is_control) {
        return Err("invalid value: up to 200 bytes, no control characters");
    }
    Ok(s.to_owned())
}

fn flag(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn password(v: &Value) -> Result<String, &'static str> {
    // not trimmed: spaces are part of the password
    let p = v.get("password").and_then(Value::as_str).unwrap_or("");
    crate::check_pw(p).map_err(|_| "password is too short")?;
    openvnc_security::passhash::hash(p).map_err(|_| "could not hash the password")
}

fn list(v: &Value, key: &str) -> Vec<String> {
    text(v, key)
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Applies one action. Returns the reply and the audited target.
fn apply(st: &mut Store, me: &Who, action: &str, v: &Value) -> Outcome {
    let done = |target: &str| Ok((json!({"ok": true}), target.to_owned()));
    // an administrator cannot lock themselves out
    let not_me = |user: &str| {
        if me.via == "local" && me.user == user {
            Err("you cannot do this to your own account")
        } else {
            Ok(())
        }
    };
    match action {
        "user_add" => {
            let user = name(v, "user")?;
            if st.users.contains_key(user) {
                return Err("user already exists");
            }
            let groups = list(v, "groups");
            if groups.iter().any(|g| !st.groups.contains(g)) {
                return Err("group not found");
            }
            st.users.insert(
                user.to_owned(),
                User {
                    hash: password(v)?,
                    groups: groups.into_iter().collect(),
                    disabled: false,
                    admin: flag(v, "admin"),
                },
            );
            done(user)
        }
        "user_password" => {
            let user = name(v, "user")?;
            let hash = password(v)?;
            st.users.get_mut(user).ok_or("user not found")?.hash = hash;
            done(user)
        }
        "user_disable" | "user_enable" => {
            let user = name(v, "user")?;
            not_me(user)?;
            st.users.get_mut(user).ok_or("user not found")?.disabled = action == "user_disable";
            done(user)
        }
        "user_del" => {
            let user = name(v, "user")?;
            not_me(user)?;
            st.users.remove(user).ok_or("user not found")?;
            let subject = format!("user:{user}");
            st.forget_subject(&subject);
            done(user)
        }
        "group_add" => {
            let group = name(v, "group")?;
            if !st.groups.insert(group.to_owned()) {
                return Err("group already exists");
            }
            done(group)
        }
        "group_del" => {
            let group = name(v, "group")?;
            if !st.groups.remove(group) {
                return Err("group not found");
            }
            for u in st.users.values_mut() {
                u.groups.remove(group);
            }
            let subject = format!("group:{group}");
            st.forget_subject(&subject);
            done(group)
        }
        "machine_add" => {
            let id = name(v, "machine")?;
            if st.machines.contains_key(id) {
                return Err("machine already exists");
            }
            let address = text(v, "address");
            if address.is_empty() || address.len() > 253 || address.contains(char::is_whitespace) {
                return Err("invalid address");
            }
            let port = match text(v, "port") {
                "" => 5901,
                p => p.parse().map_err(|_| "invalid port")?,
            };
            let fingerprint = match text(v, "fingerprint") {
                "" => None,
                f => Some(
                    openvnc_transport::tls::normalize_fingerprint(f)
                        .map_err(|_| "invalid fingerprint")?,
                ),
            };
            let label = field(v, "name")?;
            let secret = crate::token::random_token(32);
            st.machines.insert(
                id.to_owned(),
                Machine {
                    name: if label.is_empty() {
                        id.to_owned()
                    } else {
                        label
                    },
                    address: address.to_owned(),
                    port,
                    fingerprint,
                    secret_sha256: sha256_hex(secret.as_bytes()),
                },
            );
            Ok((json!({"ok": true, "secret": secret}), id.to_owned()))
        }
        "machine_secret" => {
            let id = name(v, "machine")?;
            let secret = crate::token::random_token(32);
            st.machines
                .get_mut(id)
                .ok_or("machine not found")?
                .secret_sha256 = sha256_hex(secret.as_bytes());
            Ok((json!({"ok": true, "secret": secret}), id.to_owned()))
        }
        "machine_del" => {
            let id = name(v, "machine")?;
            st.machines.remove(id).ok_or("machine not found")?;
            st.forget_machine(id);
            done(id)
        }
        "grant_add" => {
            let subject = text(v, "subject");
            let valid = match subject.split_once(':') {
                Some(("user", u)) => valid_name(u),
                Some(("group", g)) => valid_name(g),
                _ => false,
            };
            if !valid {
                return Err("subject must be user:name or group:name");
            }
            let perms = parse_perms(text(v, "perms")).map_err(|_| "unknown permission")?;
            let machine = name(v, "machine")?;
            st.grant(subject, machine, perms, None)
                .map_err(|_| "unknown user, group or machine")?;
            done(subject)
        }
        "grant_del" => {
            let (subject, machine) = (text(v, "subject"), text(v, "machine"));
            let before = st.grants.len();
            st.grants
                .retain(|g| !(g.subject == subject && g.machine == machine));
            if st.grants.len() == before {
                return Err("grant not found");
            }
            done(subject)
        }
        "manage_add" => {
            let subject = text(v, "subject");
            let machine = text(v, "machine");
            if machine != ALL_MACHINES {
                name(v, "machine")?;
            }
            st.grant_manage(subject, machine)
                .map_err(|_| "unknown user, group or machine")?;
            done(subject)
        }
        "manage_del" => {
            let (subject, machine) = (text(v, "subject"), text(v, "machine"));
            let before = st.managers.len();
            st.managers
                .retain(|g| !(g.subject == subject && g.machine == machine));
            if st.managers.len() == before {
                return Err("management grant not found");
            }
            done(subject)
        }
        "policy_set" => {
            let target = text(v, "machine");
            if target != ALL_MACHINES {
                name(v, "machine")?;
            }
            let key = text(v, "key");
            let value = openvnc_security::policy::parse_text(key, text(v, "value"))
                .map_err(|_| "setting not allowed, or invalid value")?;
            st.set_policy(target, key, value)
                .map_err(|_| "unknown machine")?;
            done(target)
        }
        "policy_unset" => {
            let target = text(v, "machine");
            if !st.unset_policy(target, text(v, "key")) {
                return Err("setting not found");
            }
            done(target)
        }
        "client_set" => {
            let login = name(v, "login")?;
            let (full, document, id, mail, telephone) = (
                field(v, "name")?,
                field(v, "document")?,
                field(v, "id")?,
                field(v, "mail")?,
                field(v, "telephone")?,
            );
            let c = st.clients.entry(login.to_owned()).or_default();
            for (slot, value) in [
                (&mut c.name, full),
                (&mut c.document, document),
                (&mut c.id, id),
                (&mut c.mail, mail),
                (&mut c.telephone, telephone),
            ] {
                // an empty box keeps what is registered
                if !value.is_empty() {
                    *slot = value;
                }
            }
            done(login)
        }
        "client_block" | "client_unblock" => {
            let login = name(v, "login")?;
            not_me(login)?;
            st.clients.entry(login.to_owned()).or_default().blocked = action == "client_block";
            done(login)
        }
        "client_del" => {
            let login = name(v, "login")?;
            st.clients.remove(login).ok_or("client not found")?;
            done(login)
        }
        "disconnect_all" => {
            st.control.kick += 1;
            done("")
        }
        "renew" => {
            let message = field(v, "message")?;
            let grace = match text(v, "grace") {
                "" => 0,
                g => g.parse::<u64>().map_err(|_| "invalid number of seconds")?,
            };
            // a warning needs time to be read, and time needs a warning
            if message.is_empty() != (grace == 0) {
                return Err("give both a message and the seconds, or neither");
            }
            st.control.renew += 1;
            st.control.renew_at = unix_now() + grace.min(3600);
            st.control.message = (!message.is_empty()).then_some(message);
            done("")
        }
        _ => Err("unknown action"),
    }
}

impl App {
    fn admin(&self, r: &Request) -> Result<Who, Response> {
        match self.session_user(r) {
            Auth::Ok(w) if w.admin => Ok(w),
            Auth::Ok(_) => Err(Response::error(403, "administrators only")),
            Auth::Fail(e) => Err(e),
        }
    }

    /// Everything the console shows (no hashes, no secrets).
    pub(super) fn api_admin_state(&self, r: &Request) -> Response {
        let me = match self.admin(r) {
            Ok(w) => w,
            Err(e) => return e,
        };
        let st = self.store();
        let users: Vec<Value> = st
            .users
            .iter()
            .map(|(n, u)| {
                json!({"user": n, "admin": u.admin, "disabled": u.disabled,
                       "groups": u.groups.iter().cloned().collect::<Vec<_>>().join(",")})
            })
            .collect();
        let machines: Vec<Value> = st
            .machines
            .iter()
            .map(|(id, m)| {
                json!({"machine": id, "name": m.name, "address": m.address, "port": m.port,
                       "fingerprint": m.fingerprint})
            })
            .collect();
        let grants: Vec<Value> = st
            .grants
            .iter()
            .map(|g| {
                json!({"subject": g.subject, "machine": g.machine,
                       "perms": g.perms.iter().cloned().collect::<Vec<_>>().join(",")})
            })
            .collect();
        let managers: Vec<Value> = st
            .managers
            .iter()
            .map(|g| json!({"subject": g.subject, "machine": g.machine}))
            .collect();
        let policies: Vec<Value> = st
            .policies
            .iter()
            .flat_map(|(target, p)| {
                p.iter().map(move |(k, v)| {
                    let value = match v {
                        Value::String(s) => s.clone(),
                        Value::Array(a) => a
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(","),
                        other => other.to_string(),
                    };
                    json!({"machine": target, "key": k, "value": value})
                })
            })
            .collect();
        let clients: Vec<Value> = st
            .clients
            .iter()
            .map(|(login, c)| {
                json!({"login": login, "name": c.name, "document": c.document, "id": c.id,
                       "mail": c.mail, "telephone": c.telephone, "blocked": c.blocked})
            })
            .collect();
        Response::json(
            200,
            &json!({
                "me": me.display,
                "server": {
                    "version": env!("CARGO_PKG_VERSION"),
                    "url": self.cfg.issuer,
                    "listen": self.cfg.listen,
                    "networks": self.cfg.allowed_networks.join(", "),
                    "directory": self.cfg.ldap.as_ref().map(|l| l.url.clone()),
                },
                "users": users,
                "groups": st.groups.iter().map(|g| json!({"group": g})).collect::<Vec<_>>(),
                "machines": machines,
                "grants": grants,
                "managers": managers,
                "policies": policies,
                "clients": clients,
            }),
        )
    }

    /// One administrative change.
    pub(super) fn api_admin_action(&self, r: &Request) -> Response {
        let me = match self.admin(r) {
            Ok(w) => w,
            Err(e) => return e,
        };
        let v = match Self::json_body(r) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let action = text(&v, "action").to_owned();
        let _writing = WRITE.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut st) = Store::load(&self.store_path) else {
            return Response::error(500, "could not read the database");
        };
        match apply(&mut st, &me, &action, &v) {
            Ok((reply, target)) => {
                if st.save(&self.store_path).is_err() {
                    return Response::error(500, "could not write the database");
                }
                self.rec(
                    &format!("admin_{action}"),
                    &[
                        ("by", &me.user),
                        ("target", &target),
                        ("ip", &r.peer.to_string()),
                    ],
                );
                Response::json(200, &reply)
            }
            Err(message) => Response::error(400, message),
        }
    }
}
