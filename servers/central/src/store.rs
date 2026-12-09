//! Central server database: a JSON file written atomically
//! (temporary file + rename). The admin CLI writes it; the server
//! reloads it when the file changes.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Known permissions.
pub const PERMS: [&str; 4] = ["view", "control", "files", "clipboard"];

/// User.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct User {
    /// Hash Argon2id (PHC).
    pub hash: String,
    /// Groups.
    #[serde(default)]
    pub groups: BTreeSet<String>,
    /// Disabled (does not authenticate).
    #[serde(default)]
    pub disabled: bool,
    /// Administrator (reads the central audit log).
    #[serde(default)]
    pub admin: bool,
}

/// Registered machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Machine {
    /// Display name.
    pub name: String,
    /// Host or IP.
    pub address: String,
    /// Native protocol port.
    pub port: u16,
    /// Fingerprint of the server certificate.
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// SHA-256 (hex) of the machine secret.
    pub secret_sha256: String,
}

/// Access grant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Grant {
    /// `user:<name>` or `group:<name>`.
    pub subject: String,
    /// Machine id.
    pub machine: String,
    /// Permissions.
    pub perms: BTreeSet<String>,
    /// Overrides the server's `ask_before_accept`.
    #[serde(default)]
    pub ask: Option<bool>,
}

/// Who may manage a machine (open its settings and stop its server) by
/// signing in to the central server. Kept apart from [`Grant`]: managing never
/// gives access to the screen and never goes in a ticket.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManageGrant {
    /// `user:<name>` or `group:<name>`.
    pub subject: String,
    /// Machine id, or [`ALL_MACHINES`].
    pub machine: String,
}

/// Target of a manage grant or a policy that covers every machine.
pub const ALL_MACHINES: &str = "*";

/// Effective permissions of a user on a machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    /// Union of the permissions (always includes `view`).
    pub perms: Vec<String>,
    /// `Some(true)` if any grant requires approval.
    pub ask: Option<bool>,
}

/// Registration data of a person who connects, by login (`alice` or
/// `maria@corp.local`). Personal data: never written to the logs.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Client {
    /// Full name.
    #[serde(default)]
    pub name: String,
    /// Identity document.
    #[serde(default)]
    pub document: String,
    /// Registration code.
    #[serde(default)]
    pub id: String,
    /// E-mail.
    #[serde(default)]
    pub mail: String,
    /// Telephone.
    #[serde(default)]
    pub telephone: String,
    /// Refused, and open sessions are closed.
    #[serde(default)]
    pub blocked: bool,
}

/// Orders to the machines.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Control {
    /// Bumped to disconnect everyone.
    #[serde(default)]
    pub kick: u64,
    /// Bumped to make everyone sign in again.
    #[serde(default)]
    pub renew: u64,
    /// UNIX time when the last renewal takes effect.
    #[serde(default)]
    pub renew_at: u64,
    /// Text shown until then.
    #[serde(default)]
    pub message: Option<String>,
}

/// Full database.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Store {
    /// Users by name.
    #[serde(default)]
    pub users: BTreeMap<String, User>,
    /// Existing groups.
    #[serde(default)]
    pub groups: BTreeSet<String>,
    /// Machines by id.
    #[serde(default)]
    pub machines: BTreeMap<String, Machine>,
    /// Grants.
    #[serde(default)]
    pub grants: Vec<Grant>,
    /// Registered clients by login.
    #[serde(default)]
    pub clients: BTreeMap<String, Client>,
    /// Orders to the machines.
    #[serde(default)]
    pub control: Control,
    /// Who may manage which machine.
    #[serde(default)]
    pub managers: Vec<ManageGrant>,
    /// Settings imposed on the machines, by machine id or [`ALL_MACHINES`]
    /// (checked with `openvnc_security::policy`).
    #[serde(default)]
    pub policies: BTreeMap<String, openvnc_security::policy::Policy>,
}

/// Writes `data` to `p` atomically. `private`: 0600 on Unix.
pub fn write_atomic(p: &Path, data: &[u8], private: bool) -> Result<()> {
    let dir = p.parent().filter(|d| !d.as_os_str().is_empty());
    if let Some(d) = dir {
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension(format!("tmp{}", std::process::id()));
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        let mut f = o
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, p).with_context(|| format!("replacing {}", p.display()))?;
    Ok(())
}

/// SHA-256 in hex.
pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Accepted name for a user, group or machine.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
}

/// Canonical AD identity: `user@domain`, lowercase.
pub fn is_ad_identity(s: &str) -> bool {
    valid_name(s)
        && s.split_once('@')
            .is_some_and(|(u, d)| !u.is_empty() && d.contains('.') && !d.contains('@'))
        && !s.bytes().any(|b| b.is_ascii_uppercase())
}

/// Parses `view,control,...`.
pub fn parse_perms(s: &str) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for p in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if !PERMS.contains(&p) {
            bail!("unknown permission: {p} (use {})", PERMS.join(","));
        }
        out.insert(p.to_owned());
    }
    if out.is_empty() {
        bail!("no permission given");
    }
    Ok(out)
}

impl Store {
    /// Reads `p` (missing: empty database).
    pub fn load(p: &Path) -> Result<Self> {
        match std::fs::read(p) {
            Ok(b) => serde_json::from_slice(&b)
                .with_context(|| format!("invalid database: {}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Store::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes atomically.
    pub fn save(&self, p: &Path) -> Result<()> {
        let mut b = serde_json::to_vec_pretty(self)?;
        b.push(b'\n');
        write_atomic(p, &b, true)
    }

    /// Whether the login is blocked.
    pub fn blocked(&self, login: &str) -> bool {
        self.clients.get(login).is_some_and(|c| c.blocked)
    }

    /// Effective permissions: union of the grants of the user and of their
    /// groups. `None`: no access (or missing/disabled user or machine).
    pub fn effective(&self, user: &str, machine: &str) -> Option<Effective> {
        self.users.get(user).filter(|u| !u.disabled)?;
        self.effective_for(user, &self.groups_of(user), machine)
    }

    /// Effective permissions of an already authenticated identity (local or
    /// AD) with its central groups. Groups that do not exist in the database
    /// are ignored.
    pub fn effective_for(&self, user: &str, groups: &[String], machine: &str) -> Option<Effective> {
        self.machines.get(machine)?;
        let mut perms: BTreeSet<String> = BTreeSet::new();
        let mut ask = None;
        let mut any = false;
        for g in self.grants.iter().filter(|g| g.machine == machine) {
            let hit = match g.subject.split_once(':') {
                Some(("user", n)) => n == user,
                Some(("group", n)) => groups.iter().any(|g| g == n) && self.groups.contains(n),
                _ => false,
            };
            if !hit {
                continue;
            }
            any = true;
            perms.extend(g.perms.iter().cloned());
            ask = match (ask, g.ask) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (a, None) => a,
                (_, b) => b,
            };
        }
        if !any {
            return None;
        }
        // any permission implies viewing the screen
        perms.insert("view".into());
        Some(Effective {
            perms: PERMS
                .iter()
                .filter(|p| perms.contains(**p))
                .map(|p| (*p).to_owned())
                .collect(),
            ask,
        })
    }

    /// Valid groups of the user.
    pub fn groups_of(&self, user: &str) -> Vec<String> {
        self.users
            .get(user)
            .map(|u| {
                u.groups
                    .iter()
                    .filter(|g| self.groups.contains(*g))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Checks a machine secret (constant time hash comparison).
    pub fn machine_secret_ok(&self, id: &str, secret: &str) -> bool {
        let Some(m) = self.machines.get(id) else {
            return false;
        };
        let got = sha256_hex(secret.as_bytes());
        let want = m.secret_sha256.as_bytes();
        got.len() == want.len() && got.bytes().zip(want).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }

    /// Whether `user` (with its central groups) may manage `machine`.
    /// The machine must exist.
    pub fn can_manage_for(&self, user: &str, groups: &[String], machine: &str) -> bool {
        self.machines.contains_key(machine)
            && self.managers.iter().any(|m| {
                (m.machine == machine || m.machine == ALL_MACHINES)
                    && match m.subject.split_once(':') {
                        Some(("user", n)) => n == user,
                        Some(("group", n)) => {
                            groups.iter().any(|g| g == n) && self.groups.contains(n)
                        }
                        _ => false,
                    }
            })
    }

    /// Like [`Store::can_manage_for`] for a local user (disabled: never).
    pub fn can_manage(&self, user: &str, machine: &str) -> bool {
        self.users.get(user).is_some_and(|u| !u.disabled)
            && self.can_manage_for(user, &self.groups_of(user), machine)
    }

    /// Lets `subject` manage `machine` (or every machine with `*`).
    pub fn grant_manage(&mut self, subject: &str, machine: &str) -> Result<()> {
        self.check_subject(subject)?;
        if machine != ALL_MACHINES && !self.machines.contains_key(machine) {
            bail!("machine does not exist: {machine}");
        }
        let g = ManageGrant {
            subject: subject.to_owned(),
            machine: machine.to_owned(),
        };
        if !self.managers.contains(&g) {
            self.managers.push(g);
        }
        Ok(())
    }

    /// Removes what refers to a deleted user or group (`user:x`, `group:x`).
    pub fn forget_subject(&mut self, subject: &str) {
        self.grants.retain(|g| g.subject != subject);
        self.managers.retain(|g| g.subject != subject);
    }

    /// Removes what refers to a deleted machine.
    pub fn forget_machine(&mut self, id: &str) {
        self.grants.retain(|g| g.machine != id);
        self.managers.retain(|g| g.machine != id);
        self.policies.remove(id);
    }

    /// Settings for `machine`: those for every machine, then its own on top.
    pub fn policy_for(&self, machine: &str) -> openvnc_security::policy::Policy {
        let mut p = self.policies.get(ALL_MACHINES).cloned().unwrap_or_default();
        if let Some(own) = self.policies.get(machine) {
            p.extend(own.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        // a value stored by hand that is no longer accepted is not sent
        p.retain(|k, v| openvnc_security::policy::check(k, v).is_ok());
        p
    }

    /// Sets `key` in the policy of `target` (machine id or `*`).
    pub fn set_policy(&mut self, target: &str, key: &str, value: serde_json::Value) -> Result<()> {
        if target != ALL_MACHINES && !self.machines.contains_key(target) {
            bail!("machine does not exist: {target}");
        }
        openvnc_security::policy::check(key, &value).map_err(anyhow::Error::msg)?;
        self.policies
            .entry(target.to_owned())
            .or_default()
            .insert(key.to_owned(), value);
        Ok(())
    }

    /// Removes `key` from the policy of `target`. Returns whether it was set.
    pub fn unset_policy(&mut self, target: &str, key: &str) -> bool {
        let Some(p) = self.policies.get_mut(target) else {
            return false;
        };
        let had = p.remove(key).is_some();
        if p.is_empty() {
            self.policies.remove(target);
        }
        had
    }

    fn check_subject(&self, subject: &str) -> Result<()> {
        match subject.split_once(':') {
            Some(("user", n)) if self.users.contains_key(n) => Ok(()),
            // AD identity (`user@domain`): not stored in `users`
            Some(("user", n)) if is_ad_identity(n) => Ok(()),
            Some(("group", n)) if self.groups.contains(n) => Ok(()),
            _ => bail!("subject does not exist: {subject}"),
        }
    }

    /// Adds or replaces the grant of `subject` on `machine`.
    pub fn grant(
        &mut self,
        subject: &str,
        machine: &str,
        perms: BTreeSet<String>,
        ask: Option<bool>,
    ) -> Result<()> {
        self.check_subject(subject)?;
        if !self.machines.contains_key(machine) {
            bail!("machine does not exist: {machine}");
        }
        self.grants
            .retain(|g| !(g.subject == subject && g.machine == machine));
        self.grants.push(Grant {
            subject: subject.to_owned(),
            machine: machine.to_owned(),
            perms,
            ask,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Store {
        let mut s = Store::default();
        s.groups.insert("support".into());
        s.users.insert(
            "alice".into(),
            User {
                hash: openvnc_security::passhash::hash("alice-password").unwrap(),
                groups: ["support".to_string()].into(),
                ..User::default()
            },
        );
        s.users.insert("bob".into(), User::default());
        s.machines.insert(
            "pc-01".into(),
            Machine {
                name: "PC 01".into(),
                address: "10.0.0.1".into(),
                port: 5902,
                fingerprint: None,
                secret_sha256: sha256_hex(b"machine-secret"),
            },
        );
        s
    }

    #[test]
    fn union_of_permissions_and_groups() {
        let mut s = base();
        assert_eq!(s.effective("alice", "pc-01"), None);
        s.grant(
            "group:support",
            "pc-01",
            parse_perms("control").unwrap(),
            None,
        )
        .unwrap();
        s.grant(
            "user:alice",
            "pc-01",
            parse_perms("files").unwrap(),
            Some(true),
        )
        .unwrap();
        let e = s.effective("alice", "pc-01").unwrap();
        assert_eq!(e.perms, vec!["view", "control", "files"]);
        assert_eq!(e.ask, Some(true));
        assert_eq!(s.effective("bob", "pc-01"), None);
        // rewriting the grant replaces it
        s.grant("user:alice", "pc-01", parse_perms("view").unwrap(), None)
            .unwrap();
        assert_eq!(s.effective("alice", "pc-01").unwrap().ask, None);
        // a disabled user loses everything
        s.users.get_mut("alice").unwrap().disabled = true;
        assert_eq!(s.effective("alice", "pc-01"), None);
        assert!(s
            .grant("user:zeca", "pc-01", parse_perms("view").unwrap(), None)
            .is_err());
        assert!(parse_perms("view,root").is_err());
        // AD identity: direct grant and groups coming from the mapping
        s.grant(
            "user:maria@corp.local",
            "pc-01",
            parse_perms("clipboard").unwrap(),
            None,
        )
        .unwrap();
        assert!(s
            .grant(
                "user:Maria@Corp.local",
                "pc-01",
                parse_perms("view").unwrap(),
                None
            )
            .is_err());
        let e = s.effective_for("maria@corp.local", &[], "pc-01").unwrap();
        assert_eq!(e.perms, vec!["view", "clipboard"]);
        let e = s
            .effective_for(
                "jose@corp.local",
                &["support".into(), "ghost".into()],
                "pc-01",
            )
            .unwrap();
        assert_eq!(e.perms, vec!["view", "control"]);
        assert_eq!(
            s.effective_for("jose@corp.local", &["ghost".into()], "pc-01"),
            None
        );
        assert_eq!(s.effective_for("maria@corp.local", &[], "pc-99"), None);
        assert!(parse_perms("").is_err());
    }

    #[test]
    fn managing_is_apart_from_screen_access() {
        let mut s = base();
        s.machines.insert(
            "pc-02".into(),
            Machine {
                name: "PC 02".into(),
                address: "10.0.0.2".into(),
                port: 5902,
                fingerprint: None,
                secret_sha256: sha256_hex(b"other"),
            },
        );
        assert!(!s.can_manage("alice", "pc-01"));
        s.grant_manage("user:alice", "pc-01").unwrap();
        s.grant_manage("user:alice", "pc-01").unwrap();
        assert_eq!(s.managers.len(), 1, "no duplicates");
        assert!(s.can_manage("alice", "pc-01"));
        assert!(!s.can_manage("alice", "pc-02"));
        // managing gives no screen access and no ticket permission
        assert_eq!(s.effective("alice", "pc-01"), None);
        // group on every machine, AD identity with groups from the mapping
        s.grant_manage("group:support", ALL_MACHINES).unwrap();
        assert!(s.can_manage("alice", "pc-02"));
        assert!(!s.can_manage("bob", "pc-02"));
        assert!(s.can_manage_for("jose@corp.local", &["support".into()], "pc-02"));
        assert!(!s.can_manage_for("jose@corp.local", &["ghost".into()], "pc-02"));
        assert!(!s.can_manage_for("jose@corp.local", &["support".into()], "pc-99"));
        s.grant_manage("user:maria@corp.local", "pc-02").unwrap();
        assert!(s.can_manage_for("maria@corp.local", &[], "pc-02"));
        assert!(s.grant_manage("user:zeca", "pc-01").is_err());
        assert!(s.grant_manage("group:support", "pc-99").is_err());
        // a disabled local user loses it
        s.users.get_mut("alice").unwrap().disabled = true;
        assert!(!s.can_manage("alice", "pc-01"));
        // deleting the subject or the machine removes the grants
        s.forget_subject("group:support");
        assert!(!s.can_manage_for("jose@corp.local", &["support".into()], "pc-02"));
        s.forget_machine("pc-02");
        assert!(s.managers.iter().all(|m| m.machine != "pc-02"));
    }

    #[test]
    fn policy_for_every_machine_and_per_machine() {
        use serde_json::json;
        let mut s = base();
        assert!(s.policy_for("pc-01").is_empty());
        s.set_policy(ALL_MACHINES, "view_only", json!(true))
            .unwrap();
        s.set_policy(ALL_MACHINES, "idle_timeout_secs", json!(600))
            .unwrap();
        s.set_policy("pc-01", "view_only", json!(false)).unwrap();
        let p = s.policy_for("pc-01");
        assert_eq!(p["view_only"], json!(false), "the machine wins");
        assert_eq!(p["idle_timeout_secs"], json!(600));
        assert!(s
            .set_policy("pc-01", "auth_command", json!(["sh"]))
            .is_err());
        assert!(s.set_policy("pc-01", "max_clients", json!(0)).is_err());
        assert!(s.set_policy("pc-99", "view_only", json!(true)).is_err());
        // a bad value written by hand is never sent
        s.policies
            .get_mut("pc-01")
            .unwrap()
            .insert("listen".into(), json!("0.0.0.0:5900"));
        assert!(!s.policy_for("pc-01").contains_key("listen"));
        assert!(s.unset_policy("pc-01", "view_only"));
        assert!(s.unset_policy("pc-01", "listen"));
        assert!(!s.policies.contains_key("pc-01"));
        assert!(!s.unset_policy("pc-01", "view_only"));
        s.set_policy("pc-01", "lan_only", json!(true)).unwrap();
        s.forget_machine("pc-01");
        assert!(!s.policies.contains_key("pc-01"));
        // an older database without the new fields still loads
        let old: Store = serde_json::from_str(r#"{"users": {}, "grants": []}"#).unwrap();
        assert!(old.managers.is_empty() && old.policies.is_empty());
    }

    #[test]
    fn writes_atomically_and_reads_back() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("store.json");
        assert!(Store::load(&p).unwrap().users.is_empty());
        let s = base();
        s.save(&p).unwrap();
        let t = Store::load(&p).unwrap();
        assert!(openvnc_security::passhash::verify(
            b"alice-password",
            &t.users["alice"].hash
        ));
        assert!(!openvnc_security::passhash::verify(
            b"wrong",
            &t.users["alice"].hash
        ));
        assert!(t.machine_secret_ok("pc-01", "machine-secret"));
        assert!(!t.machine_secret_ok("pc-01", "other"));
        assert!(!t.machine_secret_ok("pc-02", "machine-secret"));
        // database text contains neither the password nor the secret
        let raw = std::fs::read_to_string(&p).unwrap();
        assert!(!raw.contains("alice-password") && !raw.contains("machine-secret"));
        assert!(valid_name("pc-01") && !valid_name("a b") && !valid_name(""));
    }
}
