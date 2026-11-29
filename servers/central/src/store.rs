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

    /// Adds or replaces the grant of `subject` on `machine`.
    pub fn grant(
        &mut self,
        subject: &str,
        machine: &str,
        perms: BTreeSet<String>,
        ask: Option<bool>,
    ) -> Result<()> {
        match subject.split_once(':') {
            Some(("user", n)) if self.users.contains_key(n) => {}
            // AD identity (`user@domain`): not stored in `users`
            Some(("user", n)) if is_ad_identity(n) => {}
            Some(("group", n)) if self.groups.contains(n) => {}
            _ => bail!("subject does not exist: {subject}"),
        }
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
