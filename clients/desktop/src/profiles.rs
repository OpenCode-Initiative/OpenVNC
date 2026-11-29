//! Saved company directory (Active Directory) sign-in profiles.
//!
//! Stored in `profiles.json` next to the saved connections. A profile is never
//! exported or sent anywhere, and it only holds the password if the user asked
//! to keep it (see `secret` for how it is protected).

use std::path::PathBuf;

use serde_json::{json, Value};

use super::catalog;
use super::secret;

/// Maximum number of profiles.
pub const MAX: usize = 50;

/// How to sign in to a central server.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub url: String,
    /// PEM path; empty = system certificates.
    pub ca: String,
    /// Empty = session account or typed at sign-in.
    pub user: String,
    /// Empty = typed at sign-in.
    pub password: String,
    /// Machine id offered after the sign-in; empty = none.
    pub machine: String,
    /// Display name of that machine.
    pub machine_name: String,
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Profile({}, {}, ***)", self.name, self.url)
    }
}

impl Profile {
    /// Display name.
    pub fn label(&self) -> String {
        if !self.name.trim().is_empty() {
            self.name.clone()
        } else if self.user.trim().is_empty() {
            self.url.clone()
        } else {
            format!("{} @ {}", self.user, self.url)
        }
    }

    /// Identifies the profile in the list (name, otherwise user and server).
    pub fn key(&self) -> String {
        if self.name.trim().is_empty() {
            format!("{}|{}", self.user.trim(), self.url.trim()).to_lowercase()
        } else {
            self.name.trim().to_lowercase()
        }
    }

    fn from_json(v: &Value) -> Option<Profile> {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(|s| s.chars().take(512).collect::<String>())
                .unwrap_or_default()
        };
        let p = Profile {
            name: s("name"),
            url: s("url"),
            ca: s("ca"),
            user: s("user"),
            password: secret::read(v),
            machine: s("machine"),
            machine_name: s("machine_name"),
        };
        (!p.url.trim().is_empty()).then_some(p)
    }
}

fn default_path() -> Option<PathBuf> {
    Some(catalog::default_path()?.with_file_name("profiles.json"))
}

/// Reads the profiles (empty if missing or corrupted).
pub fn load() -> Vec<Profile> {
    let Some(p) = default_path() else {
        return Vec::new();
    };
    let Ok(b) = std::fs::read(&p) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_slice::<Value>(&b) else {
        tracing::warn!("invalid profiles file: {}", p.display());
        return Vec::new();
    };
    v.get("profiles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX)
        .filter_map(Profile::from_json)
        .collect()
}

/// Writes the profiles. Fails after writing if a password could not be
/// encrypted (it is left out of the file).
pub fn save(list: &[Profile]) -> anyhow::Result<()> {
    let p = default_path().ok_or_else(|| anyhow::anyhow!("no config folder"))?;
    let mut lost = false;
    let items: Vec<Value> = list
        .iter()
        .take(MAX)
        .map(|x| {
            let mut v = json!({
                "name": x.name, "url": x.url, "ca": x.ca, "user": x.user,
                "machine": x.machine, "machine_name": x.machine_name,
            });
            if !x.password.is_empty() {
                if let Some(o) = v.as_object_mut() {
                    lost |= !secret::seal_into(o, &x.password);
                }
            }
            v
        })
        .collect();
    catalog::write_file(&p, &json!({"version": 1, "profiles": items}))?;
    anyhow::ensure!(!lost, catalog::NOT_ENCRYPTED);
    Ok(())
}
