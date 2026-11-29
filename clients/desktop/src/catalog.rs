//! Saved connections (client catalog).
//!
//! Stored as JSON in the config folder (`catalog.json`, next to
//! `known_hosts`). The password only exists in this local file, protected as
//! described in `secret` (encrypted on Windows and Android, a 0600 file
//! elsewhere). Exporting and syncing with the central server never carry the
//! password.

use std::path::PathBuf;

use serde_json::{json, Value};

use super::secret;

/// Maximum number of saved connections.
pub const MAX: usize = 500;

/// Error of a save that had to leave a password out.
pub const NOT_ENCRYPTED: &str = "the password could not be encrypted and was not stored";

/// A saved connection.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub host: String,
    pub port: String,
    pub user: String,
    /// `tofu`, `webpki`, `pin`, `ca` or `none`.
    pub security: String,
    /// Fingerprint (pin) or PEM path (ca).
    pub tls: String,
    pub files_port: String,
    pub fast: bool,
    pub shared: bool,
    /// Local only; empty = prompt when connecting.
    pub password: String,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Entry({}, {}, ***)", self.name, self.host)
    }
}

impl Entry {
    /// Display name.
    pub fn label(&self) -> String {
        if self.name.trim().is_empty() {
            self.host.clone()
        } else {
            self.name.clone()
        }
    }

    /// Identifies the connection in the list (name, otherwise host and port).
    pub fn key(&self) -> String {
        if self.name.trim().is_empty() {
            format!("{}|{}", self.host.trim(), self.port.trim()).to_lowercase()
        } else {
            self.name.trim().to_lowercase()
        }
    }

    /// JSON without the password (export and central server).
    pub fn to_public(&self) -> Value {
        json!({
            "name": self.name, "host": self.host, "port": self.port,
            "user": self.user, "security": self.security, "tls": self.tls,
            "files_port": self.files_port, "fast": self.fast, "shared": self.shared,
        })
    }

    /// Reads a connection (ignores any password field).
    pub fn from_json(v: &Value) -> Option<Entry> {
        let o = v.as_object()?;
        let s = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .map(|s| s.chars().take(512).collect::<String>())
                .unwrap_or_default()
        };
        let b = |k: &str, d: bool| o.get(k).and_then(Value::as_bool).unwrap_or(d);
        let e = Entry {
            name: s("name"),
            host: s("host"),
            port: s("port"),
            user: s("user"),
            security: s("security"),
            tls: s("tls"),
            files_port: s("files_port"),
            fast: b("fast", false),
            shared: b("shared", true),
            password: String::new(),
        };
        (!e.host.trim().is_empty()).then_some(e)
    }
}

/// Path of the local catalog.
pub fn default_path() -> Option<PathBuf> {
    let kh = openvnc_transport::tls::KnownHosts::default_path()?;
    Some(kh.parent()?.join("catalog.json"))
}

/// Suggested export file (Downloads folder).
pub fn export_path() -> String {
    download_path("openvnc-connections.json")
}

/// A file in the Downloads folder of this device.
pub fn download_path(name: &str) -> String {
    if cfg!(target_os = "android") {
        return format!("/storage/emulated/0/Download/{name}");
    }
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    match home {
        Some(h) => PathBuf::from(h)
            .join("Downloads")
            .join(name)
            .display()
            .to_string(),
        None => name.to_owned(),
    }
}

/// Reads the local catalog (empty if missing or corrupted).
pub fn load() -> Vec<Entry> {
    let Some(p) = default_path() else {
        return Vec::new();
    };
    let Ok(b) = std::fs::read(&p) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_slice::<Value>(&b) else {
        tracing::warn!("invalid local catalog: {}", p.display());
        return Vec::new();
    };
    let list = v.get("entries").and_then(Value::as_array);
    let mut legacy = false;
    let entries: Vec<Entry> = list
        .into_iter()
        .flatten()
        .take(MAX)
        .filter_map(|j| {
            let mut e = Entry::from_json(j)?;
            legacy |= secret::is_legacy_plain(j);
            e.password = secret::read(j);
            Some(e)
        })
        .collect();
    // encrypt passwords that an older version stored in plain text, but only if
    // all of them can be encrypted, so that none is lost
    let sealable = || {
        entries
            .iter()
            .filter(|e| !e.password.is_empty())
            .all(|e| secret::seal_into(&mut serde_json::Map::new(), &e.password))
    };
    if legacy && sealable() {
        if let Err(e) = save(&entries) {
            tracing::warn!("could not encrypt the stored passwords: {e:#}");
        }
    }
    entries
}

/// Writes the local catalog, with the passwords. Fails after writing if a
/// password could not be encrypted (it is left out of the file).
pub fn save(entries: &[Entry]) -> anyhow::Result<()> {
    let p = default_path().ok_or_else(|| anyhow::anyhow!("no config folder"))?;
    let mut lost = false;
    let list: Vec<Value> = entries
        .iter()
        .take(MAX)
        .map(|e| {
            let mut v = e.to_public();
            if !e.password.is_empty() {
                if let Some(o) = v.as_object_mut() {
                    lost |= !secret::seal_into(o, &e.password);
                }
            }
            v
        })
        .collect();
    write_file(&p, &json!({"version": 1, "entries": list}))?;
    anyhow::ensure!(!lost, NOT_ENCRYPTED);
    Ok(())
}

/// Replaces a private JSON file atomically, creating its folder.
pub fn write_file(p: &std::path::Path, v: &Value) -> anyhow::Result<()> {
    let body = serde_json::to_vec_pretty(v)?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension("tmp");
    write_private(&tmp, &body)?;
    std::fs::rename(&tmp, p)?;
    Ok(())
}

#[cfg(unix)]
fn write_private(p: &std::path::Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(p)?;
    f.write_all(body)
}

#[cfg(not(unix))]
fn write_private(p: &std::path::Path, body: &[u8]) -> std::io::Result<()> {
    std::fs::write(p, body)
}

/// JSON for export (no passwords).
pub fn export(entries: &[Entry]) -> String {
    let list: Vec<Value> = entries.iter().map(Entry::to_public).collect();
    serde_json::to_string_pretty(&json!({"openvnc_catalog": 1, "entries": list}))
        .unwrap_or_default()
}

/// Reads an exported JSON (object with `entries` or a bare list).
pub fn parse(text: &str) -> Result<Vec<Entry>, String> {
    let v: Value = serde_json::from_str(text.trim()).map_err(|e| format!("invalid JSON: {e}"))?;
    let list = match &v {
        Value::Array(a) => a,
        _ => v
            .get("entries")
            .and_then(Value::as_array)
            .ok_or("JSON without the \"entries\" list")?,
    };
    Ok(list.iter().take(MAX).filter_map(Entry::from_json).collect())
}

/// Merges `incoming` into `list`: the same key replaces (keeping the local
/// password), new ones go at the end. Returns how many were added or changed.
pub fn merge(list: &mut Vec<Entry>, incoming: Vec<Entry>) -> usize {
    let mut n = 0;
    for mut e in incoming {
        let full = list.len() >= MAX;
        match list.iter_mut().find(|x| x.key() == e.key()) {
            Some(x) => {
                e.password = x.password.clone();
                if *x != e {
                    n += 1;
                    *x = e;
                }
            }
            None if !full => {
                list.push(e);
                n += 1;
            }
            None => {}
        }
    }
    n
}

/// Replaces the list with the central server's, keeping the local passwords of
/// the connections that remain in it.
pub fn replace_from_remote(list: &mut Vec<Entry>, remote: Vec<Entry>) {
    let mut old = std::mem::take(list);
    for mut e in remote.into_iter().take(MAX) {
        if let Some(i) = old.iter().position(|x| x.key() == e.key()) {
            e.password = std::mem::take(&mut old[i].password);
        }
        list.push(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(name: &str, host: &str, pw: &str) -> Entry {
        Entry {
            name: name.into(),
            host: host.into(),
            password: pw.into(),
            shared: true,
            ..Default::default()
        }
    }

    #[test]
    fn export_omits_password() {
        let out = export(&[e("PC", "10.0.0.5", "secret")]);
        assert!(!out.contains("secret"));
        assert!(!out.contains("password"));
        let back = parse(&out).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].host, "10.0.0.5");
        assert!(back[0].password.is_empty());
    }

    #[test]
    fn import_ignores_password_and_entry_without_host() {
        let v = parse(r#"[{"name":"a","host":"h","password":"x"},{"name":"b"}]"#).unwrap();
        assert_eq!(v.len(), 1);
        assert!(v[0].password.is_empty());
    }

    #[test]
    fn merge_keeps_local_password() {
        let mut l = vec![e("PC", "10.0.0.5", "secret")];
        let n = merge(&mut l, vec![e("pc", "10.0.0.9", ""), e("Other", "h", "")]);
        assert_eq!(n, 2);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].host, "10.0.0.9");
        assert_eq!(l[0].password, "secret");
        replace_from_remote(&mut l, vec![e("Other", "h2", "")]);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].host, "h2");
    }
}
