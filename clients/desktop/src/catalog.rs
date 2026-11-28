//! Saved connections (client catalog).
//!
//! Stored as JSON in the config folder (`catalog.json`, next to
//! `known_hosts`). The password only exists in this local file: on Windows it is
//! encrypted with the user's DPAPI; on other systems the file is 0600
//! (on Android, the app's private folder). Exporting and syncing with the
//! central server never carry the password.

use std::path::PathBuf;

use serde_json::{json, Value};

/// Maximum number of saved connections.
pub const MAX: usize = 500;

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
    let name = "openvnc-connections.json";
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
    list.into_iter()
        .flatten()
        .take(MAX)
        .filter_map(|j| {
            let mut e = Entry::from_json(j)?;
            if let Some(h) = j.get("password_dpapi").and_then(Value::as_str) {
                e.password = secret::open(h).unwrap_or_default();
            } else if let Some(pw) = j.get("password").and_then(Value::as_str) {
                e.password = pw.to_owned();
            }
            Some(e)
        })
        .collect()
}

/// Writes the local catalog, with the passwords.
pub fn save(entries: &[Entry]) -> anyhow::Result<()> {
    let p = default_path().ok_or_else(|| anyhow::anyhow!("no config folder"))?;
    let list: Vec<Value> = entries
        .iter()
        .take(MAX)
        .map(|e| {
            let mut v = e.to_public();
            if !e.password.is_empty() {
                if let Some(o) = v.as_object_mut() {
                    secret::seal_into(o, &e.password);
                }
            }
            v
        })
        .collect();
    let body = serde_json::to_vec_pretty(&json!({"version": 1, "entries": list}))?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension("tmp");
    write_private(&tmp, &body)?;
    std::fs::rename(&tmp, &p)?;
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

/// Stored password: the user's DPAPI on Windows, plain text in the private file
/// elsewhere.
mod secret {
    use serde_json::{Map, Value};

    #[cfg(windows)]
    pub fn seal_into(o: &mut Map<String, Value>, pw: &str) {
        match imp::crypt(pw.as_bytes(), true) {
            Ok(b) => {
                let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
                o.insert("password_dpapi".into(), Value::String(hex));
            }
            // without DPAPI the password is not written (never as plain text on Windows)
            Err(e) => tracing::warn!("could not encrypt the password: {e}"),
        }
    }

    #[cfg(not(windows))]
    pub fn seal_into(o: &mut Map<String, Value>, pw: &str) {
        o.insert("password".into(), Value::String(pw.to_owned()));
    }

    pub fn open(hex: &str) -> Option<String> {
        let hex = hex.trim();
        if hex.len() % 2 != 0 {
            return None;
        }
        let raw = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        String::from_utf8(imp::crypt(&raw, false).ok()?).ok()
    }

    #[cfg(windows)]
    #[allow(unsafe_code)]
    mod imp {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        /// Current user's DPAPI (only that user, on this machine, can open it).
        pub fn crypt(data: &[u8], enc: bool) -> std::io::Result<Vec<u8>> {
            let input = CRYPT_INTEGER_BLOB {
                cbData: u32::try_from(data.len()).map_err(std::io::Error::other)?,
                pbData: data.as_ptr().cast_mut(),
            };
            let mut out = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };
            // SAFETY: blobs are valid during the call; the output is freed
            // with LocalFree after being copied
            unsafe {
                let ok = if enc {
                    CryptProtectData(
                        &input,
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                        CRYPTPROTECT_UI_FORBIDDEN,
                        &mut out,
                    )
                } else {
                    CryptUnprotectData(
                        &input,
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                        CRYPTPROTECT_UI_FORBIDDEN,
                        &mut out,
                    )
                };
                if ok == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
                LocalFree(out.pbData.cast());
                Ok(v)
            }
        }
    }

    #[cfg(not(windows))]
    mod imp {
        pub fn crypt(_: &[u8], _: bool) -> std::io::Result<Vec<u8>> {
            Err(std::io::Error::other("DPAPI only exists on Windows"))
        }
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
