//! Conexoes salvas (catalogo do cliente).
//!
//! Fica num JSON na pasta de configuracao (`catalog.json`, ao lado do
//! `known_hosts`). A senha so existe nesse arquivo local: no Windows vai
//! cifrada com a DPAPI do usuario; nos demais sistemas o arquivo e 0600
//! (no Android, a pasta privada do app). Exportar e sincronizar com o
//! servidor central nunca leva a senha.

use std::path::PathBuf;

use serde_json::{json, Value};

/// Maximo de conexoes salvas.
pub const MAX: usize = 500;

/// Uma conexao salva.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub host: String,
    pub port: String,
    pub user: String,
    /// `tofu`, `webpki`, `pin`, `ca` ou `none`.
    pub security: String,
    /// Impressao digital (pin) ou caminho do PEM (ca).
    pub tls: String,
    pub files_port: String,
    pub fast: bool,
    pub shared: bool,
    /// So local; vazio = pedir na hora.
    pub password: String,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Entry({}, {}, ***)", self.name, self.host)
    }
}

impl Entry {
    /// Nome para exibir.
    pub fn label(&self) -> String {
        if self.name.trim().is_empty() {
            self.host.clone()
        } else {
            self.name.clone()
        }
    }

    /// Identifica a conexao na lista (nome, senao host e porta).
    pub fn key(&self) -> String {
        if self.name.trim().is_empty() {
            format!("{}|{}", self.host.trim(), self.port.trim()).to_lowercase()
        } else {
            self.name.trim().to_lowercase()
        }
    }

    /// JSON sem a senha (exportar e servidor central).
    pub fn to_public(&self) -> Value {
        json!({
            "name": self.name, "host": self.host, "port": self.port,
            "user": self.user, "security": self.security, "tls": self.tls,
            "files_port": self.files_port, "fast": self.fast, "shared": self.shared,
        })
    }

    /// Le uma conexao (ignora qualquer campo de senha).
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

/// Caminho do catalogo local.
pub fn default_path() -> Option<PathBuf> {
    let kh = openvnc_transport::tls::KnownHosts::default_path()?;
    Some(kh.parent()?.join("catalog.json"))
}

/// Arquivo sugerido para exportar (pasta Downloads).
pub fn export_path() -> String {
    let name = "openvnc-conexoes.json";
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

/// Le o catalogo local (vazio se nao existir ou estiver corrompido).
pub fn load() -> Vec<Entry> {
    let Some(p) = default_path() else {
        return Vec::new();
    };
    let Ok(b) = std::fs::read(&p) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_slice::<Value>(&b) else {
        tracing::warn!("catalogo local invalido: {}", p.display());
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

/// Grava o catalogo local, com as senhas.
pub fn save(entries: &[Entry]) -> anyhow::Result<()> {
    let p = default_path().ok_or_else(|| anyhow::anyhow!("sem pasta de configuracao"))?;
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

/// JSON para exportar (sem senhas).
pub fn export(entries: &[Entry]) -> String {
    let list: Vec<Value> = entries.iter().map(Entry::to_public).collect();
    serde_json::to_string_pretty(&json!({"openvnc_catalog": 1, "entries": list}))
        .unwrap_or_default()
}

/// Le um JSON exportado (objeto com `entries` ou lista pura).
pub fn parse(text: &str) -> Result<Vec<Entry>, String> {
    let v: Value = serde_json::from_str(text.trim()).map_err(|e| format!("JSON invalido: {e}"))?;
    let list = match &v {
        Value::Array(a) => a,
        _ => v
            .get("entries")
            .and_then(Value::as_array)
            .ok_or("JSON sem a lista \"entries\"")?,
    };
    Ok(list.iter().take(MAX).filter_map(Entry::from_json).collect())
}

/// Junta `incoming` em `list`: mesma chave substitui (mantendo a senha
/// local), as novas entram no fim. Devolve quantas entraram ou mudaram.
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

/// Troca a lista pela do servidor central, mantendo as senhas locais das
/// conexoes que continuam nela.
pub fn replace_from_remote(list: &mut Vec<Entry>, remote: Vec<Entry>) {
    let mut old = std::mem::take(list);
    for mut e in remote.into_iter().take(MAX) {
        if let Some(i) = old.iter().position(|x| x.key() == e.key()) {
            e.password = std::mem::take(&mut old[i].password);
        }
        list.push(e);
    }
}

/// Senha guardada: DPAPI do usuario no Windows, texto no arquivo privado
/// nos demais.
mod secret {
    use serde_json::{Map, Value};

    #[cfg(windows)]
    pub fn seal_into(o: &mut Map<String, Value>, pw: &str) {
        match imp::crypt(pw.as_bytes(), true) {
            Ok(b) => {
                let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
                o.insert("password_dpapi".into(), Value::String(hex));
            }
            // sem DPAPI a senha nao e gravada (nunca em texto no Windows)
            Err(e) => tracing::warn!("nao foi possivel cifrar a senha: {e}"),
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

        /// DPAPI do usuario atual (so ele, nesta maquina, consegue abrir).
        pub fn crypt(data: &[u8], enc: bool) -> std::io::Result<Vec<u8>> {
            let input = CRYPT_INTEGER_BLOB {
                cbData: u32::try_from(data.len()).map_err(std::io::Error::other)?,
                pbData: data.as_ptr().cast_mut(),
            };
            let mut out = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };
            // SAFETY: blobs validos durante a chamada; a saida e liberada
            // com LocalFree depois de copiada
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
            Err(std::io::Error::other("DPAPI so existe no Windows"))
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
    fn exportar_nao_leva_senha() {
        let out = export(&[e("PC", "10.0.0.5", "segredo")]);
        assert!(!out.contains("segredo"));
        assert!(!out.contains("password"));
        let back = parse(&out).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].host, "10.0.0.5");
        assert!(back[0].password.is_empty());
    }

    #[test]
    fn importar_ignora_senha_e_entrada_sem_host() {
        let v = parse(r#"[{"name":"a","host":"h","password":"x"},{"name":"b"}]"#).unwrap();
        assert_eq!(v.len(), 1);
        assert!(v[0].password.is_empty());
    }

    #[test]
    fn juntar_mantem_senha_local() {
        let mut l = vec![e("PC", "10.0.0.5", "segredo")];
        let n = merge(&mut l, vec![e("pc", "10.0.0.9", ""), e("Outro", "h", "")]);
        assert_eq!(n, 2);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].host, "10.0.0.9");
        assert_eq!(l[0].password, "segredo");
        replace_from_remote(&mut l, vec![e("Outro", "h2", "")]);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].host, "h2");
    }
}
