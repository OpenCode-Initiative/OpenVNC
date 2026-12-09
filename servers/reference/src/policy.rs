//! Settings imposed by the central server (`central_policy = true`).
//!
//! At start the server asks the central server for its settings (falling back
//! to the last copy saved in `<state_dir>/central-policy.json` when the central
//! server cannot be reached) and lays them over its own file. Only the keys
//! listed in `openvnc_security::policy::KEYS` can come from the central
//! server; anything else is dropped. If the result is not a valid
//! configuration, the central settings are ignored and the file is used as it
//! is.
//!
//! A thread asks again every minute. When the settings change, the copy is
//! saved and the change audited; the service helper restarts itself when no
//! one is connected (the service relaunches it with the new settings), any
//! other process logs that a restart applies them.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use openvnc_security::audit::AuditLog;
use openvnc_security::central::Central;
use openvnc_security::policy;
pub use openvnc_security::policy::Policy;
use serde_json::Value;

use crate::config::Config;

/// File holding the last settings received.
pub const CACHE: &str = "central-policy.json";

/// How often the central server is asked again.
const EVERY: Duration = Duration::from_secs(60);

/// Path of the saved copy for this configuration.
pub fn cache_path(cfg: &Config) -> PathBuf {
    cfg.state_dir().join(CACHE)
}

/// Last settings saved (checked again: the file may have been edited).
pub fn load_cache(path: &Path) -> Option<Policy> {
    let text = std::fs::read_to_string(path).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    Some(policy::clean(&v).0)
}

/// Saves the settings received (write then rename: never half a file).
pub fn save_cache(path: &Path, p: &Policy) -> std::io::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(p)?)?;
    std::fs::rename(&tmp, path)
}

fn to_toml(v: &Value) -> Option<toml::Value> {
    Some(match v {
        Value::Bool(b) => toml::Value::Boolean(*b),
        Value::Number(n) => toml::Value::Integer(n.as_i64()?),
        Value::String(s) => toml::Value::String(s.clone()),
        Value::Array(a) => toml::Value::Array(a.iter().map(to_toml).collect::<Option<_>>()?),
        _ => return None,
    })
}

/// The configuration file `text` with the central settings on top.
pub fn overlay(text: &str, p: &Policy) -> anyhow::Result<Config> {
    let mut table: toml::Table = toml::from_str(text).context("configuration")?;
    for (k, v) in p {
        // checked again here: only allowed keys with valid values
        if policy::check(k, v).is_ok() {
            if let Some(t) = to_toml(v) {
                table.insert(k.clone(), t);
            }
        }
    }
    Ok(table.try_into()?)
}

fn client(cfg: &Config) -> anyhow::Result<(Central, String, String)> {
    let (Some(url), Some(id)) = (&cfg.central_url, &cfg.central_machine_id) else {
        anyhow::bail!("central_policy requires central_url and central_machine_id");
    };
    let secret = cfg
        .central_secret()
        .context("central_policy requires central_secret")?;
    let ca = match &cfg.oidc_ca {
        Some(p) => Some(std::fs::read(p).with_context(|| format!("reading {}", p.display()))?),
        None => None,
    };
    let c = Central::new(url, ca.as_deref()).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok((c, id.clone(), secret))
}

/// Settings for this machine at start: from the central server, or the saved
/// copy. `None` when there are none.
pub fn at_start(cfg: &Config) -> Option<Policy> {
    let path = cache_path(cfg);
    let fetched = client(cfg)
        .and_then(|(c, id, secret)| c.policy(&id, &secret).map_err(|e| anyhow::anyhow!("{e}")));
    match fetched {
        Ok(p) => {
            if load_cache(&path).as_ref() != Some(&p) {
                if let Err(e) = save_cache(&path, &p) {
                    tracing::warn!("could not save the central settings: {e}");
                }
            }
            Some(p)
        }
        Err(e) => {
            let cached = load_cache(&path);
            tracing::warn!(
                saved_copy = cached.is_some(),
                "central settings not received: {e:#}"
            );
            cached
        }
    }
}

/// Keys and values of a policy for the audit (never secrets: none of the keys
/// is one).
fn describe(p: &Policy) -> String {
    p.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Asks the central server again every minute. `applied` is what the
/// running configuration was built with.
pub fn watch(
    cfg: &Config,
    applied: Policy,
    helper: bool,
    audit: Arc<AuditLog>,
) -> anyhow::Result<()> {
    let (central, id, secret) = client(cfg)?;
    let path = cache_path(cfg);
    std::thread::Builder::new()
        .name("central-policy".into())
        .spawn(move || {
            let mut last = applied.clone();
            let mut warned = false;
            loop {
                std::thread::sleep(EVERY);
                let p = match central.policy(&id, &secret) {
                    Ok(p) => {
                        warned = false;
                        p
                    }
                    Err(e) => {
                        if !warned {
                            tracing::warn!("central settings not received: {e}");
                            warned = true;
                        }
                        continue;
                    }
                };
                let changed = p != last;
                if changed {
                    if let Err(e) = save_cache(&path, &p) {
                        tracing::warn!("could not save the central settings: {e}");
                    }
                    audit.record("central_policy", &[("settings", &describe(&p))]);
                    last = p;
                }
                if last == applied {
                    continue;
                }
                if helper && crate::tray::CLIENTS.load(Ordering::Relaxed) == 0 {
                    tracing::info!("central settings changed: restarting to apply them");
                    // the service relaunches the helper within a second
                    std::process::exit(0);
                }
                if changed {
                    tracing::info!("central settings changed: they apply at the next restart");
                }
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FILE: &str = r#"
listen = "0.0.0.0:5900"
view_only = false
name = "Desk 7"
idle_timeout_secs = 120
"#;

    #[test]
    fn central_settings_go_over_the_file() {
        let mut p = Policy::new();
        p.insert("view_only".into(), json!(true));
        p.insert("lan_only".into(), json!(true));
        p.insert("allowed_networks".into(), json!(["10.0.0.0/8"]));
        p.insert("quality".into(), json!("force-optimized"));
        let c = overlay(FILE, &p).unwrap();
        assert!(c.view_only && c.lan_only);
        assert_eq!(
            c.name, "Desk 7",
            "what the central server does not set stays"
        );
        assert_eq!(c.idle_timeout_secs, 120);
        assert_eq!(c.allowed_networks, ["10.0.0.0/8"]);
        assert_eq!(c.quality, crate::config::Quality::ForceOptimized);
        assert_eq!(c.listen, "0.0.0.0:5900".parse().unwrap());
    }

    #[test]
    fn keys_the_central_server_cannot_set_are_ignored() {
        let mut p = Policy::new();
        p.insert("listen".into(), json!("0.0.0.0:1"));
        p.insert("auth_command".into(), json!(["sh", "-c", "x"]));
        p.insert("max_clients".into(), json!(0));
        let c = overlay(FILE, &p).unwrap();
        assert_eq!(c.listen, "0.0.0.0:5900".parse().unwrap());
        assert!(c.auth_command.is_none());
        assert_eq!(c.max_clients, 8);
    }

    #[test]
    fn saved_copy_round_trips_and_is_checked_again() {
        let dir = std::env::temp_dir().join(format!("openvnc-policy-{}", std::process::id()));
        let path = dir.join(CACHE);
        let mut p = Policy::new();
        p.insert("view_only".into(), json!(true));
        save_cache(&path, &p).unwrap();
        assert_eq!(load_cache(&path), Some(p));
        // an edited copy: what is not accepted is dropped
        std::fs::write(&path, r#"{"view_only": false, "listen": "0.0.0.0:1"}"#).unwrap();
        let back = load_cache(&path).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back["view_only"], json!(false));
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(load_cache(&path), None);
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(describe(&back), "view_only=false");
    }
}
