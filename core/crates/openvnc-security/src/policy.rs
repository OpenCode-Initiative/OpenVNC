//! Settings a central server may impose on a machine (`central_policy`).
//!
//! Only a closed list of keys can come from the central server: none of them
//! runs a program, points to a path, changes a credential or changes how the
//! machine talks to the central server. The central server checks a value
//! before storing it and the machine checks it again before applying it; a
//! key or value that is not accepted here is dropped.

use std::collections::BTreeMap;

use serde_json::Value;

/// Type and limits of a policy key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `true` or `false`.
    Bool,
    /// Integer between the two limits (inclusive).
    Int(u64, u64),
    /// One of these strings.
    Choice(&'static [&'static str]),
    /// Text up to 64 characters, no control characters.
    Text,
    /// List of up to 64 networks in CIDR notation.
    Networks,
}

/// Keys a central server may set, with their types.
pub const KEYS: &[(&str, Kind)] = &[
    ("allow_attended", Kind::Bool),
    ("allowed_networks", Kind::Networks),
    ("ask_before_accept", Kind::Bool),
    ("audio", Kind::Bool),
    ("discovery", Kind::Bool),
    ("files_access", Kind::Choice(&["home", "folders", "all"])),
    ("files_max_mb", Kind::Int(1, 1_048_576)),
    ("files_receive", Kind::Bool),
    ("files_send", Kind::Bool),
    ("game_mode", Kind::Bool),
    ("idle_timeout_secs", Kind::Int(60, 3600)),
    ("lan_only", Kind::Bool),
    ("log_keep_days", Kind::Int(1, 90)),
    ("max_clients", Kind::Int(1, 64)),
    ("max_fps", Kind::Int(1, 120)),
    ("name", Kind::Text),
    ("open_received_folder", Kind::Bool),
    (
        "quality",
        Kind::Choice(&["client", "prefer-optimized", "force-optimized"]),
    ),
    ("require_central", Kind::Bool),
    ("require_tls", Kind::Bool),
    ("view_only", Kind::Bool),
];

/// Policy: key to value, already checked.
pub type Policy = BTreeMap<String, Value>;

/// Type of `key`, or `None` if the key cannot come from a policy.
pub fn kind(key: &str) -> Option<Kind> {
    KEYS.iter().find(|(k, _)| *k == key).map(|(_, t)| *t)
}

/// Whether `s` is an IPv4 or IPv6 network (`a.b.c.d/n`, `x::/n` or one address).
pub fn valid_cidr(s: &str) -> bool {
    let (a, n) = match s.split_once('/') {
        Some((a, n)) => (a, Some(n)),
        None => (s, None),
    };
    let Ok(ip) = a.parse::<std::net::IpAddr>() else {
        return false;
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match n {
        None => true,
        Some(n) => !n.starts_with('+') && n.parse::<u8>().is_ok_and(|n| n <= max),
    }
}

/// Checks `value` for `key`. The error says why, in English.
pub fn check(key: &str, value: &Value) -> Result<(), String> {
    let Some(k) = kind(key) else {
        return Err(format!(
            "{key} cannot be set by the central server (allowed: {})",
            KEYS.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(", ")
        ));
    };
    let ok = match k {
        Kind::Bool => value.is_boolean(),
        Kind::Int(lo, hi) => value.as_u64().is_some_and(|n| (lo..=hi).contains(&n)),
        Kind::Choice(c) => value.as_str().is_some_and(|s| c.contains(&s)),
        Kind::Text => value.as_str().is_some_and(|s| {
            !s.trim().is_empty() && s.chars().count() <= 64 && !s.chars().any(char::is_control)
        }),
        Kind::Networks => value
            .as_array()
            .is_some_and(|a| a.len() <= 64 && a.iter().all(|n| n.as_str().is_some_and(valid_cidr))),
    };
    if ok {
        return Ok(());
    }
    Err(match k {
        Kind::Bool => format!("{key} must be true or false"),
        Kind::Int(lo, hi) => format!("{key} must be a whole number from {lo} to {hi}"),
        Kind::Choice(c) => format!("{key} must be one of: {}", c.join(", ")),
        Kind::Text => format!("{key} must be text of 1 to 64 characters"),
        Kind::Networks => format!("{key} must be a list of up to 64 networks (CIDR)"),
    })
}

/// Reads the value of `key` typed on a command line: `true`, `600`,
/// `prefer-optimized`, `10.0.0.0/8,fd00::/8` (empty = no network).
pub fn parse_text(key: &str, text: &str) -> Result<Value, String> {
    let t = text.trim();
    let v = match kind(key) {
        Some(Kind::Bool) => match t {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => Value::String(t.into()),
        },
        Some(Kind::Int(..)) => t
            .parse::<u64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(t.into())),
        Some(Kind::Networks) => Value::Array(
            t.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.into()))
                .collect(),
        ),
        _ => Value::String(t.into()),
    };
    check(key, &v)?;
    Ok(v)
}

/// Keeps only the accepted keys with valid values. Returns the policy and
/// the names of the dropped keys.
pub fn clean(v: &Value) -> (Policy, Vec<String>) {
    let mut out = Policy::new();
    let mut dropped = Vec::new();
    if let Some(m) = v.as_object() {
        for (k, val) in m {
            if check(k, val).is_ok() {
                out.insert(k.clone(), val.clone());
            } else {
                dropped.push(k.clone());
            }
        }
    }
    (out, dropped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepts_only_safe_keys_with_valid_values() {
        assert!(check("view_only", &json!(true)).is_ok());
        assert!(check("idle_timeout_secs", &json!(600)).is_ok());
        assert!(check("quality", &json!("force-optimized")).is_ok());
        assert!(check(
            "allowed_networks",
            &json!(["10.0.0.0/8", "fd00::/8", "192.168.1.7"])
        )
        .is_ok());
        assert!(check("name", &json!("Finance 01")).is_ok());
        for k in [
            "auth_command",
            "listen",
            "native_listen",
            "password",
            "password_hash",
            "admin_password_hash",
            "central_url",
            "central_secret",
            "oidc_issuer",
            "state_dir",
            "files_dir",
            "files_roots",
            "tls_cert",
            "central_policy",
            "central_manage",
        ] {
            assert!(check(k, &json!(true)).is_err(), "{k}");
        }
        assert!(check("view_only", &json!("true")).is_err());
        assert!(check("idle_timeout_secs", &json!(30)).is_err());
        assert!(check("idle_timeout_secs", &json!(-1)).is_err());
        assert!(check("quality", &json!("ultra")).is_err());
        assert!(check("allowed_networks", &json!(["10.0.0.0/33"])).is_err());
        assert!(check("allowed_networks", &json!("10.0.0.0/8")).is_err());
        assert!(check("name", &json!("")).is_err());
        assert!(check("name", &json!("a\nb")).is_err());
        assert!(check("name", &json!("x".repeat(65))).is_err());
    }

    #[test]
    fn parses_command_line_values() {
        assert_eq!(parse_text("lan_only", "true").unwrap(), json!(true));
        assert_eq!(parse_text("max_clients", " 4 ").unwrap(), json!(4));
        assert_eq!(
            parse_text("allowed_networks", "10.0.0.0/8, fd00::/8").unwrap(),
            json!(["10.0.0.0/8", "fd00::/8"])
        );
        assert_eq!(parse_text("allowed_networks", "").unwrap(), json!([]));
        assert!(parse_text("lan_only", "yes").is_err());
        assert!(parse_text("max_clients", "0").is_err());
        assert!(parse_text("auth_command", "x").is_err());
    }

    #[test]
    fn clean_drops_unknown_and_invalid() {
        let (p, dropped) = clean(&json!({
            "view_only": true,
            "auth_command": ["/bin/sh"],
            "max_fps": 500,
        }));
        assert_eq!(p.len(), 1);
        assert_eq!(p["view_only"], json!(true));
        assert_eq!(dropped, vec!["auth_command", "max_fps"]);
        assert!(clean(&json!("x")).0.is_empty());
    }
}
