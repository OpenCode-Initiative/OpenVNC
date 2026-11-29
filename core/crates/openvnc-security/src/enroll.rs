//! Enrollment link: what the QR code of a connection sheet carries.
//!
//! The central server writes it and the client reads it. It only holds public
//! data (server address, user name, machine and CA certificate), **never** a
//! password, ticket, secret or token. A client must treat a link as untrusted
//! input and ask the user before saving anything from it.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// Start of every enrollment link.
pub const PREFIX: &str = "openvnc://enroll?";

const MAX_LINK: usize = 8192;
const MAX_URL: usize = 512;
const MAX_USER: usize = 128;
const MAX_MACHINE_ID: usize = 64;
const MAX_MACHINE_NAME: usize = 128;
const MAX_CA: usize = 4096;

/// Data of an enrollment link.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Enrollment {
    /// Central server address (`https://`).
    pub url: String,
    /// User who signs in.
    pub user: String,
    /// Machine to offer after the sign-in; empty = none.
    pub machine: String,
    /// Display name of the machine; may be empty.
    pub machine_name: String,
    /// CA certificate (DER) of the central server; empty = system certificates.
    pub ca: Vec<u8>,
}

impl Enrollment {
    /// Builds the link, validating the same rules as [`Enrollment::parse`].
    pub fn to_link(&self) -> Result<String, String> {
        self.check()?;
        let mut s = format!("{PREFIX}v=1");
        for (key, value) in [
            ("u", &self.url),
            ("user", &self.user),
            ("m", &self.machine),
            ("mn", &self.machine_name),
        ] {
            if !value.is_empty() {
                s.push('&');
                s.push_str(key);
                s.push('=');
                s.push_str(&encode(value));
            }
        }
        if !self.ca.is_empty() {
            s.push_str("&ca=");
            s.push_str(&URL_SAFE_NO_PAD.encode(&self.ca));
        }
        Ok(s)
    }

    /// Reads a link.
    pub fn parse(link: &str) -> Result<Enrollment, String> {
        let link = link.trim();
        if link.len() > MAX_LINK {
            return Err("the link is too long".into());
        }
        let query = link
            .strip_prefix(PREFIX)
            .ok_or("this is not an OpenVNC connection link")?;
        let mut e = Enrollment::default();
        let mut version = None;
        let mut seen = Vec::new();
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').ok_or("malformed link")?;
            if seen.contains(&key) {
                return Err("malformed link (repeated field)".into());
            }
            seen.push(key);
            match key {
                "v" => version = Some(value),
                "u" => e.url = decode(value)?,
                "user" => e.user = decode(value)?,
                "m" => e.machine = decode(value)?,
                "mn" => e.machine_name = decode(value)?,
                "ca" => {
                    e.ca = URL_SAFE_NO_PAD
                        .decode(value)
                        .map_err(|_| "invalid certificate in the link")?;
                }
                // fields added by newer versions
                _ => {}
            }
        }
        if version != Some("1") {
            return Err("unsupported link version: update OpenVNC".into());
        }
        e.check()?;
        Ok(e)
    }

    fn check(&self) -> Result<(), String> {
        let rest = self
            .url
            .strip_prefix("https://")
            .ok_or("the central server address must start with https://")?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty()
            || authority.contains('@')
            || self.url.len() > MAX_URL
            || self.url.chars().any(|c| c.is_whitespace() || !visible(c))
        {
            return Err("invalid central server address".into());
        }
        if !text_ok(&self.user, MAX_USER) || self.user.is_empty() {
            return Err("invalid user name".into());
        }
        if !text_ok(&self.machine, MAX_MACHINE_ID) || !text_ok(&self.machine_name, MAX_MACHINE_NAME)
        {
            return Err("invalid machine".into());
        }
        if self.ca.len() > MAX_CA {
            return Err("the certificate is too large".into());
        }
        Ok(())
    }
}

/// No control characters nor the invisible marks that reorder text on screen.
fn visible(c: char) -> bool {
    !c.is_control()
        && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

fn text_ok(s: &str, max: usize) -> bool {
    s.chars().count() <= max && s.chars().all(visible)
}

fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~:/@".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn decode(s: &str) -> Result<String, String> {
    let bad = || "malformed link".to_string();
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        let mut hex = || {
            bytes
                .next()
                .and_then(|c| char::from(c).to_digit(16))
                .ok_or_else(bad)
        };
        let (high, low) = (hex()?, hex()?);
        out.push(u8::try_from(high * 16 + low).map_err(|_| bad())?);
    }
    String::from_utf8(out).map_err(|_| bad())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Enrollment {
        Enrollment {
            url: "https://central.corp.local:8443".into(),
            user: "CORP\\j&doe=1".into(),
            machine: "pc-01".into(),
            machine_name: "Finance café 100%".into(),
            ca: vec![0x30, 0x82, 0x01, 0xff],
        }
    }

    #[test]
    fn round_trip() {
        let link = sample().to_link().unwrap();
        assert!(link.starts_with(PREFIX));
        assert_eq!(Enrollment::parse(&link).unwrap(), sample());
    }

    #[test]
    fn rejects_hostile_links() {
        let base = "openvnc://enroll?v=1&user=a&u=";
        for url in [
            "http://central",
            "https://",
            "https://good.example@evil.example",
            "https://central%0Aevil",
            "https://central%E2%80%AE",
        ] {
            assert!(Enrollment::parse(&format!("{base}{url}")).is_err(), "{url}");
        }
        assert!(Enrollment::parse("openvnc://enroll?v=2&user=a&u=https://c").is_err());
        assert!(Enrollment::parse("openvnc://enroll?v=1&u=https://c").is_err());
        assert!(Enrollment::parse("openvnc://enroll?v=1&user=a&u=https://c&u=https://d").is_err());
        assert!(Enrollment::parse("openvnc://enroll?v=1&user=%zz&u=https://c").is_err());
        assert!(Enrollment::parse("https://central").is_err());
    }
}
