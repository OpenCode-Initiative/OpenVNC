//! RFB authentication.
//!
//! **VNC Authentication (type 2) is insecure**: DES with a 56-bit key
//! derived from at most 8 characters and unencrypted traffic. It exists
//! only for compatibility and the UI must flag this to the user.
//! It must be **off by default** in every configuration that offers it;
//! only turn it on for legacy VNC clients on a trusted network.

pub mod audit;
pub mod central;
pub mod discovery;
pub mod enroll;
pub mod negotiate;
pub mod oidc;
pub mod pairing;
pub mod passhash;
pub mod policy;

use des::cipher::{BlockEncrypt, KeyInit};
use des::Des;
use zeroize::{Zeroize, Zeroizing};

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Password kept in memory and zeroed when dropped. Never logged.
#[derive(Clone, Default)]
pub struct Password(Zeroizing<String>);

impl Password {
    /// Creates it from a string.
    pub fn new(s: impl Into<String>) -> Self {
        Password(Zeroizing::new(s.into()))
    }
    /// Access to the contents.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password(***)")
    }
}

/// Response to the 16-byte VNC Authentication challenge.
///
/// **Insecure**: 56-bit DES, only 8 password characters, no traffic
/// encryption. Use only when legacy mode is explicitly enabled.
///
/// The key is the password (truncated/zero-padded to 8 bytes) with the
/// bits of each byte reversed, as in historical implementations.
pub fn vnc_auth_response(password: &Password, challenge: &[u8; 16]) -> [u8; 16] {
    let mut key = [0u8; 8];
    for (k, b) in key.iter_mut().zip(password.expose().bytes()) {
        *k = b.reverse_bits();
    }
    let cipher = Des::new(&key.into());
    key.zeroize();
    let mut out = *challenge;
    for block in out.chunks_exact_mut(8) {
        cipher.encrypt_block(block.into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn des_known_vector() {
        // Classic FIPS vector: key 0123456789ABCDEF, "Now is t" -> 3FA40E8A984D4815.
        // The password is chosen so that reverse_bits produces that key.
        let key = [0x01u8, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
        let bytes: Vec<u8> = key.iter().map(|b| b.reverse_bits()).collect();
        assert_eq!(bytes, [0x80, 0xC4, 0xA2, 0xE6, 0x91, 0xD5, 0xB3, 0xF7]);
        let cipher = Des::new(&key.into());
        let mut block = *b"Now is t";
        cipher.encrypt_block((&mut block).into());
        assert_eq!(block, [0x3F, 0xA4, 0x0E, 0x8A, 0x98, 0x4D, 0x48, 0x15]);
    }

    #[test]
    fn response_is_deterministic_and_password_sensitive() {
        let ch = [7u8; 16];
        let a = vnc_auth_response(&Password::new("secret"), &ch);
        assert_eq!(a, vnc_auth_response(&Password::new("secret"), &ch));
        assert_ne!(a, vnc_auth_response(&Password::new("secreT"), &ch));
        // only the first 8 characters count
        assert_eq!(
            vnc_auth_response(&Password::new("12345678"), &ch),
            vnc_auth_response(&Password::new("123456789"), &ch)
        );
        assert!(!format!("{:?}", Password::new("x")).contains('x'));
    }
}
