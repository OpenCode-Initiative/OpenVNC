//! Password hashing with Argon2id (PHC format). The configuration stores only
//! the hash; the password is never written to disk.

use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, SaltString};
use argon2::{Argon2, PasswordVerifier};

/// Generates the PHC hash (`$argon2id$...`) of `password`.
pub fn hash(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

/// Checks `password` against a PHC hash. An invalid hash never matches.
pub fn verify(password: &[u8], phc: &str) -> bool {
    PasswordHash::new(phc)
        .map(|h| Argon2::default().verify_password(password, &h).is_ok())
        .unwrap_or(false)
}

/// Estimated strength from 0 (weak) to 4 (strong), by length and variety.
pub fn strength(password: &str) -> u8 {
    let n = password.chars().count();
    let classes = [
        password.chars().any(|c| c.is_ascii_lowercase()),
        password.chars().any(|c| c.is_ascii_uppercase()),
        password.chars().any(|c| c.is_ascii_digit()),
        password.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    match (n, classes) {
        (0..=7, _) => 0,
        (8..=11, 0..=2) => 1,
        (8..=11, _) | (12..=15, 0..=2) => 2,
        (12..=15, _) | (16..=19, _) => 3,
        _ => 4,
    }
}

/// Strong random password (20 characters, no ambiguous ones).
pub fn generate() -> String {
    use rand::Rng;
    const A: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_.!@#";
    let mut r = rand::thread_rng();
    (0..20)
        .map(|_| A[r.gen_range(0..A.len())] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let h = hash("strong-secret").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify(b"strong-secret", &h));
        assert!(!verify(b"other", &h));
        assert!(!verify(b"x", "garbage"));
    }

    #[test]
    fn strength_levels() {
        assert_eq!(strength("abc"), 0);
        assert!(strength(&generate()) >= 4);
    }
}
