//! Admin credential primitives: password hashing, validation and session tokens.
//!
//! Passwords are stored as Argon2id PHC strings; session cookies are random
//! tokens whose SHA-256 hex hash is what the database stores.

use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

const SALT_LEN: usize = 16;
const TOKEN_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
}

/// Argon2id PHC string. Errors map to a String for the caller (no panics).
pub fn hash_password(password: &str) -> Result<String, String> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|err| format!("random salt: {err}"))?;
    let hash = Argon2::default()
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map_err(|err| format!("hash password: {err}"))?;
    Ok(hash.to_string())
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    Argon2::default()
        .verify_password(password.as_bytes(), hash)
        .is_ok()
}

/// 8..=128 chars, must not be only whitespace.
pub fn validate_password(password: &str) -> Result<(), String> {
    let length = password.chars().count();
    if !(8..=128).contains(&length) {
        return Err("password must be 8..=128 characters".to_owned());
    }
    if password.trim().is_empty() {
        return Err("password must not be only whitespace".to_owned());
    }
    Ok(())
}

/// 1..=64 chars of ASCII alphanumeric, '.', '_' or '-'; lowercase preserved as given.
pub fn validate_username(username: &str) -> Result<(), String> {
    let valid = !username.is_empty()
        && username.len() <= 64
        && username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err("username must be 1..=64 characters of a-z, A-Z, 0-9, '.', '_' or '-'".to_owned())
    }
}

/// Returns (cookie token [32 random bytes, base64url no padding], sha256 hex hash).
pub fn new_session() -> (String, String) {
    let mut bytes = [0u8; TOKEN_LEN];
    // Without an OS CSPRNG a session token cannot be made unguessable.
    if getrandom::fill(&mut bytes).is_err() {
        std::process::abort();
    }
    let token = URL_SAFE_NO_PAD.encode(bytes);
    let hash = hash_token(&token);
    (token, hash)
}

/// sha256 hex
pub fn hash_token(token: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests;
