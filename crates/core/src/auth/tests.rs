//! Auth primitive tests: password hashing, policies and session tokens.

use super::*;

#[test]
fn password_hash_round_trip() {
    let hash = hash_password("correct horse battery staple").expect("hash");
    assert!(hash.starts_with("$argon2id$"));
    assert!(verify_password(&hash, "correct horse battery staple"));
    assert!(!verify_password(&hash, "wrong password"));
}

#[test]
fn verify_rejects_malformed_hashes_without_panicking() {
    for bad in [
        "",
        "not-a-phc-string",
        "$argon2id$",
        "$argon2id$v=19$m=19456,t=2,p=1$onlysalt",
        "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$!!!",
    ] {
        assert!(!verify_password(bad, "password"));
    }
}

#[test]
fn password_policy_boundaries() {
    assert!(validate_password("1234567").is_err(), "7 chars");
    assert!(validate_password("12345678").is_ok(), "8 chars");
    assert!(validate_password(&"a".repeat(128)).is_ok(), "128 chars");
    assert!(validate_password(&"a".repeat(129)).is_err(), "129 chars");
    assert!(validate_password("        ").is_err(), "only whitespace");
    assert!(
        validate_password("\t\n \t\n \t\n ").is_err(),
        "mixed whitespace"
    );
    assert!(
        validate_password("       a").is_ok(),
        "whitespace plus one char"
    );
    assert!(validate_password("").is_err(), "empty");
}

#[test]
fn username_rules() {
    for good in ["admin", "Alice", "user.name-1_2", "A", &"u".repeat(64)] {
        assert!(validate_username(good).is_ok(), "expected valid: {good}");
    }
    for bad in [
        "",
        "has space",
        "slash/name",
        "at@sign",
        "ußer",
        &"u".repeat(65),
    ] {
        assert!(validate_username(bad).is_err(), "expected invalid: {bad}");
    }
}

#[test]
fn session_token_is_base64url_with_distinct_hash() {
    let (token, hash) = new_session();
    assert_eq!(token.len(), 43, "32 bytes base64url without padding");
    assert!(
        token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert_ne!(token, hash);
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(hash, hash_token(&token));

    let (other_token, other_hash) = new_session();
    assert_ne!(token, other_token);
    assert_ne!(hash, other_hash);
}

#[test]
fn hash_token_is_sha256_hex() {
    assert_eq!(
        hash_token("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
