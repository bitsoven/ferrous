//! Validation shared by the core backend and the API test double so both
//! reject the same listener addresses, DoH paths and certificate names.

use std::net::{IpAddr, SocketAddr};

/// Maximum accepted size for either PEM field of a certificate upload.
pub const MAX_CERT_PEM_BYTES: usize = 64 * 1024;
/// Maximum number of SAN names accepted by self-signed generation.
pub const MAX_SELF_SIGNED_NAMES: usize = 32;
/// Default exact DoH request path.
pub const DEFAULT_DOH_PATH: &str = "/dns-query";

const MAX_DOH_PATH_BYTES: usize = 128;

/// Validates and normalizes `tlsListen`, `dohListen` and `dohPath`.
pub fn normalize_encryption_update(
    tls_listen: Option<&str>,
    doh_listen: Option<&str>,
    doh_path: &str,
) -> Result<(Option<String>, Option<String>, String), String> {
    let tls = normalize_listen("tlsListen", tls_listen)?;
    let doh = normalize_listen("dohListen", doh_listen)?;
    if tls.is_some() && tls == doh {
        return Err("tlsListen and dohListen must use different addresses".into());
    }
    let path = normalize_doh_path(doh_path)?;
    Ok((tls, doh, path))
}

/// Empty or whitespace disables a listener; otherwise `ADDR:PORT`, port != 0.
pub fn normalize_listen(field: &str, raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let addr: SocketAddr = raw
        .parse()
        .map_err(|_| format!("invalid {field} `{raw}`: expected ADDR:PORT (e.g. 0.0.0.0:853)"))?;
    if addr.port() == 0 {
        return Err(format!("invalid {field} `{raw}`: port must not be 0"));
    }
    Ok(Some(addr.to_string()))
}

/// Exact DoH path: `/`, then 1+ path characters, no trailing slash.
pub fn normalize_doh_path(raw: &str) -> Result<String, String> {
    let path = raw.trim();
    let valid = path.len() >= 2
        && path.len() <= MAX_DOH_PATH_BYTES
        && path.starts_with('/')
        && !path.ends_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'));
    if valid {
        Ok(path.to_string())
    } else {
        Err(format!(
            "dohPath must start with `/` and use only path characters (got `{path}`)"
        ))
    }
}

/// Validates 1..=32 SAN names and returns canonical, de-duplicated names.
pub fn normalize_certificate_names(names: &[String]) -> Result<Vec<String>, String> {
    if names.is_empty() {
        return Err("names must contain at least one hostname or IP address".into());
    }
    if names.len() > MAX_SELF_SIGNED_NAMES {
        return Err(format!(
            "names must contain at most {MAX_SELF_SIGNED_NAMES} entries"
        ));
    }
    let mut out = Vec::with_capacity(names.len());
    for (index, raw) in names.iter().enumerate() {
        let name = normalize_certificate_name(raw).ok_or_else(|| {
            format!(
                "names[{index}]: invalid hostname or IP address `{}`",
                raw.trim()
            )
        })?;
        if !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
}

/// Canonicalizes one IP address or DNS hostname used as a SAN.
pub fn normalize_certificate_name(raw: &str) -> Option<String> {
    let name = raw.trim();
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    let valid = !lower.is_empty()
        && lower.len() <= 253
        && lower.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    valid.then_some(lower)
}
