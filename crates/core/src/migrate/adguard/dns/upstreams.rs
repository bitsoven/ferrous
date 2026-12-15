//! AdGuard upstream list parsing and endpoint normalization.

use std::net::IpAddr;

use serde_json::{Map, Value};

use crate::endpoint::Upstream;
use crate::migrate::Importer;

use super::super::value::{MAX_ENTRIES, Skipped, get, truncate};

const LABEL: &str = "AdGuard Home dns";

// One pass normalizes, deduplicates and reports every skipped upstream.
pub(super) fn upstreams_field(
    imp: &mut Importer<'_>,
    map: &Map<String, Value>,
    key: &str,
) -> Option<Vec<String>> {
    let value = get(map, key)?;
    let raw = match value {
        Value::String(single) => vec![single.trim().to_owned()],
        Value::Array(items) => {
            if items.len() > MAX_ENTRIES {
                imp.warn(format!(
                    "{LABEL}: `{key}` has {} entries; only the first {MAX_ENTRIES} were read",
                    items.len()
                ));
            }
            let mut raw = Vec::new();
            for item in items.iter().take(MAX_ENTRIES) {
                match item.as_str() {
                    Some(text) => raw.push(text.trim().to_owned()),
                    None => imp.warn(format!("{LABEL}: `{key}` has a non-string entry; ignored")),
                }
            }
            raw
        }
        _ => {
            imp.warn(format!(
                "{LABEL}: `{key}` is not a list of strings; ignored"
            ));
            return None;
        }
    };
    let raw_count = raw.len();
    let mut parsed = Vec::new();
    let mut skipped = Skipped::default();
    for entry in raw {
        if entry.is_empty() {
            skipped.push("(empty)");
            continue;
        }
        match parse_adguard_upstream(&entry) {
            Ok(upstream) => {
                if !parsed.contains(&upstream) {
                    parsed.push(upstream);
                }
            }
            Err(err) => skipped.push(format!("{} ({err})", truncate(&entry, 60))),
        }
    }
    skipped.warn(
        imp,
        &format!("{LABEL}.{key}"),
        "upstream",
        "upstreams",
        "not imported",
    );
    if raw_count > 0 && parsed.is_empty() {
        return None;
    }
    Some(parsed)
}

fn parse_adguard_upstream(raw: &str) -> std::result::Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("empty".into());
    }
    if raw.starts_with("[/") {
        return Err("per-domain upstream syntax is not supported".into());
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(format!("udp://{}", socket_with_port(ip, 53)));
    }
    if let Some(rest) = raw.strip_prefix("udp://")
        && let Ok(ip) = rest.parse::<IpAddr>()
    {
        return Ok(format!("udp://{}", socket_with_port(ip, 53)));
    }
    Upstream::parse(raw)
        .map(|upstream| upstream.to_string())
        .map_err(|err| err.to_string())
}

fn socket_with_port(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}
