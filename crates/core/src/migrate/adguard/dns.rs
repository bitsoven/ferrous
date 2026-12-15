//! AdGuard `dns` section mapped onto Ferrous runtime DNS settings.

use std::net::IpAddr;

use serde_json::{Map, Value};

use crate::dns_settings::{
    DEFAULT_RATE_LIMIT_BURST, DEFAULT_RATE_LIMIT_RPS, DnsSettings, LoadBalance, MAX_CACHE_CAPACITY,
    MAX_TTL_SECS, normalize_domain_field,
};
use crate::error::Result;
use crate::migrate::Importer;

use super::value::{
    Skipped, as_object, bool_field, get, has_key, meaningful, string_field, string_list_field,
    truncate, u64_field,
};

mod upstreams;

use upstreams::upstreams_field;

const LABEL: &str = "AdGuard Home dns";
const MAX_RATE_LIMIT_RPS: u64 = 1_000_000;

pub(super) fn import_dns(imp: &mut Importer<'_>, root: &Map<String, Value>) -> Result<()> {
    let Some(value) = get(root, "dns") else {
        return Ok(());
    };
    let Some(map) = as_object(value) else {
        imp.warn(format!("{LABEL}: not a mapping; ignored"));
        return Ok(());
    };
    let mut settings = baseline(imp)?;
    let mut changed = false;
    if let Some(list) = upstreams_field(imp, map, "upstream_dns")
        && !list.is_empty()
    {
        settings.upstreams = list;
        changed = true;
    }
    if let Some(list) = upstreams_field(imp, map, "fallback_dns")
        && !list.is_empty()
    {
        settings.fallback_upstreams = list;
        changed = true;
    }
    if let Some(mode_raw) = string_field(imp, LABEL, map, "upstream_mode") {
        settings.load_balance = map_upstream_mode(imp, &mode_raw);
        changed = true;
    }
    changed |= import_cache(imp, map, &mut settings);
    changed |= import_rebinding(imp, map, &mut settings);
    changed |= import_access_lists(imp, map, &mut settings);
    changed |= import_rate_limit(imp, map, &mut settings);
    warn_unsupported(imp, map);
    if !changed {
        return Ok(());
    }
    let normalized = match settings.normalized() {
        Ok(settings) => settings,
        Err(err) => {
            imp.warn(format!(
                "{LABEL}: settings not imported ({})",
                truncate(&err.to_string(), 160)
            ));
            return Ok(());
        }
    };
    imp.store.set_dns_settings(&normalized.to_db_json()?)?;
    imp.report.dns_settings_imported = true;
    Ok(())
}

fn baseline(imp: &mut Importer<'_>) -> Result<DnsSettings> {
    let Some(text) = imp.store.dns_settings()? else {
        return Ok(DnsSettings::default());
    };
    match DnsSettings::from_db_json(&text) {
        Ok(settings) => Ok(settings),
        Err(err) => {
            imp.warn(format!(
                "{LABEL}: existing settings unreadable ({}); merging into defaults",
                truncate(&err.to_string(), 120)
            ));
            Ok(DnsSettings::default())
        }
    }
}

fn map_upstream_mode(imp: &mut Importer<'_>, raw: &str) -> LoadBalance {
    match raw.to_ascii_lowercase().as_str() {
        "parallel" => LoadBalance::Parallel,
        "" | "sequential" => LoadBalance::Sequential,
        "load_balance" | "fastest_addr" => {
            imp.warn(format!(
                "{LABEL}: upstream_mode `{raw}` not supported; using sequential"
            ));
            LoadBalance::Sequential
        }
        other => {
            imp.warn(format!(
                "{LABEL}: unknown upstream_mode `{}`; using sequential",
                truncate(other, 40)
            ));
            LoadBalance::Sequential
        }
    }
}

fn import_cache(
    imp: &mut Importer<'_>,
    map: &Map<String, Value>,
    settings: &mut DnsSettings,
) -> bool {
    let mut changed = false;
    if let Some(value) = u64_field(imp, LABEL, map, "cache_size") {
        if value == 0 {
            settings.cache.enabled = false;
            settings.cache.capacity = 0;
            changed = true;
        } else if value <= MAX_CACHE_CAPACITY as u64 {
            settings.cache.enabled = true;
            settings.cache.capacity = value as usize;
            changed = true;
        } else {
            imp.warn(format!(
                "{LABEL}: `cache_size` {value} exceeds maximum {MAX_CACHE_CAPACITY}; ignored"
            ));
        }
    }
    let min = read_ttl(imp, map, "cache_ttl_min");
    let max = read_ttl(imp, map, "cache_ttl_max");
    if min.is_some() || max.is_some() {
        let new_min = min.unwrap_or(settings.cache.min_ttl);
        let new_max = max.unwrap_or(settings.cache.max_ttl);
        if new_min > 0 && new_max > 0 && new_min > new_max {
            imp.warn(format!(
                "{LABEL}: `cache_ttl_min` exceeds `cache_ttl_max`; TTL bounds not imported"
            ));
        } else {
            settings.cache.min_ttl = new_min;
            settings.cache.max_ttl = new_max;
            changed = true;
        }
    }
    changed
}

fn read_ttl(imp: &mut Importer<'_>, map: &Map<String, Value>, key: &str) -> Option<u32> {
    let value = u64_field(imp, LABEL, map, key)?;
    if value > u64::from(MAX_TTL_SECS) {
        imp.warn(format!(
            "{LABEL}: `{key}` {value} exceeds maximum {MAX_TTL_SECS} seconds; ignored"
        ));
        return None;
    }
    Some(value as u32)
}

fn import_rebinding(
    imp: &mut Importer<'_>,
    map: &Map<String, Value>,
    settings: &mut DnsSettings,
) -> bool {
    let mut changed = false;
    if let Some(enabled) = bool_field(imp, LABEL, map, "enable_dns_rebinding_protection") {
        settings.rebinding_protection.enabled = enabled;
        changed = true;
    }
    let key = if has_key(map, "allowed_hostnames") {
        "allowed_hostnames"
    } else {
        "allowed_domains"
    };
    if let Some(raw) = string_list_field(imp, LABEL, map, key) {
        let raw_empty = raw.is_empty();
        let mut valid = Vec::new();
        let mut bad = Skipped::default();
        for entry in raw {
            if entry.is_empty() {
                bad.push("(empty)");
                continue;
            }
            match normalize_domain_field(key, &entry) {
                Ok(domain) => {
                    if !valid.contains(&domain) {
                        valid.push(domain);
                    }
                }
                Err(err) => bad.push(format!("{entry}: {}", truncate(&err.to_string(), 80))),
            }
        }
        bad.warn(
            imp,
            &format!("{LABEL}.{key}"),
            "domain",
            "domains",
            "invalid, ignored",
        );
        if raw_empty || !valid.is_empty() {
            settings.rebinding_protection.allowed_domains = valid;
            changed = true;
        }
    }
    changed
}

// Three near-identical list fields share one validation flow with field-specific warnings.
fn import_access_lists(
    imp: &mut Importer<'_>,
    map: &Map<String, Value>,
    settings: &mut DnsSettings,
) -> bool {
    let mut changed = false;
    for key in ["allowed_clients", "disallowed_clients"] {
        let Some(raw) = string_list_field(imp, LABEL, map, key) else {
            continue;
        };
        let raw_empty = raw.is_empty();
        let mut valid = Vec::new();
        let mut bad = Skipped::default();
        for entry in raw {
            if entry.is_empty() {
                bad.push("(empty)");
            } else if entry.parse::<IpAddr>().is_ok() || entry.parse::<ipnet::IpNet>().is_ok() {
                valid.push(entry);
            } else {
                bad.push(entry);
            }
        }
        bad.warn(
            imp,
            &format!("{LABEL}.{key}"),
            "client",
            "clients",
            "invalid, ignored",
        );
        if raw_empty || !valid.is_empty() {
            if key == "allowed_clients" {
                settings.allowed_clients = valid;
            } else {
                settings.disallowed_clients = valid;
            }
            changed = true;
        }
    }
    if let Some(raw) = string_list_field(imp, LABEL, map, "disallowed_domains") {
        let raw_empty = raw.is_empty();
        let mut valid = Vec::new();
        let mut bad = Skipped::default();
        for entry in raw {
            if entry.is_empty() {
                bad.push("(empty)");
                continue;
            }
            match normalize_domain_field("disallowed_domains", &entry) {
                Ok(domain) => {
                    if !valid.contains(&domain) {
                        valid.push(domain);
                    }
                }
                Err(err) => bad.push(format!("{entry}: {}", truncate(&err.to_string(), 80))),
            }
        }
        bad.warn(
            imp,
            &format!("{LABEL}.disallowed_domains"),
            "domain",
            "domains",
            "invalid, ignored",
        );
        if raw_empty || !valid.is_empty() {
            settings.disallowed_domains = valid;
            changed = true;
        }
    }
    changed
}

fn import_rate_limit(
    imp: &mut Importer<'_>,
    map: &Map<String, Value>,
    settings: &mut DnsSettings,
) -> bool {
    let mut changed = false;
    if let Some(value) = get(map, "ratelimit") {
        match value.as_u64() {
            Some(0) => {
                settings.rate_limit.enabled = false;
                settings.rate_limit.requests_per_second = DEFAULT_RATE_LIMIT_RPS;
                settings.rate_limit.burst = DEFAULT_RATE_LIMIT_BURST;
                changed = true;
            }
            Some(rps) if rps <= MAX_RATE_LIMIT_RPS => {
                settings.rate_limit.enabled = true;
                settings.rate_limit.requests_per_second = rps as u32;
                settings.rate_limit.burst = DEFAULT_RATE_LIMIT_BURST;
                changed = true;
            }
            Some(rps) => imp.warn(format!(
                "{LABEL}: `ratelimit` {rps} exceeds maximum {MAX_RATE_LIMIT_RPS}; ignored"
            )),
            None => imp.warn(format!(
                "{LABEL}: `ratelimit` is not a non-negative integer; ignored"
            )),
        }
    }
    for key in ["ratelimit_subnet_len_ipv4", "ratelimit_subnet_len_ipv6"] {
        if has_key(map, key) {
            imp.warn(format!("{LABEL}: `{key}` not imported"));
        }
    }
    if get(map, "ratelimit_whitelist").is_some_and(meaningful) {
        imp.warn(format!("{LABEL}: `ratelimit_whitelist` not imported"));
    }
    changed
}

fn warn_unsupported(imp: &mut Importer<'_>, map: &Map<String, Value>) {
    for key in ["bind_hosts", "port", "https", "tls"] {
        if has_key(map, key) {
            imp.warn(format!("{LABEL}: `{key}` listener settings not imported"));
        }
    }
    for key in ["enable_dnssec", "cache_optimistic"] {
        match get(map, key) {
            Some(Value::Bool(true)) => {
                imp.warn(format!("{LABEL}: `{key}` not supported; ignored"));
            }
            Some(Value::Bool(false)) | Some(Value::Null) | None => {}
            Some(_) => imp.warn(format!("{LABEL}: `{key}` is not a boolean; ignored")),
        }
    }
    if get(map, "bootstrap_dns").is_some_and(meaningful) {
        imp.warn(format!("{LABEL}: `bootstrap_dns` not imported"));
    }
    if let Some(value) = get(map, "edns_client_subnet") {
        match value {
            Value::Object(ecs) => {
                let enabled = get(ecs, "enabled").and_then(Value::as_bool) == Some(true);
                let custom = get(ecs, "use_custom").and_then(Value::as_bool) == Some(true)
                    || get(ecs, "custom_ip")
                        .and_then(Value::as_str)
                        .is_some_and(|ip| !ip.trim().is_empty());
                if enabled || custom {
                    imp.warn(format!("{LABEL}: `edns_client_subnet` not imported"));
                }
            }
            _ => imp.warn(format!(
                "{LABEL}: `edns_client_subnet` is not a mapping; ignored"
            )),
        }
    }
    for key in ["use_http3_upstreams", "serve_http3"] {
        if get(map, key).and_then(Value::as_bool) == Some(true) {
            imp.warn(format!("{LABEL}: `{key}` not supported; ignored"));
        }
    }
}
