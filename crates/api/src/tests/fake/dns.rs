//! Test-double `/api/dns` behavior. Full validation lives in `ferrous-core`;
//! this fake mirrors the rejected-input path for API handler tests.

use std::net::IpAddr;

use crate::{ApiError, CacheSettings, DnsSettingsView};

use super::FakeBackend;

pub(super) fn seed() -> DnsSettingsView {
    DnsSettingsView::default()
}

pub(super) fn get(backend: &FakeBackend) -> Result<DnsSettingsView, ApiError> {
    Ok(backend.lock().dns.clone())
}

pub(super) fn update(
    backend: &FakeBackend,
    mut settings: DnsSettingsView,
) -> Result<DnsSettingsView, ApiError> {
    normalize(&mut settings)?;
    let mut state = backend.lock();
    state.dns = settings.clone();
    Ok(settings)
}

pub(super) fn normalize(settings: &mut DnsSettingsView) -> Result<(), ApiError> {
    if settings.upstreams.is_empty() {
        return Err(ApiError::Invalid("upstreams must not be empty".into()));
    }
    if settings
        .upstreams
        .iter()
        .any(|entry| entry.trim().is_empty())
    {
        return Err(ApiError::Invalid(
            "upstreams must not contain empty entries".into(),
        ));
    }
    validate_cache(&settings.cache)?;
    if settings.rate_limit.requests_per_second == 0 {
        return Err(ApiError::Invalid(
            "rateLimit.requestsPerSecond must be at least 1".into(),
        ));
    }
    if settings.rate_limit.burst == 0 {
        return Err(ApiError::Invalid(
            "rateLimit.burst must be at least 1".into(),
        ));
    }
    for client in settings
        .allowed_clients
        .iter()
        .chain(settings.disallowed_clients.iter())
    {
        validate_client(client)?;
    }
    settings.allowed_clients = dedup(std::mem::take(&mut settings.allowed_clients));
    settings.disallowed_clients = dedup(std::mem::take(&mut settings.disallowed_clients));
    normalize_domains(&mut settings.disallowed_domains)?;
    normalize_domains(&mut settings.rebinding_protection.allowed_domains)?;
    for entry in &mut settings.per_domain_upstreams {
        validate_domain(&entry.domain)?;
        entry.domain = clean_domain(&entry.domain);
        if entry.upstreams.is_empty() || entry.upstreams.iter().any(|u| u.trim().is_empty()) {
            return Err(ApiError::Invalid(format!(
                "perDomainUpstreams for `{}` must list at least one upstream",
                entry.domain
            )));
        }
    }
    Ok(())
}

fn validate_cache(cache: &CacheSettings) -> Result<(), ApiError> {
    if cache.capacity > 1_000_000 {
        return Err(ApiError::Invalid(
            "cache.capacity must be at most 1000000".into(),
        ));
    }
    if cache.min_ttl > 604_800 || cache.max_ttl > 604_800 {
        return Err(ApiError::Invalid(
            "cache TTL override must be at most 604800 seconds".into(),
        ));
    }
    if cache.min_ttl > 0 && cache.max_ttl > 0 && cache.min_ttl > cache.max_ttl {
        return Err(ApiError::Invalid(
            "cache.minTtl must not exceed cache.maxTtl".into(),
        ));
    }
    Ok(())
}

fn validate_client(raw: &str) -> Result<(), ApiError> {
    let raw = raw.trim();
    let valid = match raw.split_once('/') {
        Some((addr, prefix)) => {
            let prefix: Option<u8> = prefix.parse().ok();
            match addr.parse::<IpAddr>() {
                Ok(IpAddr::V4(_)) => prefix.is_some_and(|p| p <= 32),
                Ok(IpAddr::V6(_)) => prefix.is_some_and(|p| p <= 128),
                Err(_) => false,
            }
        }
        None => raw.parse::<IpAddr>().is_ok(),
    };
    if valid {
        Ok(())
    } else {
        Err(ApiError::Invalid(format!("invalid IP or CIDR `{raw}`")))
    }
}

fn normalize_domains(domains: &mut Vec<String>) -> Result<(), ApiError> {
    for domain in domains.iter_mut() {
        validate_domain(domain)?;
        *domain = clean_domain(domain);
    }
    let mut out = Vec::with_capacity(domains.len());
    for domain in domains.drain(..) {
        if !out.contains(&domain) {
            out.push(domain);
        }
    }
    *domains = out;
    Ok(())
}

fn validate_domain(raw: &str) -> Result<(), ApiError> {
    let clean = clean_domain(raw);
    let valid = !clean.is_empty()
        && clean.len() <= 253
        && clean.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if valid {
        Ok(())
    } else {
        Err(ApiError::Invalid(format!("invalid domain `{raw}`")))
    }
}

fn clean_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn dedup(values: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(values.len());
    for value in values {
        let value = value.trim().to_string();
        if !out.contains(&value) {
            out.push(value);
        }
    }
    out
}
