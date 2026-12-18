//! Runtime-editable DNS settings: persisted normalized values and the live
//! compiled view the query path reads.
//!
//! Strings are validated and normalized once here; [`runtime::RuntimeDns`]
//! compiles them into matchers/upstreams so the hot path never reparses.
//! `[upstream]` and `cache_capacity` from the TOML file only seed an empty
//! state database, matching the existing WireGuard settings behavior.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::config::{Config, DEFAULT_CACHE_CAPACITY};
use crate::endpoint::Upstream;
use crate::error::{Error, Result};
use crate::state::Store;
use net::IpNet;
pub(crate) use net::is_private_ip;

mod net;
pub(crate) mod runtime;
#[cfg(test)]
mod runtime_tests;
#[cfg(test)]
mod tests;

pub(crate) use runtime::{RuntimeDns, SharedDns, shared};

/// Upper bound on cache entries accepted through the API.
pub const MAX_CACHE_CAPACITY: usize = 1_000_000;
/// Upper bound on configured cache TTL overrides (7 days).
pub const MAX_TTL_SECS: u32 = 7 * 24 * 60 * 60;
/// Defaults used while the rate limiter is off; still validated by PUT.
pub const DEFAULT_RATE_LIMIT_RPS: u32 = 100;
pub const DEFAULT_RATE_LIMIT_BURST: u32 = 200;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LoadBalance {
    #[default]
    Sequential,
    Parallel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheSettings {
    pub enabled: bool,
    pub capacity: usize,
    pub min_ttl: u32,
    pub max_ttl: u32,
}

impl Default for CacheSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            capacity: DEFAULT_CACHE_CAPACITY,
            min_ttl: 0,
            max_ttl: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitSettings {
    pub enabled: bool,
    pub requests_per_second: u32,
    pub burst: u32,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            requests_per_second: DEFAULT_RATE_LIMIT_RPS,
            burst: DEFAULT_RATE_LIMIT_BURST,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RebindingSettings {
    pub enabled: bool,
    pub allowed_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainUpstreams {
    pub domain: String,
    pub upstreams: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsSettings {
    pub upstreams: Vec<String>,
    pub load_balance: LoadBalance,
    #[serde(default)]
    pub fallback_upstreams: Vec<String>,
    #[serde(default)]
    pub per_domain_upstreams: Vec<DomainUpstreams>,
    #[serde(default)]
    pub private_reverse_servers: Vec<String>,
    pub cache: CacheSettings,
    #[serde(default = "default_true")]
    pub enable_ipv6: bool,
    #[serde(default)]
    pub allowed_clients: Vec<String>,
    #[serde(default)]
    pub disallowed_clients: Vec<String>,
    #[serde(default)]
    pub disallowed_domains: Vec<String>,
    #[serde(default)]
    pub rate_limit: RateLimitSettings,
    #[serde(default)]
    pub rebinding_protection: RebindingSettings,
}

fn default_true() -> bool {
    true
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            upstreams: Vec::new(),
            load_balance: LoadBalance::Sequential,
            fallback_upstreams: Vec::new(),
            per_domain_upstreams: Vec::new(),
            private_reverse_servers: Vec::new(),
            cache: CacheSettings::default(),
            enable_ipv6: true,
            allowed_clients: Vec::new(),
            disallowed_clients: Vec::new(),
            disallowed_domains: Vec::new(),
            rate_limit: RateLimitSettings::default(),
            rebinding_protection: RebindingSettings::default(),
        }
    }
}

impl DnsSettings {
    /// Default settings matching the old config-only behavior, used to seed a
    /// fresh state database.
    pub(crate) fn seeded(config: &Config) -> Result<Self> {
        let settings = Self {
            upstreams: config.upstream.iter().map(Upstream::to_string).collect(),
            cache: CacheSettings {
                enabled: config.cache_capacity > 0,
                capacity: config.cache_capacity,
                ..CacheSettings::default()
            },
            ..Self::default()
        };
        settings
            .normalized()
            .map_err(|err| Error::Config(format!("config cannot seed dns settings: {err}")))
    }

    /// Validates every field and returns canonical strings (normalized
    /// upstreams, lowercase domains, canonical IP/CIDR). Rejects the whole
    /// update on the first invalid field.
    pub(crate) fn normalized(mut self) -> Result<Self> {
        self.upstreams = normalize_upstreams("upstreams", self.upstreams)?;
        if self.upstreams.is_empty() {
            return Err(invalid("upstreams must not be empty"));
        }
        self.fallback_upstreams =
            normalize_upstreams("fallbackUpstreams", self.fallback_upstreams)?;
        self.private_reverse_servers =
            normalize_upstreams("privateReverseServers", self.private_reverse_servers)?;

        let mut seen_domains = HashSet::new();
        for entry in &mut self.per_domain_upstreams {
            let domain = normalize_domain_field("perDomainUpstreams.domain", &entry.domain)?;
            if !seen_domains.insert(domain.clone()) {
                return Err(invalid(format!(
                    "perDomainUpstreams contains duplicate domain `{domain}`"
                )));
            }
            entry.domain = domain;
            entry.upstreams = normalize_upstreams("perDomainUpstreams.upstreams", {
                std::mem::take(&mut entry.upstreams)
            })?;
            if entry.upstreams.is_empty() {
                return Err(invalid(format!(
                    "perDomainUpstreams for `{}` must list at least one upstream",
                    entry.domain
                )));
            }
        }

        validate_cache(&self.cache)?;
        self.allowed_clients = normalize_clients("allowedClients", self.allowed_clients)?;
        self.disallowed_clients = normalize_clients("disallowedClients", self.disallowed_clients)?;
        self.disallowed_domains = normalize_domains(
            "disallowedDomains",
            std::mem::take(&mut self.disallowed_domains),
        )?;
        self.rebinding_protection.allowed_domains = normalize_domains(
            "rebindingProtection.allowedDomains",
            std::mem::take(&mut self.rebinding_protection.allowed_domains),
        )?;
        if self.rate_limit.requests_per_second == 0 {
            return Err(invalid("rateLimit.requestsPerSecond must be at least 1"));
        }
        if self.rate_limit.burst == 0 {
            return Err(invalid("rateLimit.burst must be at least 1"));
        }
        Ok(self)
    }

    pub(crate) fn to_db_json(&self) -> Result<String> {
        serde_json::to_string(self)
            .map_err(|err| Error::State(format!("encode dns settings: {err}")))
    }

    pub(crate) fn from_db_json(text: &str) -> Result<Self> {
        let settings: Self = serde_json::from_str(text)
            .map_err(|err| Error::State(format!("stored dns settings invalid: {err}")))?;
        settings
            .normalized()
            .map_err(|err| Error::State(format!("stored dns settings invalid: {err}")))
    }
}

/// Loads saved settings, or seeds and persists them from config on first start.
pub(crate) fn load_or_seed(store: &Store, config: &Config) -> Result<DnsSettings> {
    if let Some(text) = store.dns_settings()? {
        return DnsSettings::from_db_json(&text);
    }
    let settings = DnsSettings::seeded(config)?;
    store.set_dns_settings(&settings.to_db_json()?)?;
    Ok(settings)
}

pub(crate) fn normalize_upstreams(label: &str, raw: Vec<String>) -> Result<Vec<String>> {
    raw.into_iter()
        .map(|entry| {
            let parsed =
                Upstream::parse(&entry).map_err(|err| invalid(format!("{label}: {err}")))?;
            Ok(parsed.to_string())
        })
        .collect()
}

/// Validates a domain using the blocklist crate's shared hostname normalizer.
pub(crate) fn normalize_domain_field(label: &str, raw: &str) -> Result<String> {
    ferrous_blocklist::lines::normalize_domain(raw)
        .ok_or_else(|| invalid(format!("{label}: invalid domain `{raw}`")))
}

fn normalize_domains(label: &str, raw: Vec<String>) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let domain = normalize_domain_field(label, &entry)?;
        if seen.insert(domain.clone()) {
            out.push(domain);
        }
    }
    Ok(out)
}

fn normalize_clients(label: &str, raw: Vec<String>) -> Result<Vec<String>> {
    raw.into_iter()
        .map(|entry| {
            IpNet::parse(&entry)
                .map(|net| net.normalized())
                .ok_or_else(|| invalid(format!("{label}: invalid IP or CIDR `{entry}`")))
        })
        .collect()
}

fn validate_cache(cache: &CacheSettings) -> Result<()> {
    if cache.capacity > MAX_CACHE_CAPACITY {
        return Err(invalid(format!(
            "cache.capacity must be at most {MAX_CACHE_CAPACITY} (got {})",
            cache.capacity
        )));
    }
    for (label, value) in [("minTtl", cache.min_ttl), ("maxTtl", cache.max_ttl)] {
        if value > MAX_TTL_SECS {
            return Err(invalid(format!(
                "cache.{label} must be at most {MAX_TTL_SECS} seconds (got {value})"
            )));
        }
    }
    if cache.min_ttl > 0 && cache.max_ttl > 0 && cache.min_ttl > cache.max_ttl {
        return Err(invalid(format!(
            "cache.minTtl ({}) must not exceed cache.maxTtl ({})",
            cache.min_ttl, cache.max_ttl
        )));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> Error {
    Error::Config(message.into())
}
