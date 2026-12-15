//! Runtime DNS settings API: `GET /api/dns` and full-replacement `PUT /api/dns`.
//!
//! `PUT` requires every field of the same shape `GET` returns; unknown or
//! missing fields are rejected as invalid. No DNSSEC field is exposed: full
//! validation is not implemented, and a no-op toggle would be misleading.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
};
use serde::{Deserialize, Serialize};

use crate::{ApiError, handlers::invalid, server::AppState};

/// Default cache capacity mirrored from core config (`DEFAULT_CACHE_CAPACITY`).
const DEFAULT_CAPACITY: usize = 10_000;
const DEFAULT_RATE_RPS: u32 = 100;
const DEFAULT_RATE_BURST: u32 = 200;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LoadBalance {
    #[default]
    Sequential,
    Parallel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DomainUpstreams {
    pub domain: String,
    pub upstreams: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CacheSettings {
    pub enabled: bool,
    pub capacity: usize,
    pub min_ttl: u32,
    pub max_ttl: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimitSettings {
    pub enabled: bool,
    pub requests_per_second: u32,
    pub burst: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RebindingSettings {
    pub enabled: bool,
    pub allowed_domains: Vec<String>,
}

/// Full DNS settings object; `GET` returns the normalized saved values and
/// `PUT` replaces all of them atomically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsSettingsView {
    pub upstreams: Vec<String>,
    pub load_balance: LoadBalance,
    pub fallback_upstreams: Vec<String>,
    pub per_domain_upstreams: Vec<DomainUpstreams>,
    pub private_reverse_servers: Vec<String>,
    pub cache: CacheSettings,
    pub enable_ipv6: bool,
    pub allowed_clients: Vec<String>,
    pub disallowed_clients: Vec<String>,
    pub disallowed_domains: Vec<String>,
    pub rate_limit: RateLimitSettings,
    pub rebinding_protection: RebindingSettings,
}

impl Default for DnsSettingsView {
    fn default() -> Self {
        Self {
            upstreams: vec!["udp://1.1.1.1:53".into()],
            load_balance: LoadBalance::Sequential,
            fallback_upstreams: Vec::new(),
            per_domain_upstreams: Vec::new(),
            private_reverse_servers: Vec::new(),
            cache: CacheSettings {
                enabled: true,
                capacity: DEFAULT_CAPACITY,
                min_ttl: 0,
                max_ttl: 0,
            },
            enable_ipv6: true,
            allowed_clients: Vec::new(),
            disallowed_clients: Vec::new(),
            disallowed_domains: Vec::new(),
            rate_limit: RateLimitSettings {
                enabled: false,
                requests_per_second: DEFAULT_RATE_RPS,
                burst: DEFAULT_RATE_BURST,
            },
            rebinding_protection: RebindingSettings::default(),
        }
    }
}

pub(crate) async fn get_dns(
    State(state): State<AppState>,
) -> Result<Json<DnsSettingsView>, ApiError> {
    Ok(Json(state.backend.dns_settings().await?))
}

pub(crate) async fn put_dns(
    State(state): State<AppState>,
    payload: Result<Json<DnsSettingsView>, JsonRejection>,
) -> Result<Json<DnsSettingsView>, ApiError> {
    let Json(settings) = payload.map_err(invalid)?;
    Ok(Json(state.backend.update_dns_settings(settings).await?))
}
