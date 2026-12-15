//! `/api/dns` backend methods: normalize/validate, persist, then apply the
//! compiled settings and cache policy live.

use std::sync::Arc;

use ferrous_api::{
    ApiError, CacheSettings as CacheView, DnsSettingsView, DomainUpstreams as DomainView,
    LoadBalance as LoadBalanceView, RateLimitSettings as RateLimitView,
    RebindingSettings as RebindingView,
};

use super::{ApiBackend, api};
use crate::dns_settings::{
    CacheSettings, DnsSettings, DomainUpstreams, LoadBalance, RateLimitSettings, RebindingSettings,
    RuntimeDns, runtime,
};

impl ApiBackend {
    pub(super) async fn dns_settings_api(&self) -> Result<DnsSettingsView, ApiError> {
        let text = self
            .store
            .dns_settings()
            .map_err(api)?
            .ok_or_else(|| ApiError::Unavailable("dns settings are not seeded".into()))?;
        let settings = DnsSettings::from_db_json(&text).map_err(api)?;
        Ok(from_core(&settings))
    }

    pub(super) async fn update_dns_settings_api(
        &self,
        view: DnsSettingsView,
    ) -> Result<DnsSettingsView, ApiError> {
        let settings = to_core(view).normalized().map_err(api)?;
        // Compile before touching persistence so a bad config leaves state and
        // runtime untouched.
        let compiled = Arc::new(RuntimeDns::compile(&settings).map_err(api)?);
        let json = settings.to_db_json().map_err(api)?;
        self.store.set_dns_settings(&json).map_err(api)?;

        {
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.apply(
                settings.cache.enabled,
                settings.cache.capacity,
                settings.cache.min_ttl,
                settings.cache.max_ttl,
            );
        }
        runtime::replace(&self.dns, compiled);
        Ok(from_core(&settings))
    }
}

pub(crate) fn to_core(view: DnsSettingsView) -> DnsSettings {
    DnsSettings {
        upstreams: view.upstreams,
        load_balance: match view.load_balance {
            LoadBalanceView::Sequential => LoadBalance::Sequential,
            LoadBalanceView::Parallel => LoadBalance::Parallel,
        },
        fallback_upstreams: view.fallback_upstreams,
        per_domain_upstreams: view
            .per_domain_upstreams
            .into_iter()
            .map(|entry| DomainUpstreams {
                domain: entry.domain,
                upstreams: entry.upstreams,
            })
            .collect(),
        private_reverse_servers: view.private_reverse_servers,
        cache: CacheSettings {
            enabled: view.cache.enabled,
            capacity: view.cache.capacity,
            min_ttl: view.cache.min_ttl,
            max_ttl: view.cache.max_ttl,
        },
        enable_ipv6: view.enable_ipv6,
        allowed_clients: view.allowed_clients,
        disallowed_clients: view.disallowed_clients,
        disallowed_domains: view.disallowed_domains,
        rate_limit: RateLimitSettings {
            enabled: view.rate_limit.enabled,
            requests_per_second: view.rate_limit.requests_per_second,
            burst: view.rate_limit.burst,
        },
        rebinding_protection: RebindingSettings {
            enabled: view.rebinding_protection.enabled,
            allowed_domains: view.rebinding_protection.allowed_domains,
        },
    }
}

pub(crate) fn from_core(settings: &DnsSettings) -> DnsSettingsView {
    DnsSettingsView {
        upstreams: settings.upstreams.clone(),
        load_balance: match settings.load_balance {
            LoadBalance::Sequential => LoadBalanceView::Sequential,
            LoadBalance::Parallel => LoadBalanceView::Parallel,
        },
        fallback_upstreams: settings.fallback_upstreams.clone(),
        per_domain_upstreams: settings
            .per_domain_upstreams
            .iter()
            .map(|entry| DomainView {
                domain: entry.domain.clone(),
                upstreams: entry.upstreams.clone(),
            })
            .collect(),
        private_reverse_servers: settings.private_reverse_servers.clone(),
        cache: CacheView {
            enabled: settings.cache.enabled,
            capacity: settings.cache.capacity,
            min_ttl: settings.cache.min_ttl,
            max_ttl: settings.cache.max_ttl,
        },
        enable_ipv6: settings.enable_ipv6,
        allowed_clients: settings.allowed_clients.clone(),
        disallowed_clients: settings.disallowed_clients.clone(),
        disallowed_domains: settings.disallowed_domains.clone(),
        rate_limit: RateLimitView {
            enabled: settings.rate_limit.enabled,
            requests_per_second: settings.rate_limit.requests_per_second,
            burst: settings.rate_limit.burst,
        },
        rebinding_protection: RebindingView {
            enabled: settings.rebinding_protection.enabled,
            allowed_domains: settings.rebinding_protection.allowed_domains.clone(),
        },
    }
}
