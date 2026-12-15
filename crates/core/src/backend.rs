//! `ferrous-api` backend: the REST/UI facade over the store, filter, Guardian,
//! cache and query log.

use std::net::IpAddr;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use ferrous_api::{
    ApiError, Backend, BackupDocument, CertificateUpload, ClientPatch, ClientView, DhcpLeaseView,
    DhcpSettingsInput, DhcpStaticLeaseInput, DhcpStaticLeaseView, DhcpView, DnsSettingsView,
    EncryptionUpdate, EncryptionView, ListPatch, ListView, NewClient, NewList, NewRewrite,
    PauseRequest, QueryLogQuery, QueryLogSettings, RestoreSummary, RewritePatch, RewriteView,
    SafetyUpdate, SafetyView, SelfSignedRequest, StatsQuery, StatsView, StatusView, UpdateView,
};

use crate::cache::Cache;
use crate::devices::Devices;
use crate::dhcp::DhcpManager;
use crate::dns_settings::SharedDns;
use crate::error::Error;
use crate::filter::Filter;
use crate::guardian::{Guardian, unix_now};
use crate::lists;
use crate::logquery::LogReader;
use crate::source;
use crate::state::Store;
use crate::wg_manager::WireguardManager;
use views::{api, client_view, list_view};

mod auth;
mod backup;
mod devices;
mod dhcp;
pub(crate) mod dns;
pub(crate) mod encryption;
mod guardian;
mod querylog;
mod rules;
mod safety;
mod services;
mod update;
mod views;
mod wireguard;

const DEFAULT_INTERVAL_HOURS: u64 = 24;
const DEFAULT_LIST_CATEGORY: &str = "ads";
const DEFAULT_LIST_ACTION: &str = "block";

pub(crate) struct ApiBackend {
    pub(super) store: Arc<Store>,
    pub(super) filter: Filter,
    pub(super) cache: Arc<Mutex<Cache>>,
    pub(super) log: Option<LogReader>,
    pub(super) http: reqwest::Client,
    pub(super) guardian: Arc<Guardian>,
    pub(super) alert_categories: Vec<String>,
    pub(super) alert_webhook_configured: bool,
    pub(super) wireguard: Arc<WireguardManager>,
    pub(super) dhcp: Arc<DhcpManager>,
    pub(super) devices: Arc<Devices>,
    pub(super) dns: SharedDns,
    pub(super) encryption: Arc<crate::encryption::EncryptionManager>,
    pub(super) started: Instant,
    pub(super) querylog_retention: Arc<AtomicU32>,
}

/// Everything the API backend needs, bundled to keep `new` readable.
pub(crate) struct ApiBackendDeps {
    pub store: Arc<Store>,
    pub filter: Filter,
    pub cache: Arc<Mutex<Cache>>,
    pub log_path: Option<std::path::PathBuf>,
    pub guardian: Arc<Guardian>,
    pub alert_categories: Vec<String>,
    pub alert_webhook_configured: bool,
    pub wireguard: Arc<WireguardManager>,
    pub dhcp: Arc<DhcpManager>,
    pub devices: Arc<Devices>,
    pub dns: SharedDns,
    pub querylog_retention: Arc<AtomicU32>,
    pub encryption: Arc<crate::encryption::EncryptionManager>,
}

impl ApiBackend {
    pub(crate) fn new(deps: ApiBackendDeps) -> Result<Self, Error> {
        Ok(Self {
            store: deps.store,
            filter: deps.filter,
            cache: deps.cache,
            log: deps.log_path.as_deref().map(LogReader::new),
            http: source::http_client()?,
            guardian: deps.guardian,
            alert_categories: deps.alert_categories,
            alert_webhook_configured: deps.alert_webhook_configured,
            wireguard: deps.wireguard,
            dhcp: deps.dhcp,
            devices: deps.devices,
            dns: deps.dns,
            encryption: deps.encryption,
            started: Instant::now(),
            querylog_retention: deps.querylog_retention,
        })
    }
}

#[async_trait]
impl Backend for ApiBackend {
    async fn backup(&self) -> Result<BackupDocument, ApiError> {
        self.backup_api().await
    }

    async fn restore_backup(&self, document: BackupDocument) -> Result<RestoreSummary, ApiError> {
        self.restore_backup_api(document).await
    }

    async fn status(&self) -> Result<StatusView, ApiError> {
        let (stats, entries, capacity) = {
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (cache.stats(), cache.len(), cache.capacity())
        };
        let (queries_total, queries_blocked) = self.log_totals()?;

        Ok(StatusView {
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_secs: self.started.elapsed().as_secs(),
            queries_total,
            queries_blocked,
            cache_entries: entries,
            cache_capacity: capacity,
            cache_hits: stats.hits,
            cache_misses: stats.misses,
            list_count: self.store.lists().map_err(api)?.len(),
            client_count: self.store.count_clients().map_err(api)?,
        })
    }

    async fn dns_settings(&self) -> Result<DnsSettingsView, ApiError> {
        self.dns_settings_api().await
    }

    async fn update_dns_settings(
        &self,
        settings: DnsSettingsView,
    ) -> Result<DnsSettingsView, ApiError> {
        self.update_dns_settings_api(settings).await
    }

    async fn check_update(&self) -> Result<UpdateView, ApiError> {
        self.check_update_api().await
    }

    async fn devices(&self) -> Result<Vec<ferrous_api::DeviceView>, ApiError> {
        self.devices_api().await
    }

    async fn patch_device(
        &self,
        key: String,
        patch: ferrous_api::DevicePatch,
    ) -> Result<ferrous_api::DeviceView, ApiError> {
        self.patch_device_api(key, patch).await
    }

    async fn services(&self) -> Result<Vec<ferrous_api::ServiceView>, ApiError> {
        self.services_api().await
    }

    async fn set_services(
        &self,
        update: ferrous_api::ServicesUpdate,
    ) -> Result<Vec<ferrous_api::ServiceView>, ApiError> {
        self.set_services_api(update).await
    }

    async fn set_client_services(
        &self,
        client_id: i64,
        update: ferrous_api::ClientServicesUpdate,
    ) -> Result<ferrous_api::ClientView, ApiError> {
        self.set_client_services_api(client_id, update).await
    }

    async fn lists(&self) -> Result<Vec<ListView>, ApiError> {
        Ok(self
            .store
            .lists()
            .map_err(api)?
            .iter()
            .map(list_view)
            .collect())
    }

    async fn add_list(&self, new: NewList) -> Result<ListView, ApiError> {
        let url = new.url.trim();
        if url.is_empty() {
            return Err(ApiError::Invalid("url must not be empty".into()));
        }
        let format = new.format.unwrap_or_else(|| "auto".to_string());
        ferrous_blocklist::Format::parse_name(&format)
            .map_err(|err| ApiError::Invalid(err.to_string()))?;
        let interval = new.interval_hours.unwrap_or(DEFAULT_INTERVAL_HOURS);
        if interval == 0 {
            return Err(ApiError::Invalid("intervalHours must be at least 1".into()));
        }
        let category = new.category.unwrap_or_else(|| DEFAULT_LIST_CATEGORY.into());
        let action = new.action.unwrap_or_else(|| DEFAULT_LIST_ACTION.into());

        let row = self
            .store
            .insert_list(url, &format, interval, &category, &action)
            .map_err(api)?;
        // A failed first fetch is recorded on the row, not turned into a create
        // failure: the subscription exists and the UI shows the error.
        let _ = lists::install_list(&self.http, &self.store, &self.filter, row.id).await;
        self.fresh_list(row.id).await
    }

    async fn patch_list(&self, id: i64, patch: ListPatch) -> Result<ListView, ApiError> {
        let row = self
            .store
            .list(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;

        if let Some(interval) = patch.interval_hours {
            if interval == 0 {
                return Err(ApiError::Invalid("intervalHours must be at least 1".into()));
            }
            self.store.set_list_interval(id, interval).map_err(api)?;
        }
        let mut metadata_changed = false;
        if let Some(category) = &patch.category {
            self.store.set_list_category(id, category).map_err(api)?;
            metadata_changed = true;
        }
        if let Some(action) = &patch.action {
            self.store.set_list_action(id, action).map_err(api)?;
            metadata_changed = true;
        }
        if metadata_changed {
            lists::update_metadata(&self.store, &self.filter, id).map_err(api)?;
        }
        if let Some(enabled) = patch.enabled
            && enabled != row.enabled
        {
            self.store.set_list_enabled(id, enabled).map_err(api)?;
            if enabled {
                let _ = lists::install_list(&self.http, &self.store, &self.filter, id).await;
            } else {
                lists::uninstall_list(&self.store, &self.filter, id);
            }
        }
        self.fresh_list(id).await
    }

    async fn delete_list(&self, id: i64) -> Result<(), ApiError> {
        self.store.delete_list(id).map_err(api)?;
        lists::uninstall_list(&self.store, &self.filter, id);
        // Deleting the list cascades client assignments.
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;
        Ok(())
    }

    async fn refresh_list(&self, id: i64) -> Result<ListView, ApiError> {
        lists::refresh_list(&self.http, &self.store, &self.filter, id)
            .await
            .map_err(api)?;
        self.fresh_list(id).await
    }

    async fn clients(&self) -> Result<Vec<ClientView>, ApiError> {
        let quotas = self.store.quotas().map_err(api)?;
        let now = unix_now();
        Ok(self
            .store
            .clients()
            .map_err(api)?
            .iter()
            .map(|client| client_view(client, &quotas, now))
            .collect())
    }

    async fn add_client(&self, new: NewClient) -> Result<ClientView, ApiError> {
        let name = new.name.trim();
        if name.is_empty() {
            return Err(ApiError::Invalid("name must not be empty".into()));
        }
        let ip: IpAddr = new
            .ip
            .trim()
            .parse()
            .map_err(|_| ApiError::Invalid(format!("invalid IP address `{}`", new.ip)))?;

        let row = self
            .store
            .insert_client(name, ip, &new.list_ids)
            .map_err(api)?;
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;
        crate::services::sync_filter(&self.store, &self.filter).map_err(api)?;
        self.guardian.reload().map_err(api)?;
        Ok(client_view(&row, &[], unix_now()))
    }

    async fn patch_client(&self, id: i64, patch: ClientPatch) -> Result<ClientView, ApiError> {
        let row = self
            .store
            .client(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;

        if let Some(name) = &patch.name {
            let name = name.trim();
            if name.is_empty() {
                return Err(ApiError::Invalid("name must not be empty".into()));
            }
            self.store.set_client_name(id, name).map_err(api)?;
        }
        if let Some(enabled) = patch.enabled
            && enabled != row.enabled
        {
            self.store.set_client_enabled(id, enabled).map_err(api)?;
        }
        if let Some(paused) = patch.paused {
            self.store.set_client_paused(id, paused).map_err(api)?;
        }
        if let Some(list_ids) = &patch.list_ids {
            self.store.set_client_lists(id, list_ids).map_err(api)?;
        }
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;
        crate::services::sync_filter(&self.store, &self.filter).map_err(api)?;
        self.guardian.reload().map_err(api)?;

        let updated = self
            .store
            .client(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;
        let quotas = self.store.quotas().map_err(api)?;
        Ok(client_view(&updated, &quotas, unix_now()))
    }

    async fn delete_client(&self, id: i64) -> Result<(), ApiError> {
        self.store.delete_client(id).map_err(api)?;
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;
        crate::services::sync_filter(&self.store, &self.filter).map_err(api)?;
        self.guardian.reload().map_err(api)?;
        Ok(())
    }

    async fn query_log(&self, query: QueryLogQuery) -> Result<ferrous_api::QueryLogPage, ApiError> {
        self.query_log_api(query).await
    }

    async fn query_log_settings(&self) -> Result<QueryLogSettings, ApiError> {
        self.query_log_settings_api().await
    }

    async fn set_query_log_settings(
        &self,
        settings: QueryLogSettings,
    ) -> Result<QueryLogSettings, ApiError> {
        self.set_query_log_settings_api(settings).await
    }

    async fn stats(&self, query: StatsQuery) -> Result<StatsView, ApiError> {
        self.stats_api(query).await
    }

    async fn guardian(&self) -> Result<ferrous_api::GuardianView, ApiError> {
        self.guardian_api().await
    }

    async fn set_guardian(
        &self,
        patch: ferrous_api::GuardianPatch,
    ) -> Result<ferrous_api::GuardianView, ApiError> {
        self.set_guardian_api(patch).await
    }

    async fn pause_guardian(
        &self,
        pause: PauseRequest,
    ) -> Result<ferrous_api::GuardianView, ApiError> {
        self.pause_guardian_api(pause).await
    }

    async fn resume_guardian(&self) -> Result<ferrous_api::GuardianView, ApiError> {
        self.resume_guardian_api().await
    }

    async fn pause_client(&self, id: i64, pause: PauseRequest) -> Result<ClientView, ApiError> {
        self.pause_client_api(id, pause).await
    }

    async fn resume_client(&self, id: i64) -> Result<ClientView, ApiError> {
        self.resume_client_api(id).await
    }

    async fn add_quota(
        &self,
        client_id: i64,
        new: ferrous_api::NewQuota,
    ) -> Result<ferrous_api::QuotaView, ApiError> {
        self.add_quota_api(client_id, new).await
    }

    async fn patch_quota(
        &self,
        id: i64,
        patch: ferrous_api::QuotaPatch,
    ) -> Result<ferrous_api::QuotaView, ApiError> {
        self.patch_quota_api(id, patch).await
    }

    async fn delete_quota(&self, id: i64) -> Result<(), ApiError> {
        self.delete_quota_api(id).await
    }

    async fn time_requests(
        &self,
        query: ferrous_api::TimeRequestQuery,
    ) -> Result<Vec<ferrous_api::TimeRequestView>, ApiError> {
        self.time_requests_api(query).await
    }

    async fn decide_time_request(
        &self,
        id: i64,
        approve: bool,
    ) -> Result<ferrous_api::TimeRequestView, ApiError> {
        self.decide_time_request_api(id, approve).await
    }

    async fn create_time_request(
        &self,
        client_ip: String,
        new: ferrous_api::NewTimeRequest,
    ) -> Result<ferrous_api::TimeRequestView, ApiError> {
        self.create_time_request_api(client_ip, new).await
    }

    async fn login(
        &self,
        username: String,
        password: String,
    ) -> Result<ferrous_api::SessionView, ApiError> {
        self.login_api(username, password).await
    }

    async fn session_user(&self, token: String) -> Result<Option<ferrous_api::UserView>, ApiError> {
        self.session_user_api(token).await
    }

    async fn logout(&self, token: String) -> Result<(), ApiError> {
        self.logout_api(token).await
    }

    async fn change_password(
        &self,
        user_id: i64,
        current: String,
        new: String,
    ) -> Result<(), ApiError> {
        self.change_password_api(user_id, current, new).await
    }

    async fn wireguard(&self) -> Result<ferrous_api::WireguardView, ApiError> {
        self.wireguard_api().await
    }

    async fn add_wireguard_peer(
        &self,
        new: ferrous_api::NewWireguardPeer,
    ) -> Result<ferrous_api::WireguardPeerCreated, ApiError> {
        self.add_wireguard_peer_api(new).await
    }

    async fn patch_wireguard_peer(
        &self,
        id: i64,
        patch: ferrous_api::WireguardPeerPatch,
    ) -> Result<ferrous_api::WireguardPeerView, ApiError> {
        self.patch_wireguard_peer_api(id, patch).await
    }

    async fn delete_wireguard_peer(&self, id: i64) -> Result<(), ApiError> {
        self.delete_wireguard_peer_api(id).await
    }

    async fn update_wireguard_settings(
        &self,
        update: ferrous_api::WireguardSettingsUpdate,
    ) -> Result<ferrous_api::WireguardView, ApiError> {
        self.update_wireguard_settings_api(update).await
    }

    async fn rules(&self) -> Result<Vec<ferrous_api::RuleView>, ApiError> {
        self.rules_api().await
    }

    async fn add_rule(&self, new: ferrous_api::NewRule) -> Result<ferrous_api::RuleView, ApiError> {
        self.add_rule_api(new).await
    }

    async fn patch_rule(
        &self,
        id: i64,
        patch: ferrous_api::RulePatch,
    ) -> Result<ferrous_api::RuleView, ApiError> {
        self.patch_rule_api(id, patch).await
    }

    async fn delete_rule(&self, id: i64) -> Result<(), ApiError> {
        self.delete_rule_api(id).await
    }

    async fn presets(&self) -> Result<Vec<ferrous_api::PresetView>, ApiError> {
        self.presets_api().await
    }

    async fn blocking(&self) -> Result<ferrous_api::BlockingView, ApiError> {
        self.blocking_api().await
    }

    async fn set_blocking(
        &self,
        update: ferrous_api::BlockingUpdate,
    ) -> Result<ferrous_api::BlockingView, ApiError> {
        self.set_blocking_api(update).await
    }

    async fn rewrites(&self) -> Result<Vec<RewriteView>, ApiError> {
        self.rewrites_api().await
    }

    async fn add_rewrite(&self, new: NewRewrite) -> Result<RewriteView, ApiError> {
        self.add_rewrite_api(new).await
    }

    async fn patch_rewrite(&self, id: i64, patch: RewritePatch) -> Result<RewriteView, ApiError> {
        self.patch_rewrite_api(id, patch).await
    }

    async fn delete_rewrite(&self, id: i64) -> Result<(), ApiError> {
        self.delete_rewrite_api(id).await
    }

    async fn safety(&self) -> Result<SafetyView, ApiError> {
        self.safety_api().await
    }

    async fn set_safety(&self, update: SafetyUpdate) -> Result<SafetyView, ApiError> {
        self.set_safety_api(update).await
    }

    async fn dhcp(&self) -> Result<DhcpView, ApiError> {
        self.dhcp_api().await
    }

    async fn update_dhcp_settings(&self, input: DhcpSettingsInput) -> Result<DhcpView, ApiError> {
        self.update_dhcp_settings_api(input).await
    }

    async fn dhcp_leases(&self) -> Result<Vec<DhcpLeaseView>, ApiError> {
        self.dhcp_leases_api().await
    }

    async fn dhcp_static_leases(&self) -> Result<Vec<DhcpStaticLeaseView>, ApiError> {
        self.dhcp_static_leases_api().await
    }

    async fn add_dhcp_static_lease(
        &self,
        input: DhcpStaticLeaseInput,
    ) -> Result<DhcpStaticLeaseView, ApiError> {
        self.add_dhcp_static_lease_api(input).await
    }

    async fn patch_dhcp_static_lease(
        &self,
        id: i64,
        input: DhcpStaticLeaseInput,
    ) -> Result<DhcpStaticLeaseView, ApiError> {
        self.patch_dhcp_static_lease_api(id, input).await
    }

    async fn delete_dhcp_static_lease(&self, id: i64) -> Result<(), ApiError> {
        self.delete_dhcp_static_lease_api(id).await
    }

    async fn encryption(&self) -> Result<EncryptionView, ApiError> {
        self.encryption_api().await
    }

    async fn update_encryption(
        &self,
        update: EncryptionUpdate,
    ) -> Result<EncryptionView, ApiError> {
        self.update_encryption_api(update).await
    }

    async fn upload_certificate(
        &self,
        upload: CertificateUpload,
    ) -> Result<EncryptionView, ApiError> {
        self.upload_certificate_api(upload).await
    }

    async fn generate_self_signed(
        &self,
        request: SelfSignedRequest,
    ) -> Result<EncryptionView, ApiError> {
        self.generate_self_signed_api(request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_mapping_is_explicit() {
        assert!(matches!(api(Error::NotFound), ApiError::NotFound));
        assert!(matches!(
            api(Error::Conflict("dup".into())),
            ApiError::Conflict(_)
        ));
        assert!(matches!(
            api(Error::Config("bad".into())),
            ApiError::Invalid(_)
        ));
        assert!(matches!(
            api(Error::State("db".into())),
            ApiError::Unavailable(_)
        ));
    }
}
