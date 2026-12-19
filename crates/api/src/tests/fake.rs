use async_trait::async_trait;

mod backup;
mod devices;
mod dhcp;
mod dns;
mod encryption;
mod fixtures;
mod guardian;
mod query;
mod rules;
mod safety;
mod services;
mod state;
mod wireguard;

pub(crate) mod auth;

pub(crate) use state::FakeBackend;
use state::{alloc_id, validate_ip};

use crate::{
    ApiError, Backend, BackupDocument, BlockingUpdate, BlockingView, CertificateUpload,
    ClientPatch, ClientServicesUpdate, ClientView, DevicePatch, DeviceRiskCategoryView,
    DeviceRiskDayView, DeviceRiskDomainView, DeviceRiskQuery, DeviceRiskQueryView,
    DeviceRiskSpikeView, DeviceRiskView, DeviceView, DhcpLeaseView, DhcpSettingsInput,
    DhcpStaticLeaseInput, DhcpStaticLeaseView, DhcpView, DnsSettingsView, EncryptionUpdate,
    EncryptionView, GuardianPatch, GuardianView, ListPatch, ListView, NewClient, NewList, NewQuota,
    NewRewrite, NewRule, NewTimeRequest, NewWireguardPeer, PauseRequest, PresetView, QueryLogPage,
    QueryLogQuery, QueryLogSettings, QuotaPatch, QuotaView, RestoreSummary, RewritePatch,
    RewriteView, RulePatch, RuleView, SafetyUpdate, SafetyView, SelfSignedRequest, ServiceView,
    ServicesUpdate, SessionView, StatsQuery, StatsView, StatusView, TimeRequestQuery,
    TimeRequestView, UpdateView, UserView, WireguardPeerCreated, WireguardPeerPatch,
    WireguardPeerView, WireguardSettingsUpdate, WireguardView,
};

#[async_trait]
impl Backend for FakeBackend {
    async fn backup(&self) -> Result<BackupDocument, ApiError> {
        Ok(backup::export(self))
    }
    async fn restore_backup(&self, document: BackupDocument) -> Result<RestoreSummary, ApiError> {
        backup::restore(self, document)
    }
    async fn status(&self) -> Result<StatusView, ApiError> {
        Ok(StatusView {
            version: "0.0.0-test".into(),
            uptime_secs: 42,
            queries_total: 100,
            queries_blocked: 25,
            cache_entries: 3,
            cache_capacity: 128,
            cache_hits: 10,
            cache_misses: 4,
            list_count: 1,
            client_count: 1,
        })
    }
    async fn dns_settings(&self) -> Result<DnsSettingsView, ApiError> {
        dns::get(self)
    }
    async fn update_dns_settings(
        &self,
        settings: DnsSettingsView,
    ) -> Result<DnsSettingsView, ApiError> {
        dns::update(self, settings)
    }
    async fn check_update(&self) -> Result<UpdateView, ApiError> {
        let state = self.lock();
        if let Some(error) = &state.update_error {
            return Err(error.clone());
        }
        Ok(state.update.clone())
    }
    async fn devices(&self) -> Result<Vec<DeviceView>, ApiError> {
        devices::get(self)
    }
    async fn patch_device(&self, key: String, patch: DevicePatch) -> Result<DeviceView, ApiError> {
        devices::patch(self, key, patch)
    }
    async fn device_risk(
        &self,
        key: String,
        query: DeviceRiskQuery,
    ) -> Result<DeviceRiskView, ApiError> {
        let exists = devices::get(self)?.iter().any(|device| device.key == key);
        if !exists {
            return Err(ApiError::NotFound);
        }
        let days = query.days.unwrap_or(7).clamp(1, 365);
        Ok(DeviceRiskView {
            days,
            total_queries: 0,
            blocked_queries: 0,
            risky_queries: 0,
            risky_blocked: 0,
            categories: Vec::<DeviceRiskCategoryView>::new(),
            risky_domains: Vec::<DeviceRiskDomainView>::new(),
            new_domains: Vec::<DeviceRiskDomainView>::new(),
            recent_risky: Vec::<DeviceRiskQueryView>::new(),
            daily: Vec::<DeviceRiskDayView>::new(),
            spike: Option::<DeviceRiskSpikeView>::None,
        })
    }
    async fn services(&self) -> Result<Vec<ServiceView>, ApiError> {
        services::list(self)
    }
    async fn set_services(&self, update: ServicesUpdate) -> Result<Vec<ServiceView>, ApiError> {
        services::set(self, update)
    }
    async fn set_client_services(
        &self,
        client_id: i64,
        update: ClientServicesUpdate,
    ) -> Result<ClientView, ApiError> {
        services::set_client(self, client_id, update)
    }
    async fn lists(&self) -> Result<Vec<ListView>, ApiError> {
        Ok(self.lock().lists.clone())
    }
    async fn add_list(&self, new: NewList) -> Result<ListView, ApiError> {
        if new.url.trim().is_empty() {
            return Err(ApiError::Invalid("url must not be empty".into()));
        }
        let mut state = self.lock();
        let id = alloc_id(&mut state);
        let view = ListView {
            id,
            url: new.url,
            format: new.format.unwrap_or_else(|| "hosts".into()),
            category: new.category.unwrap_or_else(|| "general".into()),
            action: new.action.unwrap_or_else(|| "block".into()),
            interval_hours: new.interval_hours.unwrap_or(24),
            enabled: true,
            blocked_rules: 0,
            allowed_rules: 0,
            skipped: 0,
            bad_regex: 0,
            last_error: None,
            updated_unix: None,
        };
        state.lists.push(view.clone());
        Ok(view)
    }
    async fn patch_list(&self, id: i64, patch: ListPatch) -> Result<ListView, ApiError> {
        if patch.interval_hours == Some(0) {
            return Err(ApiError::Invalid("intervalHours must be positive".into()));
        }
        let mut state = self.lock();
        let list = state
            .lists
            .iter_mut()
            .find(|list| list.id == id)
            .ok_or(ApiError::NotFound)?;
        if let Some(enabled) = patch.enabled {
            list.enabled = enabled;
        }
        if let Some(hours) = patch.interval_hours {
            list.interval_hours = hours;
        }
        if let Some(category) = patch.category {
            list.category = category;
        }
        if let Some(action) = patch.action {
            list.action = action;
        }
        Ok(list.clone())
    }
    async fn delete_list(&self, id: i64) -> Result<(), ApiError> {
        let mut state = self.lock();
        let before = state.lists.len();
        state.lists.retain(|list| list.id != id);
        if state.lists.len() == before {
            Err(ApiError::NotFound)
        } else {
            Ok(())
        }
    }
    async fn refresh_list(&self, id: i64) -> Result<ListView, ApiError> {
        let mut state = self.lock();
        let list = state
            .lists
            .iter()
            .find(|list| list.id == id)
            .cloned()
            .ok_or(ApiError::NotFound)?;
        state.refresh_count += 1;
        Ok(list)
    }
    async fn clients(&self) -> Result<Vec<ClientView>, ApiError> {
        Ok(self.lock().clients.clone())
    }
    async fn add_client(&self, new: NewClient) -> Result<ClientView, ApiError> {
        validate_ip(&new.ip)?;
        if new.name.trim().is_empty() {
            return Err(ApiError::Invalid("name must not be empty".into()));
        }
        let mut state = self.lock();
        let id = alloc_id(&mut state);
        let view = ClientView {
            id,
            name: new.name,
            ip: new.ip,
            enabled: true,
            list_ids: new.list_ids,
            paused: false,
            paused_until_unix: None,
            services_override: false,
            service_ids: Vec::new(),
            quotas: Vec::new(),
        };
        state.clients.push(view.clone());
        Ok(view)
    }
    async fn patch_client(&self, id: i64, patch: ClientPatch) -> Result<ClientView, ApiError> {
        let mut state = self.lock();
        let client = state
            .clients
            .iter_mut()
            .find(|client| client.id == id)
            .ok_or(ApiError::NotFound)?;
        if let Some(name) = patch.name {
            if name.trim().is_empty() {
                return Err(ApiError::Invalid("name must not be empty".into()));
            }
            client.name = name;
        }
        if let Some(enabled) = patch.enabled {
            client.enabled = enabled;
        }
        if let Some(list_ids) = patch.list_ids {
            client.list_ids = list_ids;
        }
        if let Some(paused) = patch.paused {
            client.paused = paused;
            client.paused_until_unix = None;
        }
        Ok(client.clone())
    }
    async fn delete_client(&self, id: i64) -> Result<(), ApiError> {
        let mut state = self.lock();
        let before = state.clients.len();
        state.clients.retain(|client| client.id != id);
        if state.clients.len() == before {
            Err(ApiError::NotFound)
        } else {
            Ok(())
        }
    }
    async fn query_log(&self, query: QueryLogQuery) -> Result<QueryLogPage, ApiError> {
        query::query_log(self, query)
    }
    async fn query_log_settings(&self) -> Result<QueryLogSettings, ApiError> {
        query::settings_get(self)
    }
    async fn set_query_log_settings(
        &self,
        settings: QueryLogSettings,
    ) -> Result<QueryLogSettings, ApiError> {
        query::settings_put(self, settings)
    }
    async fn stats(&self, query: StatsQuery) -> Result<StatsView, ApiError> {
        query::stats(self, query)
    }
    async fn guardian(&self) -> Result<GuardianView, ApiError> {
        guardian::get(self)
    }
    async fn set_guardian(&self, patch: GuardianPatch) -> Result<GuardianView, ApiError> {
        guardian::set(self, patch)
    }
    async fn pause_guardian(&self, pause: PauseRequest) -> Result<GuardianView, ApiError> {
        guardian::pause(self, pause)
    }
    async fn resume_guardian(&self) -> Result<GuardianView, ApiError> {
        guardian::resume(self)
    }
    async fn pause_client(&self, id: i64, pause: PauseRequest) -> Result<ClientView, ApiError> {
        guardian::pause_client(self, id, pause)
    }
    async fn resume_client(&self, id: i64) -> Result<ClientView, ApiError> {
        guardian::resume_client(self, id)
    }
    async fn add_quota(&self, client_id: i64, new: NewQuota) -> Result<QuotaView, ApiError> {
        guardian::add_quota(self, client_id, new)
    }
    async fn patch_quota(&self, id: i64, patch: QuotaPatch) -> Result<QuotaView, ApiError> {
        guardian::patch_quota(self, id, patch)
    }
    async fn delete_quota(&self, id: i64) -> Result<(), ApiError> {
        guardian::delete_quota(self, id)
    }
    async fn time_requests(
        &self,
        query: TimeRequestQuery,
    ) -> Result<Vec<TimeRequestView>, ApiError> {
        guardian::time_requests(self, query)
    }
    async fn decide_time_request(
        &self,
        id: i64,
        approve: bool,
    ) -> Result<TimeRequestView, ApiError> {
        guardian::decide_time_request(self, id, approve)
    }
    async fn create_time_request(
        &self,
        client_ip: String,
        new: NewTimeRequest,
    ) -> Result<TimeRequestView, ApiError> {
        guardian::create_time_request(self, client_ip, new)
    }
    async fn auth_required(&self) -> Result<bool, ApiError> {
        Ok(self.lock().has_users)
    }
    async fn login(&self, username: String, password: String) -> Result<SessionView, ApiError> {
        auth::login(self, username, password)
    }
    async fn session_user(&self, token: String) -> Result<Option<UserView>, ApiError> {
        auth::session_user(self, token)
    }
    async fn logout(&self, token: String) -> Result<(), ApiError> {
        auth::logout(self, token)
    }
    async fn change_password(
        &self,
        user_id: i64,
        current: String,
        new: String,
        keep_session_token: Option<String>,
    ) -> Result<(), ApiError> {
        auth::change_password(self, user_id, current, new, keep_session_token)
    }
    async fn wireguard(&self) -> Result<WireguardView, ApiError> {
        wireguard::get(self)
    }
    async fn add_wireguard_peer(
        &self,
        new: NewWireguardPeer,
    ) -> Result<WireguardPeerCreated, ApiError> {
        wireguard::add_peer(self, new)
    }
    async fn patch_wireguard_peer(
        &self,
        id: i64,
        patch: WireguardPeerPatch,
    ) -> Result<WireguardPeerView, ApiError> {
        wireguard::patch_peer(self, id, patch)
    }
    async fn delete_wireguard_peer(&self, id: i64) -> Result<(), ApiError> {
        wireguard::delete_peer(self, id)
    }
    async fn update_wireguard_settings(
        &self,
        update: WireguardSettingsUpdate,
    ) -> Result<WireguardView, ApiError> {
        wireguard::update_settings(self, update)
    }
    async fn rules(&self) -> Result<Vec<RuleView>, ApiError> {
        rules::list(self)
    }
    async fn add_rule(&self, new: NewRule) -> Result<RuleView, ApiError> {
        rules::add(self, new)
    }
    async fn patch_rule(&self, id: i64, patch: RulePatch) -> Result<RuleView, ApiError> {
        rules::patch(self, id, patch)
    }
    async fn delete_rule(&self, id: i64) -> Result<(), ApiError> {
        rules::delete(self, id)
    }
    async fn presets(&self) -> Result<Vec<PresetView>, ApiError> {
        rules::presets(self)
    }
    async fn blocking(&self) -> Result<BlockingView, ApiError> {
        rules::blocking(self)
    }
    async fn set_blocking(&self, update: BlockingUpdate) -> Result<BlockingView, ApiError> {
        rules::set_blocking(self, update)
    }
    async fn rewrites(&self) -> Result<Vec<RewriteView>, ApiError> {
        safety::list(self)
    }
    async fn add_rewrite(&self, new: NewRewrite) -> Result<RewriteView, ApiError> {
        safety::add(self, new)
    }
    async fn patch_rewrite(&self, id: i64, patch: RewritePatch) -> Result<RewriteView, ApiError> {
        safety::patch(self, id, patch)
    }
    async fn delete_rewrite(&self, id: i64) -> Result<(), ApiError> {
        safety::delete(self, id)
    }
    async fn safety(&self) -> Result<SafetyView, ApiError> {
        safety::get_settings(self)
    }
    async fn set_safety(&self, update: SafetyUpdate) -> Result<SafetyView, ApiError> {
        safety::set_settings(self, update)
    }
    async fn dhcp(&self) -> Result<DhcpView, ApiError> {
        dhcp::get(self)
    }
    async fn update_dhcp_settings(&self, input: DhcpSettingsInput) -> Result<DhcpView, ApiError> {
        dhcp::update_settings(self, input)
    }
    async fn dhcp_leases(&self) -> Result<Vec<DhcpLeaseView>, ApiError> {
        dhcp::leases(self)
    }
    async fn dhcp_static_leases(&self) -> Result<Vec<DhcpStaticLeaseView>, ApiError> {
        dhcp::static_leases(self)
    }
    async fn add_dhcp_static_lease(
        &self,
        input: DhcpStaticLeaseInput,
    ) -> Result<DhcpStaticLeaseView, ApiError> {
        dhcp::add_static(self, input)
    }
    async fn patch_dhcp_static_lease(
        &self,
        id: i64,
        input: DhcpStaticLeaseInput,
    ) -> Result<DhcpStaticLeaseView, ApiError> {
        dhcp::patch_static(self, id, input)
    }
    async fn delete_dhcp_static_lease(&self, id: i64) -> Result<(), ApiError> {
        dhcp::delete_static(self, id)
    }
    async fn encryption(&self) -> Result<EncryptionView, ApiError> {
        encryption::get(self)
    }
    async fn update_encryption(
        &self,
        update: EncryptionUpdate,
    ) -> Result<EncryptionView, ApiError> {
        encryption::update(self, update)
    }
    async fn upload_certificate(
        &self,
        upload: CertificateUpload,
    ) -> Result<EncryptionView, ApiError> {
        encryption::upload(self, upload)
    }
    async fn generate_self_signed(
        &self,
        request: SelfSignedRequest,
    ) -> Result<EncryptionView, ApiError> {
        encryption::self_signed(self, request)
    }
}
