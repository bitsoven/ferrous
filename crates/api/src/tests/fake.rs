use std::{
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
};

use async_trait::async_trait;

pub(crate) mod auth;
mod devices;
mod dhcp;
mod dns;
mod fixtures;
mod guardian;
mod query;
mod rules;
mod safety;
mod services;
mod wireguard;

use fixtures::{seed_client, seed_list, seed_time_request};

use crate::{
    ApiError, Backend, BlockingUpdate, BlockingView, ClientPatch, ClientServicesUpdate, ClientView,
    DevicePatch, DeviceView, DhcpLeaseView, DhcpSettingsInput, DhcpStaticLeaseInput,
    DhcpStaticLeaseView, DhcpView, DnsSettingsView, GuardianPatch, GuardianView, ListPatch,
    ListView, NewClient, NewList, NewQuota, NewRewrite, NewRule, NewTimeRequest, NewWireguardPeer,
    PresetView, QueryLogPage, QueryLogQuery, QuotaPatch, QuotaView, RewritePatch, RewriteView,
    RulePatch, RuleView, SafetyUpdate, SafetyView, ServiceView, ServicesUpdate, SessionView,
    StatsQuery, StatsView, StatusView, TimeRequestQuery, TimeRequestView, UpdateView, UserView,
    WireguardPeerCreated, WireguardPeerPatch, WireguardPeerView, WireguardSettingsUpdate,
    WireguardView,
};

#[derive(Clone)]
pub(crate) struct FakeState {
    lists: Vec<ListView>,
    clients: Vec<ClientView>,
    services: Vec<ServiceView>,
    guardian: GuardianView,
    time_requests: Vec<TimeRequestView>,
    wireguard: WireguardView,
    dhcp: DhcpView,
    dhcp_leases: Vec<DhcpLeaseView>,
    dhcp_static_leases: Vec<DhcpStaticLeaseView>,
    devices: Vec<DeviceView>,
    rules: Vec<RuleView>,
    presets: Vec<PresetView>,
    blocking: BlockingView,
    rewrites: Vec<RewriteView>,
    safe_search_enabled: bool,
    dns: DnsSettingsView,
    next_id: i64,
    pub(crate) password: String,
    pub(crate) session_active: bool,
    pub(crate) logout_calls: Vec<String>,
    pub(crate) password_changes: Vec<(i64, String, String)>,
    pub(crate) refresh_count: usize,
    pub(crate) last_query_log: Option<QueryLogQuery>,
    pub(crate) last_stats: Option<StatsQuery>,
    pub(crate) last_time_request_query: Option<TimeRequestQuery>,
    pub(crate) last_wireguard_update: Option<WireguardSettingsUpdate>,
    pub(crate) last_dhcp_update: Option<DhcpSettingsInput>,
    pub(crate) wireguard_settings_error: Option<ApiError>,
    pub(crate) update: UpdateView,
    pub(crate) update_error: Option<ApiError>,
}

pub(crate) struct FakeBackend {
    state: Mutex<FakeState>,
}

impl FakeBackend {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(FakeState {
                lists: vec![seed_list()],
                clients: vec![seed_client()],
                services: services::seed(),
                guardian: GuardianView {
                    household_paused: false,
                    alert_categories: vec!["ads".into(), "adult".into()],
                    alert_webhook_configured: true,
                },
                time_requests: vec![
                    seed_time_request(1, "pending", None),
                    seed_time_request(2, "approved", Some(1_700_000_500)),
                    seed_time_request(3, "pending", None),
                ],
                wireguard: wireguard::seed(),
                dhcp: dhcp::seed_settings(),
                dhcp_leases: dhcp::seed_leases(),
                dhcp_static_leases: dhcp::seed_static_leases(),
                devices: devices::seed(),
                rules: rules::seed_rules(),
                presets: rules::seed_presets(),
                blocking: BlockingView {
                    mode: "default".into(),
                    ipv4: None,
                    ipv6: None,
                },
                rewrites: Vec::new(),
                safe_search_enabled: false,
                dns: dns::seed(),
                next_id: 100,
                password: "secret".into(),
                session_active: true,
                logout_calls: Vec::new(),
                password_changes: Vec::new(),
                refresh_count: 0,
                last_query_log: None,
                last_stats: None,
                last_time_request_query: None,
                last_wireguard_update: None,
                last_dhcp_update: None,
                wireguard_settings_error: None,
                update: UpdateView {
                    current_version: "0.0.0-test".into(),
                    latest_version: "0.2.0".into(),
                    update_available: true,
                    release_url: "https://example.test/releases/tag/v0.2.0".into(),
                },
                update_error: None,
            }),
        })
    }
    pub(crate) fn snapshot(&self) -> FakeState {
        self.lock().clone()
    }
    pub(crate) fn set_wireguard_enabled(&self, enabled: bool) {
        self.lock().wireguard.enabled = enabled;
    }
    pub(crate) fn set_wireguard_settings_error(&self, error: Option<ApiError>) {
        self.lock().wireguard_settings_error = error;
    }
    pub(crate) fn set_update(&self, update: UpdateView) {
        self.lock().update = update;
    }
    pub(crate) fn set_update_error(&self, error: Option<ApiError>) {
        self.lock().update_error = error;
    }

    fn lock(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().expect("fake backend lock poisoned")
    }
}

fn alloc_id(state: &mut FakeState) -> i64 {
    state.next_id += 1;
    state.next_id
}

fn validate_ip(ip: &str) -> Result<(), ApiError> {
    ip.parse::<IpAddr>()
        .map(|_| ())
        .map_err(|_| ApiError::Invalid(format!("invalid ip address: {ip}")))
}

#[async_trait]
impl Backend for FakeBackend {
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
    async fn stats(&self, query: StatsQuery) -> Result<StatsView, ApiError> {
        query::stats(self, query)
    }
    async fn guardian(&self) -> Result<GuardianView, ApiError> {
        guardian::get(self)
    }
    async fn set_guardian(&self, patch: GuardianPatch) -> Result<GuardianView, ApiError> {
        guardian::set(self, patch)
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
    ) -> Result<(), ApiError> {
        auth::change_password(self, user_id, current, new)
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
}
