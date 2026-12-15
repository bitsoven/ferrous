use std::{
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
};

use crate::{
    ApiError, BlockingView, ClientView, DeviceView, DhcpLeaseView, DhcpSettingsInput,
    DhcpStaticLeaseView, DhcpView, DnsSettingsView, EncryptionView, GuardianView, ListView,
    PresetView, QueryLogQuery, QueryLogSettings, RewriteView, RuleView, ServiceView, StatsQuery,
    TimeRequestQuery, TimeRequestView, UpdateView, WireguardSettingsUpdate, WireguardView,
};

use super::fixtures::{seed_client, seed_list, seed_time_request};
use super::{devices, dhcp, dns, encryption, rules, services, wireguard};

#[derive(Clone)]
pub(crate) struct FakeState {
    pub(super) lists: Vec<ListView>,
    pub(super) clients: Vec<ClientView>,
    pub(super) services: Vec<ServiceView>,
    pub(super) guardian: GuardianView,
    pub(super) querylog_settings: QueryLogSettings,
    pub(super) time_requests: Vec<TimeRequestView>,
    pub(super) wireguard: WireguardView,
    pub(super) dhcp: DhcpView,
    pub(super) encryption: EncryptionView,
    pub(super) dhcp_leases: Vec<DhcpLeaseView>,
    pub(super) dhcp_static_leases: Vec<DhcpStaticLeaseView>,
    pub(super) devices: Vec<DeviceView>,
    pub(super) rules: Vec<RuleView>,
    pub(super) presets: Vec<PresetView>,
    pub(super) blocking: BlockingView,
    pub(super) rewrites: Vec<RewriteView>,
    pub(super) safe_search_enabled: bool,
    pub(super) dns: DnsSettingsView,
    pub(super) next_id: i64,
    pub(crate) password: String,
    pub(crate) session_active: bool,
    pub(crate) has_users: bool,
    pub(crate) logout_calls: Vec<String>,
    pub(crate) password_changes: Vec<(i64, String, String)>,
    pub(crate) last_password_change_token: Option<String>,
    pub(crate) refresh_count: usize,
    pub(crate) last_query_log: Option<QueryLogQuery>,
    pub(crate) last_stats: Option<StatsQuery>,
    pub(crate) last_time_request_query: Option<TimeRequestQuery>,
    pub(crate) last_wireguard_update: Option<WireguardSettingsUpdate>,
    pub(crate) last_dhcp_update: Option<DhcpSettingsInput>,
    pub(super) encryption_apply_error: Option<ApiError>,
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
                    household_paused_until_unix: None,
                    alert_categories: vec!["ads".into(), "adult".into()],
                    alert_webhook_configured: true,
                },
                querylog_settings: QueryLogSettings {
                    retention_days: 7,
                    anonymize_clients: false,
                },
                time_requests: vec![
                    seed_time_request(1, "pending", None),
                    seed_time_request(2, "approved", Some(1_700_000_500)),
                    seed_time_request(3, "pending", None),
                ],
                wireguard: wireguard::seed(),
                dhcp: dhcp::seed_settings(),
                encryption: encryption::seed(),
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
                has_users: false,
                logout_calls: Vec::new(),
                password_changes: Vec::new(),
                last_password_change_token: None,
                refresh_count: 0,
                last_query_log: None,
                last_stats: None,
                last_time_request_query: None,
                last_wireguard_update: None,
                last_dhcp_update: None,
                encryption_apply_error: None,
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
    pub(crate) fn set_encryption_apply_error(&self, error: Option<ApiError>) {
        self.lock().encryption_apply_error = error;
    }
    pub(crate) fn set_has_users(&self, value: bool) {
        self.lock().has_users = value;
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().expect("fake backend lock poisoned")
    }
}

pub(super) fn alloc_id(state: &mut FakeState) -> i64 {
    state.next_id += 1;
    state.next_id
}

pub(super) fn validate_ip(ip: &str) -> Result<(), ApiError> {
    ip.parse::<IpAddr>()
        .map(|_| ())
        .map_err(|_| ApiError::Invalid(format!("invalid ip address: {ip}")))
}
