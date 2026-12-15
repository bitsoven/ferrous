use std::{
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
};

use crate::{
    ApiError, ClientView, DeviceView, GuardianView, ListView, QueryLogQuery, QueryLogSettings,
    ServiceView, StatsQuery, TimeRequestQuery, TimeRequestView, UpdateView,
    WireguardSettingsUpdate, WireguardView,
};

use super::{devices, fixtures::seed_client, fixtures::seed_list, fixtures::seed_time_request};
use super::{services, wireguard};

#[derive(Clone)]
pub(crate) struct FakeState {
    pub(super) lists: Vec<ListView>,
    pub(super) clients: Vec<ClientView>,
    pub(super) services: Vec<ServiceView>,
    pub(super) guardian: GuardianView,
    pub(super) querylog_settings: QueryLogSettings,
    pub(super) time_requests: Vec<TimeRequestView>,
    pub(super) wireguard: WireguardView,
    pub(super) devices: Vec<DeviceView>,
    pub(super) next_id: i64,
    pub(crate) password: String,
    pub(crate) session_active: bool,
    pub(crate) logout_calls: Vec<String>,
    pub(crate) password_changes: Vec<(i64, String, String)>,
    pub(crate) refresh_count: usize,
    pub(crate) last_query_log: Option<QueryLogQuery>,
    pub(crate) last_stats: Option<StatsQuery>,
    pub(crate) last_time_request_query: Option<TimeRequestQuery>,
    pub(crate) last_wireguard_update: Option<WireguardSettingsUpdate>,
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
                devices: devices::seed(),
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
