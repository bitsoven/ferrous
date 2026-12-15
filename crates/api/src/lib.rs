//! REST API for Ferrous: JSON endpoints for status, blocklists, clients,
//! query log and stats, plus optional static UI hosting.

mod auth;
mod backend;
mod dto;
mod error;
mod guardian;
mod handlers;
mod rules;
mod server;
mod session;
mod wireguard;

#[cfg(test)]
mod tests;

pub use backend::Backend;
pub use dto::{
    ClientPatch, ClientServicesUpdate, ClientView, CountItem, DEVICE_TYPES, DayStat, DevicePatch,
    DeviceView, EnabledService, GuardianPatch, GuardianView, ListPatch, ListView, LoginRequest,
    NewClient, NewList, NewQuota, NewTimeRequest, NewWireguardPeer, PasswordChange, PauseRequest,
    QueryEntry, QueryLogPage, QueryLogQuery, QueryLogSettings, QuotaPatch, QuotaView,
    ServiceSchedule, ServiceView, ServicesUpdate, SessionResponse, SessionView, StatsQuery,
    StatsView, StatusView, TimeRequestQuery, TimeRequestView, UpdateView, UserView,
    WireguardPeerCreated, WireguardPeerPatch, WireguardPeerView, WireguardSettingsUpdate,
    WireguardView,
};
pub use error::ApiError;
pub use rules::{
    MAX_PAUSE_MINUTES, MAX_RETENTION_DAYS, MAX_SEARCH_CHARS, MIN_PAUSE_MINUTES, MIN_RETENTION_DAYS,
    normalize_search, validate_pause_minutes, validate_query_log_settings,
};
pub use server::{ApiConfig, router, serve};
