//! REST API for Ferrous: JSON endpoints for status, blocklists, clients,
//! query log and stats, plus optional static UI hosting.

mod auth;
mod backend;
mod dns;
mod dto;
mod error;
mod guardian;
mod handlers;
mod server;
mod session;
mod wireguard;

#[cfg(test)]
mod tests;

pub use backend::Backend;
pub use dns::{
    CacheSettings, DnsSettingsView, DomainUpstreams, LoadBalance, RateLimitSettings,
    RebindingSettings,
};
pub use dto::{
    ClientPatch, ClientServicesUpdate, ClientView, CountItem, DEVICE_TYPES, DayStat, DevicePatch,
    DeviceView, EnabledService, GuardianPatch, GuardianView, ListPatch, ListView, LoginRequest,
    NewClient, NewList, NewQuota, NewTimeRequest, NewWireguardPeer, PasswordChange, QueryEntry,
    QueryLogPage, QueryLogQuery, QuotaPatch, QuotaView, ServiceSchedule, ServiceView,
    ServicesUpdate, SessionResponse, SessionView, StatsQuery, StatsView, StatusView,
    TimeRequestQuery, TimeRequestView, UpdateView, UserView, WireguardPeerCreated,
    WireguardPeerPatch, WireguardPeerView, WireguardSettingsUpdate, WireguardView,
};
pub use error::ApiError;
pub use server::{ApiConfig, router, serve};
