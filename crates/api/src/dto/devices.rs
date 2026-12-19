use serde::{Deserialize, Serialize};

/// Device types accepted by `PATCH /api/devices/{key}` and the UI.
pub const DEVICE_TYPES: &[&str] = &[
    "phone", "tablet", "laptop", "desktop", "tv", "console", "speaker", "iot", "printer", "router",
    "server", "other",
];

/// One device discovered on the LAN, by DHCP leases or through WireGuard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceView {
    /// Stable identifier: `mac:<mac>` when the MAC is known, else `ip:<ip>`.
    pub key: String,
    /// User-assigned label, if any.
    pub label: Option<String>,
    /// Hostname from a DHCP lease, if known.
    pub hostname: Option<String>,
    pub ip: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    /// One of [`DEVICE_TYPES`].
    pub device_type: String,
    /// `user` when `device_type` comes from an override, else `auto`.
    pub type_source: String,
    pub online: bool,
    /// `lan` or `wireguard`.
    pub connection: String,
    pub interface: Option<String>,
    /// Where the device was discovered: neighbor, dhcp, dns, client, wireguard.
    pub sources: Vec<String>,
    pub first_seen_unix: Option<i64>,
    pub last_seen_unix: Option<i64>,
    pub queries_24h: u64,
    pub lease_expires_unix: Option<i64>,
    pub client_id: Option<i64>,
    pub client_name: Option<String>,
    pub wireguard_peer_name: Option<String>,
}

/// `label`: omitted keeps it, empty string clears it, other text sets it.
/// `device_type`: omitted keeps it, empty string clears the override (auto),
/// otherwise it must be one of [`DEVICE_TYPES`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicePatch {
    pub label: Option<String>,
    pub device_type: Option<String>,
}

/// `GET /api/devices/{key}/risk?days=7`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRiskQuery {
    pub days: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRiskCategoryView {
    pub category: String,
    pub queries: u64,
    pub blocked: u64,
    pub allowed: u64,
    pub last_seen_unix: i64,
    pub risky: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRiskDomainView {
    pub domain: String,
    pub category: Option<String>,
    pub queries: u64,
    pub blocked: u64,
    pub allowed: u64,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
    pub new_in_period: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRiskQueryView {
    pub ts_unix: i64,
    pub domain: String,
    pub category: String,
    pub blocked: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRiskDayView {
    pub date: String,
    pub total: u64,
    pub blocked: u64,
    pub risky: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRiskSpikeView {
    pub date: String,
    pub total: u64,
    pub baseline: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRiskView {
    pub days: u32,
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub risky_queries: u64,
    pub risky_blocked: u64,
    pub categories: Vec<DeviceRiskCategoryView>,
    pub risky_domains: Vec<DeviceRiskDomainView>,
    pub new_domains: Vec<DeviceRiskDomainView>,
    pub recent_risky: Vec<DeviceRiskQueryView>,
    pub daily: Vec<DeviceRiskDayView>,
    pub spike: Option<DeviceRiskSpikeView>,
}
