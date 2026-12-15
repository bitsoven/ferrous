//! Wire DTOs shared with `Backend` implementations. JSON is camelCase.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusView {
    pub version: String,
    pub uptime_secs: u64,
    pub queries_total: u64,
    pub queries_blocked: u64,
    pub cache_entries: usize,
    pub cache_capacity: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub list_count: usize,
    pub client_count: usize,
}

/// Result of comparing the running binary with the latest GitHub release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateView {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListView {
    pub id: i64,
    pub url: String,
    pub format: String,
    pub category: String,
    pub action: String,
    pub interval_hours: u64,
    pub enabled: bool,
    pub blocked_rules: usize,
    pub allowed_rules: usize,
    pub skipped: usize,
    pub bad_regex: usize,
    pub last_error: Option<String>,
    pub updated_unix: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewList {
    pub url: String,
    pub format: Option<String>,
    pub interval_hours: Option<u64>,
    pub category: Option<String>,
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListPatch {
    pub enabled: Option<bool>,
    pub interval_hours: Option<u64>,
    pub category: Option<String>,
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientView {
    pub id: i64,
    pub name: String,
    pub ip: String,
    pub enabled: bool,
    pub list_ids: Vec<i64>,
    pub paused: bool,
    pub quotas: Vec<QuotaView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewClient {
    pub name: String,
    pub ip: String,
    pub list_ids: Vec<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientPatch {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub list_ids: Option<Vec<i64>>,
    pub paused: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryLogQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub blocked: Option<bool>,
    pub client: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryLogPage {
    pub total: u64,
    pub entries: Vec<QueryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryEntry {
    pub ts: i64,
    pub client: String,
    pub name: String,
    pub qtype: u16,
    pub rcode: u16,
    pub blocked: bool,
    pub latency_us: u64,
    pub category: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsQuery {
    pub days: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsView {
    pub days: Vec<DayStat>,
    pub top_blocked: Vec<CountItem>,
    pub top_clients: Vec<CountItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DayStat {
    pub date: String,
    pub total: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CountItem {
    pub key: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaView {
    pub id: i64,
    pub category: String,
    pub minutes: u32,
    pub days_mask: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewQuota {
    pub category: String,
    pub minutes: u32,
    pub days_mask: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaPatch {
    pub minutes: Option<u32>,
    pub days_mask: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardianView {
    pub household_paused: bool,
    pub alert_categories: Vec<String>,
    pub alert_webhook_configured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardianPatch {
    pub household_paused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeRequestView {
    pub id: i64,
    pub client_id: i64,
    pub client_name: String,
    pub client_ip: String,
    pub category: String,
    pub minutes: u32,
    pub status: String,
    pub created_unix: i64,
    pub decided_unix: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewTimeRequest {
    pub category: String,
    pub minutes: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeRequestQuery {
    pub status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserView {
    pub id: i64,
    pub username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    pub user: UserView,
    pub token: String,
    pub expires_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionResponse {
    pub authenticated: bool,
    pub auth_required: bool,
    pub user: Option<UserView>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordChange {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireguardPeerView {
    pub id: i64,
    pub name: String,
    pub tunnel_ip: String,
    pub public_key: String,
    pub enabled: bool,
    pub keepalive_secs: Option<u16>,
    pub created_unix: i64,
    /// True when a Client row already exists for this tunnel IP.
    pub client_configured: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireguardView {
    /// Server key, listen address and DNS IP are all configured.
    pub configured: bool,
    /// Configured and switched on.
    pub enabled: bool,
    pub listen: Option<String>,
    pub dns_ip: Option<String>,
    pub server_public_key: Option<String>,
    pub peers: Vec<WireguardPeerView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireguardSettingsUpdate {
    pub enabled: bool,
    /// Required when enabling (and when no previous value exists).
    pub listen: Option<String>,
    /// Required when enabling (and when no previous value exists).
    pub dns_ip: Option<String>,
    /// Generate a fresh server key pair; invalidates every client profile.
    pub rotate_server_key: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewWireguardPeer {
    pub name: Option<String>,
    pub tunnel_ip: String,
    pub keepalive_secs: Option<u16>,
    /// Public host:port the phone should dial; when present a client config is returned.
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireguardPeerCreated {
    pub peer: WireguardPeerView,
    /// Shown exactly once, never stored server-side.
    pub private_key: String,
    /// Ready-to-paste WireGuard profile; None when no endpoint was supplied.
    pub client_config: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireguardPeerPatch {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub keepalive_secs: Option<u16>,
}
