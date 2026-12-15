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

/// Local-time window in which a blocked service is active.
/// `days_mask` bit 0 = Monday .. bit 6 = Sunday, matching Guardian quotas.
/// Minutes are 0..=1439 for `start_minute` and 1..=1440 for `end_minute`;
/// `start_minute < end_minute` is a same-day window, `start_minute >
/// end_minute` wraps past midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceSchedule {
    pub days_mask: u8,
    pub start_minute: u16,
    pub end_minute: u16,
}

/// A built-in service that can be blocked as a unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceView {
    pub id: String,
    pub name: String,
    pub category: String,
    pub domain_count: usize,
    pub enabled: bool,
    pub schedule: Option<ServiceSchedule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnabledService {
    pub id: String,
    pub schedule: Option<ServiceSchedule>,
}

/// `PUT /api/services`: replaces the global enabled set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServicesUpdate {
    pub enabled: Vec<EnabledService>,
}

/// `PUT /api/clients/{id}/services`: custom set replaces the global set for
/// that client; `override = false` restores inheriting the global set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientServicesUpdate {
    #[serde(rename = "override")]
    pub services_override: bool,
    pub service_ids: Vec<String>,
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

/// One custom filter rule. `kind` is `"allow"` for `@@` rules, else `"block"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleView {
    pub id: i64,
    pub text: String,
    pub enabled: bool,
    pub created_unix: i64,
    pub kind: String,
}

/// `POST /api/rules`; `enabled` defaults to true.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewRule {
    pub text: String,
    pub enabled: Option<bool>,
}

/// `PATCH /api/rules/{id}`; omitted fields are unchanged.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulePatch {
    pub enabled: Option<bool>,
    pub text: Option<String>,
}

/// One curated blocklist preset; install it with `POST /api/lists`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresetView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub url: String,
    pub format: String,
}

/// Shape of a blocked query: `default`, `nxdomain`, `refused` or `custom`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockingView {
    pub mode: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
}

/// `PUT /api/blocking`; `custom` mode requires both addresses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockingUpdate {
    pub mode: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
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
    pub paused_until_unix: Option<i64>,
    pub services_override: bool,
    pub service_ids: Vec<String>,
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
    pub q: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryLogSettings {
    pub retention_days: u32,
    pub anonymize_clients: bool,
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
    pub top_queried: Vec<CountItem>,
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
    pub household_paused_until_unix: Option<i64>,
    pub alert_categories: Vec<String>,
    pub alert_webhook_configured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardianPatch {
    pub household_paused: bool,
}

/// `POST /api/guardian/pause` and `POST /api/clients/{id}/pause` body.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PauseRequest {
    pub minutes: u32,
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

/// One custom DNS rewrite record (`A`, `AAAA` or `CNAME`, domain may start
/// with the leftmost wildcard label `*.`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RewriteView {
    pub id: i64,
    pub domain: String,
    pub answer: String,
    /// `A`, `AAAA` or `CNAME`.
    pub kind: String,
    pub created_unix: i64,
}

/// `POST /api/rewrites`; `kind` is inferred from `answer` when omitted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewRewrite {
    pub domain: String,
    pub answer: String,
    pub kind: Option<String>,
}

/// `PATCH /api/rewrites/{id}`; omitted fields keep their current value. When
/// `answer` changes without an explicit `kind`, the kind is re-inferred.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RewritePatch {
    pub domain: Option<String>,
    pub answer: Option<String>,
    pub kind: Option<String>,
}

/// Global Safe Search switch. `PUT /api/safety` takes the same shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyView {
    pub safe_search_enabled: bool,
}

/// `PUT /api/safety` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyUpdate {
    pub safe_search_enabled: bool,
}

/// `GET /api/dhcp`: settings plus live state. `running` is true only while
/// the UDP socket is bound and serving; `activeLeases` counts stored leases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DhcpView {
    pub enabled: bool,
    pub running: bool,
    pub listen: String,
    pub range_start: String,
    pub range_end: String,
    pub subnet_mask: String,
    pub gateway: String,
    pub lease_time_secs: u32,
    pub dns_servers: Vec<String>,
    pub active_leases: usize,
}

/// `PUT /api/dhcp`: full replacement settings (the fields of [`DhcpView`]
/// without `running` and `activeLeases`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DhcpSettingsInput {
    pub enabled: bool,
    pub listen: String,
    pub range_start: String,
    pub range_end: String,
    pub subnet_mask: String,
    pub gateway: String,
    pub lease_time_secs: u32,
    #[serde(default)]
    pub dns_servers: Vec<String>,
}

/// `GET /api/dhcp/leases`: currently stored leases (unexpired dynamic leases
/// and static reservations once assigned). Static rows have no expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DhcpLeaseView {
    pub mac: String,
    pub ip: String,
    pub hostname: Option<String>,
    pub expires_unix: Option<i64>,
    #[serde(rename = "static")]
    pub is_static: bool,
}

/// A static reservation (`/api/dhcp/static-leases`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DhcpStaticLeaseView {
    pub id: i64,
    pub mac: String,
    pub ip: String,
    pub hostname: Option<String>,
}

/// Body for `POST /api/dhcp/static-leases` and `PATCH /api/dhcp/static-leases/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DhcpStaticLeaseInput {
    pub mac: String,
    pub ip: String,
    #[serde(default)]
    pub hostname: Option<String>,
}

/// Where the active TLS certificate came from. `file` is the legacy config
/// path; `uploaded` and `self-signed` are managed copies under `<state_db>/tls`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificateSource {
    #[default]
    None,
    File,
    Uploaded,
    SelfSigned,
}

/// Live DoT/DoH listener state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptionRunningView {
    pub dot: bool,
    pub doh: bool,
}

/// `GET /api/encryption`: persisted listener settings, certificate metadata
/// (never PEM or private key material) and which listeners are actually bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptionView {
    pub tls_listen: Option<String>,
    pub doh_listen: Option<String>,
    pub doh_path: String,
    pub certificate_configured: bool,
    pub certificate_source: CertificateSource,
    /// SHA-256 hex digest of the leaf DER certificate, when known.
    pub certificate_fingerprint: Option<String>,
    pub running: EncryptionRunningView,
}

/// `PUT /api/encryption`: full replacement of the listener settings. `null`
/// (or an omitted field) disables that listener; the certificate is unchanged.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EncryptionUpdate {
    #[serde(deserialize_with = "nullable_string")]
    pub tls_listen: Option<String>,
    #[serde(deserialize_with = "nullable_string")]
    pub doh_listen: Option<String>,
    pub doh_path: String,
}

/// Distinguishes a present `null` (disable) from an omitted field (rejected).
fn nullable_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
}

/// `POST /api/encryption/certificate`: PEM certificate chain plus matching key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertificateUpload {
    pub cert_pem: String,
    pub key_pem: String,
}

/// `POST /api/encryption/certificate/self-signed`: SAN hostnames/IP addresses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelfSignedRequest {
    pub names: Vec<String>,
}
