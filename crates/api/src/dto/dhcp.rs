use serde::{Deserialize, Serialize};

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
