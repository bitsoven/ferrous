use serde::{Deserialize, Serialize};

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
