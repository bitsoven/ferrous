use serde::{Deserialize, Serialize};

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
    #[serde(default)]
    pub limit: Option<usize>,
}
