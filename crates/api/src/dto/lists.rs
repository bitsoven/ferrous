use serde::{Deserialize, Serialize};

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
