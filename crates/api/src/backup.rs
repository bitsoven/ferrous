//! Versioned configuration backup document, DTOs and HTTP handlers.
//!
//! A backup contains only non-secret configuration (see the field list in
//! [`BackupData`]); credentials, tokens, WireGuard keys, the alert webhook,
//! query history and dynamic DHCP state are never part of the document.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
};
use serde::{Deserialize, Serialize};

use crate::{ApiError, DnsSettingsView, handlers::invalid, server::AppState};

pub const BACKUP_FORMAT: &str = "ferrous-backup";
pub const BACKUP_VERSION: u32 = 1;

/// Top-level backup file returned by `GET /api/backup` and accepted by
/// `POST /api/backup/restore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupDocument {
    pub format: String,
    pub version: u32,
    pub created_unix: i64,
    pub data: BackupData,
}

impl BackupDocument {
    /// Rejects unknown formats and backup versions before any data is touched.
    pub fn validate_envelope(&self) -> Result<(), ApiError> {
        if self.format != BACKUP_FORMAT {
            return Err(ApiError::Invalid(format!(
                "unsupported backup format `{}`: expected `{BACKUP_FORMAT}`",
                self.format
            )));
        }
        if self.version != BACKUP_VERSION {
            return Err(ApiError::Invalid(format!(
                "unsupported backup version {}: expected {BACKUP_VERSION}",
                self.version
            )));
        }
        Ok(())
    }
}

/// Non-secret configuration sections. Every section is replaced on restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupData {
    pub lists: Vec<BackupList>,
    pub clients: Vec<BackupClient>,
    pub guardian: BackupGuardian,
    pub services: Vec<BackupService>,
    pub rules: Vec<BackupRule>,
    pub blocking: BackupBlocking,
    pub rewrites: Vec<BackupRewrite>,
    pub safety: BackupSafety,
    pub dns: DnsSettingsView,
    pub dhcp: BackupDhcp,
    pub query_log: BackupQueryLog,
    pub devices: Vec<BackupDevice>,
}

/// One subscription; `id` is only used to resolve `clients[].listIds` and is
/// remapped on restore. Counters and cache state are not backed up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupList {
    pub id: i64,
    pub url: String,
    pub format: String,
    pub interval_hours: u64,
    pub enabled: bool,
    pub category: String,
    pub action: String,
}

/// A configured client without transient pause state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupClient {
    pub name: String,
    pub ip: String,
    pub enabled: bool,
    pub list_ids: Vec<i64>,
    pub quotas: Vec<BackupQuota>,
    pub services_override: bool,
    pub service_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupQuota {
    pub category: String,
    pub minutes: u32,
    pub days_mask: u8,
}

/// Only non-secret Guardian settings; pauses and the webhook are excluded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupGuardian {
    pub alert_categories: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupService {
    pub id: String,
    pub schedule: Option<BackupSchedule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupSchedule {
    pub days_mask: u8,
    pub start_minute: u16,
    pub end_minute: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupRule {
    pub text: String,
    pub enabled: bool,
    pub created_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupBlocking {
    pub mode: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupRewrite {
    pub domain: String,
    pub answer: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupSafety {
    pub safe_search_enabled: bool,
}

/// DHCP settings and static reservations; active leases are excluded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupDhcp {
    pub settings: BackupDhcpSettings,
    pub static_leases: Vec<BackupStaticLease>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupDhcpSettings {
    pub enabled: bool,
    pub listen: String,
    pub range_start: String,
    pub range_end: String,
    pub subnet_mask: String,
    pub gateway: String,
    pub lease_time_secs: u32,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupStaticLease {
    pub mac: String,
    pub ip: String,
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupQueryLog {
    pub retention_days: u32,
    pub anonymize_clients: bool,
}

/// A user override for a discovered device (label and/or device type).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupDevice {
    pub key: String,
    pub label: Option<String>,
    pub device_type: Option<String>,
}

/// Counts of rows written by a restore, shown in the UI summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreCounts {
    pub lists: usize,
    pub clients: usize,
    pub quotas: usize,
    pub list_assignments: usize,
    pub services: usize,
    pub rules: usize,
    pub rewrites: usize,
    pub static_leases: usize,
    pub devices: usize,
    pub alert_categories: usize,
}

/// Result of `POST /api/backup/restore`. `restartRequired` is true when a
/// committed runtime section (DNS or DHCP) could not be applied live.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreSummary {
    pub restored: RestoreCounts,
    pub restart_required: bool,
}

pub(crate) async fn get_backup(
    State(state): State<AppState>,
) -> Result<Json<BackupDocument>, ApiError> {
    Ok(Json(state.backend.backup().await?))
}

pub(crate) async fn restore_backup(
    State(state): State<AppState>,
    payload: Result<Json<BackupDocument>, JsonRejection>,
) -> Result<Json<RestoreSummary>, ApiError> {
    let Json(document) = payload.map_err(invalid)?;
    document.validate_envelope()?;
    Ok(Json(state.backend.restore_backup(document).await?))
}
