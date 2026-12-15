//! Validation shared by HTTP handlers and backend implementations.

use crate::{ApiError, QueryLogSettings};

pub const MIN_RETENTION_DAYS: u32 = 1;
pub const MAX_RETENTION_DAYS: u32 = 365;
pub const MAX_SEARCH_CHARS: usize = 200;
pub const MIN_PAUSE_MINUTES: u32 = 1;
pub const MAX_PAUSE_MINUTES: u32 = 10_080;

pub fn validate_pause_minutes(minutes: u32) -> Result<(), ApiError> {
    if !(MIN_PAUSE_MINUTES..=MAX_PAUSE_MINUTES).contains(&minutes) {
        return Err(ApiError::Invalid(format!(
            "minutes must be between {MIN_PAUSE_MINUTES} and {MAX_PAUSE_MINUTES}"
        )));
    }
    Ok(())
}

pub fn validate_query_log_settings(settings: &QueryLogSettings) -> Result<(), ApiError> {
    if !(MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS).contains(&settings.retention_days) {
        return Err(ApiError::Invalid(format!(
            "retentionDays must be between {MIN_RETENTION_DAYS} and {MAX_RETENTION_DAYS}"
        )));
    }
    Ok(())
}

/// Search text is optional; blank input means no filter and overlong input is rejected.
pub fn normalize_search(raw: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_SEARCH_CHARS {
        return Err(ApiError::Invalid(format!(
            "q must be at most {MAX_SEARCH_CHARS} characters"
        )));
    }
    Ok(Some(trimmed.to_string()))
}
