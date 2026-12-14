//! View mapping and shared backend helpers.

use ferrous_api::{ApiError, ClientView, CountItem, DayStat, ListView};

use super::ApiBackend;
use crate::error::Error;
use crate::logquery::{CountStat, LogFilter};
use crate::state::{ClientRow, ListRow};

impl ApiBackend {
    pub(super) async fn fresh_list(&self, id: i64) -> Result<ListView, ApiError> {
        self.store
            .list(id)
            .map_err(api)?
            .map(|row| list_view(&row))
            .ok_or(ApiError::NotFound)
    }

    pub(super) fn log_totals(&self) -> Result<(u64, u64), ApiError> {
        let Some(reader) = &self.log else {
            return Ok((0, 0));
        };
        let (total, _) = reader
            .page(&LogFilter {
                limit: 1,
                ..LogFilter::default()
            })
            .map_err(api)?;
        let (blocked, _) = reader
            .page(&LogFilter {
                limit: 1,
                blocked_only: true,
                ..LogFilter::default()
            })
            .map_err(api)?;
        Ok((total, blocked))
    }
}

pub(super) fn list_view(row: &ListRow) -> ListView {
    ListView {
        id: row.id,
        url: row.url.clone(),
        format: row.format.clone(),
        interval_hours: row.interval_hours,
        enabled: row.enabled,
        blocked_rules: row.blocked_rules,
        allowed_rules: row.allowed_rules,
        skipped: row.skipped,
        bad_regex: row.bad_regex,
        last_error: row.last_error.clone(),
        updated_unix: row.updated_unix,
        category: row.category.clone(),
        action: row.action.clone(),
    }
}

pub(super) fn client_view(
    row: &ClientRow,
    quotas: &[crate::guardian_store::QuotaRow],
) -> ClientView {
    ClientView {
        id: row.id,
        name: row.name.clone(),
        ip: row.ip.to_string(),
        enabled: row.enabled,
        paused: row.paused,
        list_ids: row.list_ids.clone(),
        quotas: quotas
            .iter()
            .filter(|quota| quota.client_id == row.id)
            .map(|quota| ferrous_api::QuotaView {
                id: quota.id,
                category: quota.category.clone(),
                minutes: quota.minutes,
                days_mask: quota.days_mask,
            })
            .collect(),
    }
}

pub(super) fn day_stat(stat: &crate::logquery::DayStat) -> DayStat {
    DayStat {
        date: stat.date.clone(),
        total: stat.total,
        blocked: stat.blocked,
    }
}

pub(super) fn count_item(item: &CountStat) -> CountItem {
    CountItem {
        key: item.key.clone(),
        count: item.count,
    }
}

pub(super) fn api(err: Error) -> ApiError {
    match err {
        Error::NotFound => ApiError::NotFound,
        Error::Conflict(message) => ApiError::Conflict(message),
        Error::Config(message) => ApiError::Invalid(message),
        other => ApiError::Unavailable(other.to_string()),
    }
}
