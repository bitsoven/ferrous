//! Per-device risk API: aggregates the query log for one device's IP.

use ferrous_api::{
    ApiError, DeviceRiskCategoryView, DeviceRiskDayView, DeviceRiskDomainView, DeviceRiskQuery,
    DeviceRiskQueryView, DeviceRiskSpikeView, DeviceRiskView,
};

use super::{ApiBackend, api};
use crate::error::Error;
use crate::logquery::{DeviceRisk, RiskCategoryRow, RiskDayRow, RiskDomainRow, RiskQueryRow};

const DEFAULT_DAYS: u32 = 7;
const MAX_DAYS: u32 = 365;

impl ApiBackend {
    pub(super) async fn device_risk_api(
        &self,
        key: String,
        query: DeviceRiskQuery,
    ) -> Result<DeviceRiskView, ApiError> {
        let settings = self.load_querylog_settings()?;
        if settings.anonymize_clients {
            return Err(ApiError::Invalid(
                "device risk is unavailable while client anonymization is enabled".into(),
            ));
        }
        let device = self
            .devices
            .view(&key)
            .await
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;
        let days = query.days.unwrap_or(DEFAULT_DAYS).clamp(1, MAX_DAYS);
        let clients: Vec<String> = device.ip.into_iter().collect();
        let Some(reader) = &self.log else {
            return Ok(map_risk(DeviceRisk::empty(days)));
        };
        let report = match reader.device_risk(&clients, days, crate::guardian::unix_now()) {
            Ok(report) => report,
            Err(Error::NotFound) => DeviceRisk::empty(days),
            Err(err) => return Err(api(err)),
        };
        Ok(map_risk(report))
    }
}

fn map_risk(report: DeviceRisk) -> DeviceRiskView {
    DeviceRiskView {
        days: report.days,
        total_queries: report.total_queries,
        blocked_queries: report.blocked_queries,
        risky_queries: report.risky_queries,
        risky_blocked: report.risky_blocked,
        categories: report.categories.into_iter().map(map_category).collect(),
        risky_domains: report.risky_domains.into_iter().map(map_domain).collect(),
        new_domains: report.new_domains.into_iter().map(map_domain).collect(),
        recent_risky: report.recent_risky.into_iter().map(map_query).collect(),
        daily: report.daily.into_iter().map(map_day).collect(),
        spike: report.spike.map(|spike| DeviceRiskSpikeView {
            date: spike.date,
            total: spike.total,
            baseline: spike.baseline,
        }),
    }
}

fn map_category(row: RiskCategoryRow) -> DeviceRiskCategoryView {
    DeviceRiskCategoryView {
        category: row.category,
        queries: row.queries,
        blocked: row.blocked,
        allowed: row.queries.saturating_sub(row.blocked),
        last_seen_unix: row.last_seen_unix,
        risky: row.risky,
    }
}

fn map_domain(row: RiskDomainRow) -> DeviceRiskDomainView {
    DeviceRiskDomainView {
        domain: row.domain,
        category: row.category,
        queries: row.queries,
        blocked: row.blocked,
        allowed: row.queries.saturating_sub(row.blocked),
        first_seen_unix: row.first_seen_unix,
        last_seen_unix: row.last_seen_unix,
        new_in_period: row.new_in_period,
    }
}

fn map_query(row: RiskQueryRow) -> DeviceRiskQueryView {
    DeviceRiskQueryView {
        ts_unix: row.ts,
        domain: row.domain,
        category: row.category,
        blocked: row.blocked,
        reason: row.reason,
    }
}

fn map_day(row: RiskDayRow) -> DeviceRiskDayView {
    DeviceRiskDayView {
        date: row.date,
        total: row.total,
        blocked: row.blocked,
        risky: row.risky,
    }
}
