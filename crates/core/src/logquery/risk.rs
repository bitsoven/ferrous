//! Per-device risk aggregation over the retained query log.
//!
//! A category is considered risky unless it is one of the known non-risk
//! categories (ads, tracking, social) or an internal reason category. This
//! keeps arbitrary user categories visible without a second configuration
//! store while still excluding routine ad/tracker noise from the risk totals.

use rusqlite::Connection;

use crate::error::Result;

mod sql;
use sql::{categories_on, daily_on, domains_on, recent_risky_on};

const SECONDS_PER_DAY: i64 = 86_400;
const MAX_RISK_DAYS: u32 = 365;
const SPIKE_MIN_QUERIES: u64 = 50;

/// List categories that are routine or internal and not treated as risk.
pub const NON_RISK_CATEGORIES: &[&str] = &[
    "ads",
    "tracking",
    "social",
    "service",
    "custom",
    "access",
    "malformed",
    "rebinding",
];

/// True when a matched list/reason category should be shown as a risk signal.
pub fn is_risk_category(category: &str) -> bool {
    !NON_RISK_CATEGORIES.contains(&category)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskCategoryRow {
    pub category: String,
    pub queries: u64,
    pub blocked: u64,
    pub last_seen_unix: i64,
    pub risky: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskDomainRow {
    pub domain: String,
    pub category: Option<String>,
    pub queries: u64,
    pub blocked: u64,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
    pub new_in_period: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskQueryRow {
    pub ts: i64,
    pub domain: String,
    pub category: String,
    pub blocked: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskDayRow {
    pub date: String,
    pub total: u64,
    pub blocked: u64,
    pub risky: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskSpikeRow {
    pub date: String,
    pub total: u64,
    pub baseline: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceRisk {
    pub days: u32,
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub risky_queries: u64,
    pub risky_blocked: u64,
    pub categories: Vec<RiskCategoryRow>,
    pub risky_domains: Vec<RiskDomainRow>,
    pub new_domains: Vec<RiskDomainRow>,
    pub recent_risky: Vec<RiskQueryRow>,
    pub daily: Vec<RiskDayRow>,
    pub spike: Option<RiskSpikeRow>,
}

impl DeviceRisk {
    pub fn empty(days: u32) -> Self {
        Self {
            days,
            ..Self::default()
        }
    }
}

impl super::LogReader {
    /// Risk report for one device's current IP(s) over `days` days ending at `now`.
    pub fn device_risk(&self, clients: &[String], days: u32, now: i64) -> Result<DeviceRisk> {
        let days = days.clamp(1, MAX_RISK_DAYS);
        if clients.is_empty() {
            return Ok(DeviceRisk::empty(days));
        }
        let since = now.saturating_sub(i64::from(days) * SECONDS_PER_DAY);
        self.with_connection(|conn| risk_on(conn, clients, days, since, now))
    }
}

fn risk_on(
    conn: &Connection,
    clients: &[String],
    days: u32,
    since: i64,
    now: i64,
) -> Result<DeviceRisk> {
    let (categories, total_queries, blocked_queries, risky_queries, risky_blocked) =
        categories_on(conn, clients, since, now)?;
    let (risky_domains, new_domains) = domains_on(conn, clients, since, now)?;
    let recent_risky = recent_risky_on(conn, clients, since, now)?;
    let daily = daily_on(conn, clients, since, now)?;
    let spike = compute_spike(days, &daily);
    Ok(DeviceRisk {
        days,
        total_queries,
        blocked_queries,
        risky_queries,
        risky_blocked,
        categories,
        risky_domains,
        new_domains,
        recent_risky,
        daily,
        spike,
    })
}

fn compute_spike(days: u32, daily: &[RiskDayRow]) -> Option<RiskSpikeRow> {
    if days < 2 {
        return None;
    }
    let peak = daily
        .iter()
        .max_by(|a, b| a.total.cmp(&b.total).then_with(|| b.date.cmp(&a.date)))?;
    if peak.total < SPIKE_MIN_QUERIES {
        return None;
    }
    let total: u64 = daily.iter().map(|day| day.total).sum();
    let baseline = total.saturating_sub(peak.total) / u64::from(days - 1);
    (baseline > 0 && peak.total >= baseline.saturating_mul(2)).then(|| RiskSpikeRow {
        date: peak.date.clone(),
        total: peak.total,
        baseline,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_categories_exclude_routine_and_internal_categories() {
        for category in NON_RISK_CATEGORIES {
            assert!(!is_risk_category(category), "{category}");
        }
        for category in [
            "adult",
            "security",
            "gambling",
            "proxy",
            "malware",
            "customrisk",
        ] {
            assert!(is_risk_category(category), "{category}");
        }
    }

    #[test]
    fn spike_requires_a_meaningful_doubling_over_the_period_average() {
        let daily = vec![
            RiskDayRow {
                date: "2026-01-01".into(),
                total: 10,
                blocked: 0,
                risky: 0,
            },
            RiskDayRow {
                date: "2026-01-02".into(),
                total: 120,
                blocked: 0,
                risky: 10,
            },
        ];
        let spike = compute_spike(2, &daily).expect("spike");
        assert_eq!(spike.total, 120);
        assert_eq!(spike.baseline, 10);
        assert!(compute_spike(1, &daily).is_none());
        let quiet = vec![RiskDayRow {
            date: "2026-01-01".into(),
            total: 20,
            blocked: 0,
            risky: 0,
        }];
        assert!(compute_spike(2, &quiet).is_none());
    }
}
