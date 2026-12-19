//! Guardian Mode runtime policy (Phase 4): pause, rolling usage quotas, attempt
//! alerts and time-request notifications.
//!
//! Quota usage is derived from query-log timestamps clustered into sessions, so
//! enforcement happens in the query path with no timer that could desync from
//! the DNS state.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Datelike, Local, TimeZone};
use serde::Serialize;
use tracing::warn;

use crate::error::Result;
use crate::guardian_store::{QuotaRow, TimeRequestRow};
use crate::logquery::LogReader;
use crate::state::Store;

/// Queries more than this far apart belong to different usage sessions.
pub const SESSION_GAP_SECS: i64 = 300;
/// A session lasts from its first to its last query plus this tail, so a single
/// query counts as a minute of use rather than zero.
pub const SESSION_TAIL_SECS: i64 = 60;
/// High-risk attempts are counted within this window ...
pub const ALERT_WINDOW_SECS: i64 = 600;
/// ... and an alert fires once at least this many are seen ...
pub const ALERT_THRESHOLD: usize = 3;
/// ... at most once per cooldown.
pub const ALERT_COOLDOWN_SECS: i64 = 900;

/// Active seconds for one client's category queries on one day.
pub fn usage_seconds(timestamps: &[i64]) -> i64 {
    let mut sorted = timestamps.to_vec();
    sorted.sort_unstable();
    let Some((&first, rest)) = sorted.split_first() else {
        return 0;
    };
    let mut total = 0i64;
    let mut start = first;
    let mut last = first;
    for &ts in rest {
        if ts.saturating_sub(last) > SESSION_GAP_SECS {
            total += (last - start) + SESSION_TAIL_SECS;
            start = ts;
        }
        last = ts;
    }
    total + (last - start) + SESSION_TAIL_SECS
}

/// Active minutes (rounded up) for one client's category queries on one day.
pub fn usage_minutes(timestamps: &[i64]) -> i64 {
    (usage_seconds(timestamps) + 59) / 60
}

/// Local-day facts used for midnight reset and weekday masks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DayInfo {
    pub date: String,
    /// `1 << weekday`, Monday = bit 0 ... Sunday = bit 6.
    pub weekday_bit: u8,
    pub start_unix: i64,
}

pub(crate) fn day_info(now: i64) -> Option<DayInfo> {
    let local: DateTime<Local> = Local.timestamp_opt(now, 0).single()?;
    let date = local.date_naive();
    let midnight = date.and_hms_opt(0, 0, 0)?;
    let start = Local
        .from_local_datetime(&midnight)
        .earliest()
        .or_else(|| Local.from_local_datetime(&midnight).latest())?;
    Some(DayInfo {
        date: date.format("%Y-%m-%d").to_string(),
        weekday_bit: 1 << local.weekday().num_days_from_monday(),
        start_unix: start.timestamp(),
    })
}

#[derive(Debug, Clone)]
struct ClientGuard {
    id: i64,
    paused: bool,
    paused_until: Option<i64>,
}

#[derive(Debug, Default)]
struct PolicyState {
    household_paused: bool,
    household_paused_until: Option<i64>,
    clients: HashMap<IpAddr, ClientGuard>,
    quotas: Vec<QuotaRow>,
}

#[derive(Debug, Default)]
struct AlertTracker {
    hits: HashMap<(IpAddr, String), VecDeque<i64>>,
    last_alert: HashMap<(IpAddr, String), i64>,
}

impl AlertTracker {
    /// Records an attempt; returns the attempt count when an alert should fire.
    fn record(&mut self, ip: IpAddr, category: &str, now: i64) -> Option<usize> {
        let key = (ip, category.to_string());
        let queue = self.hits.entry(key.clone()).or_default();
        queue.push_back(now);
        while let Some(&front) = queue.front() {
            if now.saturating_sub(front) > ALERT_WINDOW_SECS {
                queue.pop_front();
            } else {
                break;
            }
        }
        let attempts = queue.len();
        if attempts < ALERT_THRESHOLD {
            return None;
        }
        let cooled = self
            .last_alert
            .get(&key)
            .is_none_or(|&last| now.saturating_sub(last) >= ALERT_COOLDOWN_SECS);
        if cooled {
            self.last_alert.insert(key, now);
            Some(attempts)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlertPayload {
    pub client: String,
    pub category: String,
    pub domain: String,
    pub attempts: usize,
    pub ts_unix: i64,
    pub allowed: bool,
}

#[derive(Serialize)]
struct AttemptEvent {
    event: &'static str,
    client: String,
    category: String,
    domain: String,
    attempts: usize,
    allowed: bool,
    ts_unix: i64,
}

#[derive(Serialize)]
struct RequestEvent {
    event: &'static str,
    id: i64,
    client: String,
    client_ip: String,
    category: String,
    minutes: u32,
    approved: Option<bool>,
    ts_unix: i64,
}

/// Live Guardian policy plus the store and notifier it reads from.
pub(crate) struct Guardian {
    state: RwLock<PolicyState>,
    store: Arc<Store>,
    log: Option<LogReader>,
    http: reqwest::Client,
    webhook: Option<String>,
    alert_categories: RwLock<Vec<String>>,
    alerts: Mutex<AlertTracker>,
}

impl Guardian {
    pub(crate) fn new(
        store: Arc<Store>,
        log: Option<LogReader>,
        http: reqwest::Client,
        webhook: Option<String>,
        alert_categories: Vec<String>,
    ) -> Result<Self> {
        let guardian = Self {
            state: RwLock::new(PolicyState::default()),
            store,
            log,
            http,
            webhook,
            alert_categories: RwLock::new(
                alert_categories
                    .into_iter()
                    .map(|c| c.trim().to_ascii_lowercase())
                    .collect(),
            ),
            alerts: Mutex::new(AlertTracker::default()),
        };
        guardian.reload()?;
        Ok(guardian)
    }

    /// Re-reads pause flags, client IPs and quotas from the store.
    pub(crate) fn reload(&self) -> Result<()> {
        if let Some(categories) = self.store.alert_categories()? {
            *self
                .alert_categories
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = categories;
        }
        let household_paused = self.store.household_paused()?;
        let household_paused_until = self.store.household_paused_until()?;
        let quotas = self.store.quotas()?;
        let mut clients = HashMap::new();
        for client in self.store.clients()? {
            if client.enabled {
                clients.insert(
                    client.ip,
                    ClientGuard {
                        id: client.id,
                        paused: client.paused,
                        paused_until: client.paused_until,
                    },
                );
            }
        }
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = PolicyState {
            household_paused,
            household_paused_until,
            clients,
            quotas,
        };
        Ok(())
    }

    /// Returns the log reason (`quota:<category>`) when `category` usage for
    /// the client at `ip` has exceeded today's quota. `None` means allow.
    pub(crate) fn quota_block(&self, ip: IpAddr, category: &str, now: i64) -> Option<String> {
        let (client_id, quota) = {
            let state = self
                .state
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let client = state.clients.get(&ip)?;
            let quota = state
                .quotas
                .iter()
                .find(|quota| quota.client_id == client.id && quota.category == category)?
                .clone();
            (client.id, quota)
        };

        let day = day_info(now)?;
        if quota.days_mask & day.weekday_bit == 0 {
            return None;
        }
        // Without a query log usage cannot be derived; fail open rather than
        // locking someone out.
        let log = self.log.as_ref()?;
        let mut timestamps = log
            .category_timestamps(&ip.to_string(), category, day.start_unix)
            .ok()?;
        timestamps.push(now);
        let granted = self
            .store
            .granted_minutes(client_id, category, &day.date)
            .unwrap_or(0);
        let budget = i64::from(quota.minutes) + i64::from(granted);
        if usage_minutes(&timestamps) > budget {
            Some(format!("quota:{category}"))
        } else {
            None
        }
    }

    /// Counts a blocked attempt to an alert category; returns a payload when
    /// the threshold is crossed and the cooldown allows an alert.
    pub(crate) fn record_attempt(
        &self,
        ip: IpAddr,
        domain: &str,
        category: Option<&str>,
    ) -> Option<AlertPayload> {
        self.record_category(ip, domain, category, false)
    }

    /// Counts an allowed hit in an alert category (e.g. a `track` list) so
    /// risky browsing is reported even when nothing was blocked.
    pub(crate) fn record_allowed_activity(
        &self,
        ip: IpAddr,
        domain: &str,
        category: Option<&str>,
    ) -> Option<AlertPayload> {
        self.record_category(ip, domain, category, true)
    }

    fn record_category(
        &self,
        ip: IpAddr,
        domain: &str,
        category: Option<&str>,
        allowed: bool,
    ) -> Option<AlertPayload> {
        let category = category?;
        self.webhook.as_ref()?;
        let alert_categories = self
            .alert_categories
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !alert_categories.iter().any(|known| known == category) {
            return None;
        }
        let now = unix_now();
        let attempts = self
            .alerts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .record(ip, category, now)?;
        Some(AlertPayload {
            client: ip.to_string(),
            category: category.to_string(),
            domain: domain.to_string(),
            attempts,
            ts_unix: now,
            allowed,
        })
    }

    /// Fire-and-forget webhook delivery; the DNS path never waits for it.
    pub(crate) fn spawn_alert(&self, payload: AlertPayload) {
        let Some(url) = self.webhook.clone() else {
            return;
        };
        let event = if payload.allowed {
            "risky_activity"
        } else {
            "blocked_attempt"
        };
        let body = AttemptEvent {
            event,
            client: payload.client,
            category: payload.category,
            domain: payload.domain,
            attempts: payload.attempts,
            allowed: payload.allowed,
            ts_unix: payload.ts_unix,
        };
        self.spawn_post(url, body);
    }

    /// Notifies the webhook about a time request or a decision on one.
    pub(crate) fn notify_request(
        &self,
        request: &TimeRequestRow,
        event: &'static str,
        approved: Option<bool>,
    ) {
        let Some(url) = self.webhook.clone() else {
            return;
        };
        let body = RequestEvent {
            event,
            id: request.id,
            client: request.client_name.clone(),
            client_ip: request.client_ip.clone(),
            category: request.category.clone(),
            minutes: request.minutes,
            approved,
            ts_unix: unix_now(),
        };
        self.spawn_post(url, body);
    }

    fn spawn_post<T: Serialize + Send + 'static>(&self, url: String, body: T) {
        let payload = match serde_json::to_value(body) {
            Ok(value) => value,
            Err(err) => {
                warn!(error = %err, "webhook payload serialization failed");
                return;
            }
        };
        let client = self.http.clone();
        tokio::spawn(async move {
            if let Err(err) = client.post(&url).json(&payload).send().await {
                warn!(error = %err, "webhook delivery failed");
            }
        });
    }
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

mod pause;
pub(crate) use pause::effective_pause;

#[cfg(test)]
mod tests;
