//! Query-log and stats API methods: filters, settings and anonymization.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::Ordering;

use ferrous_api::{
    ApiError, QueryEntry, QueryLogPage, QueryLogQuery, QueryLogSettings, StatsQuery, StatsView,
};

use super::ApiBackend;
use super::views::{api, count_item, count_item_with_label, day_stat};
use crate::logquery::{CountStat, LogFilter, Stats, mask_client};
use crate::querylog_settings::QueryLogSettings as SavedSettings;

const DEFAULT_LOG_LIMIT: usize = 100;
const MAX_LOG_LIMIT: usize = 1000;
const DEFAULT_STATS_DAYS: u32 = 7;
const MAX_STATS_DAYS: u32 = 365;

impl ApiBackend {
    /// Reads the persisted settings, seeding the row with the current runtime
    /// default if it is somehow absent.
    pub(super) fn load_querylog_settings(&self) -> Result<SavedSettings, ApiError> {
        let fallback = self.querylog_retention.load(Ordering::Relaxed);
        self.store.querylog_settings(fallback).map_err(api)
    }

    pub(super) async fn query_log_api(
        &self,
        query: QueryLogQuery,
    ) -> Result<QueryLogPage, ApiError> {
        let settings = self.load_querylog_settings()?;
        let client = query.client.filter(|client| !client.is_empty());
        if settings.anonymize_clients && client.is_some() {
            return Err(ApiError::Invalid(
                "client filter is unavailable while client anonymization is enabled".into(),
            ));
        }
        let search = ferrous_api::normalize_search(query.q)?;
        let Some(reader) = &self.log else {
            return Ok(QueryLogPage {
                total: 0,
                entries: Vec::new(),
            });
        };
        let limit = query
            .limit
            .unwrap_or(DEFAULT_LOG_LIMIT)
            .clamp(1, MAX_LOG_LIMIT);

        let (total, rows) = reader
            .page(&LogFilter {
                limit,
                offset: query.offset.unwrap_or(0),
                blocked_only: query.blocked.unwrap_or(false),
                client,
                search,
                search_client: !settings.anonymize_clients,
            })
            .map_err(api)?;
        let names = client_names(&self.devices, settings.anonymize_clients)?;

        Ok(QueryLogPage {
            total,
            entries: rows
                .into_iter()
                .map(|row| {
                    let client_name = if settings.anonymize_clients {
                        None
                    } else {
                        lookup_client_name(&names, &row.client)
                    };
                    QueryEntry {
                        ts: row.ts,
                        client: if settings.anonymize_clients {
                            mask_client(&row.client)
                        } else {
                            row.client
                        },
                        client_name,
                        name: row.name,
                        qtype: row.qtype,
                        rcode: row.rcode,
                        blocked: row.blocked,
                        latency_us: row.latency_us,
                        category: row.category,
                        reason: row.reason,
                    }
                })
                .collect(),
        })
    }

    pub(super) async fn query_log_settings_api(&self) -> Result<QueryLogSettings, ApiError> {
        let saved = self.load_querylog_settings()?;
        Ok(QueryLogSettings {
            retention_days: saved.retention_days,
            anonymize_clients: saved.anonymize_clients,
        })
    }

    pub(super) async fn set_query_log_settings_api(
        &self,
        settings: QueryLogSettings,
    ) -> Result<QueryLogSettings, ApiError> {
        ferrous_api::validate_query_log_settings(&settings)?;
        let saved = SavedSettings {
            retention_days: settings.retention_days,
            anonymize_clients: settings.anonymize_clients,
        };
        self.store.set_querylog_settings(&saved).map_err(api)?;
        self.querylog_retention
            .store(settings.retention_days, Ordering::Relaxed);
        Ok(settings)
    }

    pub(super) async fn stats_api(&self, query: StatsQuery) -> Result<StatsView, ApiError> {
        let settings = self.load_querylog_settings()?;
        let days = query
            .days
            .unwrap_or(DEFAULT_STATS_DAYS)
            .clamp(1, MAX_STATS_DAYS);
        let stats = match &self.log {
            Some(reader) => reader.stats(days).map_err(api)?,
            None => Stats::default(),
        };
        let top_clients = if settings.anonymize_clients {
            anonymized_top_clients(&stats.top_clients)
        } else {
            stats.top_clients.clone()
        };
        let names = client_names(&self.devices, settings.anonymize_clients)?;
        Ok(StatsView {
            days: stats.days.iter().map(day_stat).collect(),
            top_blocked: stats.top_blocked.iter().map(count_item).collect(),
            top_queried: stats.top_queried.iter().map(count_item).collect(),
            top_clients: top_clients
                .iter()
                .map(|item| {
                    let label = if settings.anonymize_clients {
                        None
                    } else {
                        lookup_client_name(&names, &item.key)
                    };
                    count_item_with_label(item, label)
                })
                .collect(),
        })
    }
}

fn client_names(
    devices: &crate::devices::Devices,
    anonymized: bool,
) -> Result<HashMap<IpAddr, String>, ApiError> {
    if anonymized {
        return Ok(HashMap::new());
    }
    devices.names_by_ip().map_err(api)
}

fn lookup_client_name(names: &HashMap<IpAddr, String>, client: &str) -> Option<String> {
    client
        .parse::<IpAddr>()
        .ok()
        .and_then(|ip| names.get(&ip).cloned())
}

/// Masks client keys and merges entries that collapse to the same masked subnet.
fn anonymized_top_clients(items: &[CountStat]) -> Vec<CountStat> {
    let mut merged: BTreeMap<String, u64> = BTreeMap::new();
    for item in items {
        *merged.entry(mask_client(&item.key)).or_default() += item.count;
    }
    let mut list: Vec<CountStat> = merged
        .into_iter()
        .map(|(key, count)| CountStat { key, count })
        .collect();
    list.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_names_lookup_by_ip_text() {
        let mut names = HashMap::new();
        names.insert(
            "192.168.1.10".parse::<IpAddr>().expect("ip"),
            "kids-iphone.lan".to_string(),
        );
        assert_eq!(
            lookup_client_name(&names, "192.168.1.10").as_deref(),
            Some("kids-iphone.lan")
        );
        assert_eq!(lookup_client_name(&names, "192.168.1.11"), None);
        assert_eq!(lookup_client_name(&names, "not-an-ip"), None);
    }

    #[test]
    fn anonymized_top_clients_merge_by_masked_subnet() {
        let items = vec![
            CountStat {
                key: "192.168.1.10".into(),
                count: 4,
            },
            CountStat {
                key: "192.168.1.11".into(),
                count: 6,
            },
            CountStat {
                key: "192.168.1.12".into(),
                count: 2,
            },
            CountStat {
                key: "10.0.0.5".into(),
                count: 3,
            },
        ];
        let masked = anonymized_top_clients(&items);
        assert_eq!(
            masked,
            vec![
                CountStat {
                    key: "192.168.1.0".into(),
                    count: 12,
                },
                CountStat {
                    key: "10.0.0.0".into(),
                    count: 3,
                },
            ]
        );
    }
}
