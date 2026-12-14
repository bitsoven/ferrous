//! `ferrous-api` backend: the REST/UI facade over the store, filter, cache and
//! query log.

use async_trait::async_trait;
use ferrous_api::{
    ApiError, Backend, ClientPatch, ClientView, CountItem, DayStat, ListPatch, ListView, NewClient,
    NewList, QueryEntry, QueryLogPage, QueryLogQuery, StatsQuery, StatsView, StatusView,
};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::cache::Cache;
use crate::error::Error;
use crate::filter::Filter;
use crate::lists;
use crate::logquery::{CountStat, LogFilter, LogReader, Stats};
use crate::source;
use crate::state::{ClientRow, ListRow, Store};

const DEFAULT_INTERVAL_HOURS: u64 = 24;
const DEFAULT_LOG_LIMIT: usize = 100;
const MAX_LOG_LIMIT: usize = 1000;
const DEFAULT_STATS_DAYS: u32 = 7;
const MAX_STATS_DAYS: u32 = 365;

pub(crate) struct ApiBackend {
    store: Arc<Store>,
    filter: Filter,
    cache: Arc<Mutex<Cache>>,
    log: Option<LogReader>,
    http: reqwest::Client,
    started: Instant,
}

impl ApiBackend {
    pub(crate) fn new(
        store: Arc<Store>,
        filter: Filter,
        cache: Arc<Mutex<Cache>>,
        log_path: Option<&std::path::Path>,
    ) -> Result<Self, Error> {
        Ok(Self {
            store,
            filter,
            cache,
            log: log_path.map(LogReader::new),
            http: source::http_client()?,
            started: Instant::now(),
        })
    }
}

#[async_trait]
impl Backend for ApiBackend {
    async fn status(&self) -> Result<StatusView, ApiError> {
        let stats = {
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.stats()
        };
        let entries = {
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.len()
        };
        let capacity = {
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.capacity()
        };
        let (queries_total, queries_blocked) = self.log_totals()?;

        Ok(StatusView {
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_secs: self.started.elapsed().as_secs(),
            queries_total,
            queries_blocked,
            cache_entries: entries,
            cache_capacity: capacity,
            cache_hits: stats.hits,
            cache_misses: stats.misses,
            list_count: self.store.lists().map_err(api)?.len(),
            client_count: self.store.count_clients().map_err(api)?,
        })
    }

    async fn lists(&self) -> Result<Vec<ListView>, ApiError> {
        Ok(self
            .store
            .lists()
            .map_err(api)?
            .iter()
            .map(list_view)
            .collect())
    }

    async fn add_list(&self, new: NewList) -> Result<ListView, ApiError> {
        let url = new.url.trim();
        if url.is_empty() {
            return Err(ApiError::Invalid("url must not be empty".into()));
        }
        let format = new.format.unwrap_or_else(|| "auto".to_string());
        ferrous_blocklist::Format::parse_name(&format)
            .map_err(|err| ApiError::Invalid(err.to_string()))?;
        let interval = new.interval_hours.unwrap_or(DEFAULT_INTERVAL_HOURS);
        if interval == 0 {
            return Err(ApiError::Invalid("intervalHours must be at least 1".into()));
        }

        let row = self
            .store
            .insert_list(url, &format, interval)
            .map_err(api)?;
        // A failed first fetch is recorded on the row, not turned into a create
        // failure: the subscription exists and the UI shows the error.
        let _ = lists::install_list(&self.http, &self.store, &self.filter, row.id).await;
        self.fresh_list(row.id).await
    }

    async fn patch_list(&self, id: i64, patch: ListPatch) -> Result<ListView, ApiError> {
        let row = self
            .store
            .list(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;

        if let Some(interval) = patch.interval_hours {
            if interval == 0 {
                return Err(ApiError::Invalid("intervalHours must be at least 1".into()));
            }
            self.store.set_list_interval(id, interval).map_err(api)?;
        }
        if let Some(enabled) = patch.enabled
            && enabled != row.enabled
        {
            self.store.set_list_enabled(id, enabled).map_err(api)?;
            if enabled {
                let _ = lists::install_list(&self.http, &self.store, &self.filter, id).await;
            } else {
                lists::uninstall_list(&self.filter, id);
            }
        }
        self.fresh_list(id).await
    }

    async fn delete_list(&self, id: i64) -> Result<(), ApiError> {
        self.store.delete_list(id).map_err(api)?;
        lists::uninstall_list(&self.filter, id);
        // Deleting the list cascades client assignments.
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;
        Ok(())
    }

    async fn refresh_list(&self, id: i64) -> Result<ListView, ApiError> {
        lists::refresh_list(&self.http, &self.store, &self.filter, id)
            .await
            .map_err(api)?;
        self.fresh_list(id).await
    }

    async fn clients(&self) -> Result<Vec<ClientView>, ApiError> {
        Ok(self
            .store
            .clients()
            .map_err(api)?
            .iter()
            .map(client_view)
            .collect())
    }

    async fn add_client(&self, new: NewClient) -> Result<ClientView, ApiError> {
        let name = new.name.trim();
        if name.is_empty() {
            return Err(ApiError::Invalid("name must not be empty".into()));
        }
        let ip: IpAddr = new
            .ip
            .trim()
            .parse()
            .map_err(|_| ApiError::Invalid(format!("invalid IP address `{}`", new.ip)))?;

        let row = self
            .store
            .insert_client(name, ip, &new.list_ids)
            .map_err(api)?;
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;
        Ok(client_view(&row))
    }

    async fn patch_client(&self, id: i64, patch: ClientPatch) -> Result<ClientView, ApiError> {
        let row = self
            .store
            .client(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;

        if let Some(name) = &patch.name {
            let name = name.trim();
            if name.is_empty() {
                return Err(ApiError::Invalid("name must not be empty".into()));
            }
            self.store.set_client_name(id, name).map_err(api)?;
        }
        if let Some(enabled) = patch.enabled
            && enabled != row.enabled
        {
            self.store.set_client_enabled(id, enabled).map_err(api)?;
        }
        if let Some(list_ids) = &patch.list_ids {
            self.store.set_client_lists(id, list_ids).map_err(api)?;
        }
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;

        let updated = self
            .store
            .client(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;
        Ok(client_view(&updated))
    }

    async fn delete_client(&self, id: i64) -> Result<(), ApiError> {
        self.store.delete_client(id).map_err(api)?;
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;
        Ok(())
    }

    async fn query_log(&self, query: QueryLogQuery) -> Result<QueryLogPage, ApiError> {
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
                client: query.client.filter(|client| !client.is_empty()),
            })
            .map_err(api)?;

        Ok(QueryLogPage {
            total,
            entries: rows
                .into_iter()
                .map(|row| QueryEntry {
                    ts: row.ts,
                    client: row.client,
                    name: row.name,
                    qtype: row.qtype,
                    rcode: row.rcode,
                    blocked: row.blocked,
                    latency_us: row.latency_us,
                })
                .collect(),
        })
    }

    async fn stats(&self, query: StatsQuery) -> Result<StatsView, ApiError> {
        let days = query
            .days
            .unwrap_or(DEFAULT_STATS_DAYS)
            .clamp(1, MAX_STATS_DAYS);
        let empty = Stats::default();
        let stats = match &self.log {
            Some(reader) => reader.stats(days).map_err(api)?,
            None => empty,
        };
        Ok(StatsView {
            days: stats.days.iter().map(day_stat).collect(),
            top_blocked: stats.top_blocked.iter().map(count_item).collect(),
            top_clients: stats.top_clients.iter().map(count_item).collect(),
        })
    }
}

impl ApiBackend {
    async fn fresh_list(&self, id: i64) -> Result<ListView, ApiError> {
        self.store
            .list(id)
            .map_err(api)?
            .map(|row| list_view(&row))
            .ok_or(ApiError::NotFound)
    }

    fn log_totals(&self) -> Result<(u64, u64), ApiError> {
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

fn list_view(row: &ListRow) -> ListView {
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
    }
}

fn client_view(row: &ClientRow) -> ClientView {
    ClientView {
        id: row.id,
        name: row.name.clone(),
        ip: row.ip.to_string(),
        enabled: row.enabled,
        list_ids: row.list_ids.clone(),
    }
}

fn day_stat(stat: &crate::logquery::DayStat) -> DayStat {
    DayStat {
        date: stat.date.clone(),
        total: stat.total,
        blocked: stat.blocked,
    }
}

fn count_item(item: &CountStat) -> CountItem {
    CountItem {
        key: item.key.clone(),
        count: item.count,
    }
}

fn api(err: Error) -> ApiError {
    match err {
        Error::NotFound => ApiError::NotFound,
        Error::Conflict(message) => ApiError::Conflict(message),
        Error::Config(message) => ApiError::Invalid(message),
        other => ApiError::Unavailable(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_mapping_is_explicit() {
        assert!(matches!(api(Error::NotFound), ApiError::NotFound));
        assert!(matches!(
            api(Error::Conflict("dup".into())),
            ApiError::Conflict(_)
        ));
        assert!(matches!(
            api(Error::Config("bad".into())),
            ApiError::Invalid(_)
        ));
        assert!(matches!(
            api(Error::State("db".into())),
            ApiError::Unavailable(_)
        ));
    }
}
