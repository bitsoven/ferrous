//! Runtime status API method.

use ferrous_api::{ApiError, StatusView};

use super::ApiBackend;
use super::views::api;

impl ApiBackend {
    pub(super) async fn status_api(&self) -> Result<StatusView, ApiError> {
        let (stats, entries, capacity) = {
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (cache.stats(), cache.len(), cache.capacity())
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
}
