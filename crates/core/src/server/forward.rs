//! Upstream selection and exchange, split out of `server.rs` to keep both
//! files small. Routing comes from the compiled runtime DNS settings.

use hickory_proto::op::Message;
use hickory_server::server::Request;
use tracing::warn;

use super::Forwarder;
use super::query::QueryMeta;
use crate::dns_settings::{LoadBalance, runtime};
use crate::endpoint::Upstream;
use crate::error::{Error, Result};
use crate::upstream;
use crate::upstream_https;
use crate::upstream_tls::DotClient;

impl Forwarder {
    /// Sends the query to the selected primary list, then the shared fallback
    /// list when every primary entry fails. `sequential` tries in order;
    /// `parallel` races all entries and keeps the first decoded answer, aborting
    /// the losers (each attempt is also bounded by the upstream timeout).
    pub(super) async fn resolve(
        &self,
        request: &Request,
        meta: Option<&QueryMeta>,
    ) -> Result<Message> {
        let settings = runtime::current(&self.dns);
        let query = request.as_slice();
        let (primary, fallback) = match meta {
            Some(meta) => settings.upstreams_for(&meta.name, meta.qtype),
            None => settings.default_upstreams(),
        };
        let mode = settings.load_balance();
        match self.resolve_list(primary, query, mode).await {
            Ok(message) => Ok(message),
            Err(primary_err) => {
                if fallback.is_empty() {
                    return Err(primary_err);
                }
                warn!("all selected upstreams failed, trying fallback upstreams");
                self.resolve_list(fallback, query, mode).await
            }
        }
    }

    async fn resolve_list(
        &self,
        list: &[Upstream],
        query: &[u8],
        mode: LoadBalance,
    ) -> Result<Message> {
        match mode {
            LoadBalance::Sequential => self.resolve_sequential(list, query).await,
            LoadBalance::Parallel => self.resolve_parallel(list, query).await,
        }
    }

    async fn resolve_sequential(&self, list: &[Upstream], query: &[u8]) -> Result<Message> {
        let mut last_error = None;
        for spec in list {
            match exchange_one(&self.dot, &self.http, spec, query).await {
                Ok(message) => return Ok(message),
                Err(err) => {
                    warn!(upstream = %spec, error = %err, "upstream attempt failed");
                    last_error = Some(err);
                }
            }
        }
        // Empty lists are rejected by validation, so this is only reachable
        // when every upstream attempt failed.
        Err(last_error.unwrap_or_else(|| Error::Config("`upstream` must not be empty".into())))
    }

    async fn resolve_parallel(&self, list: &[Upstream], query: &[u8]) -> Result<Message> {
        let mut tasks = tokio::task::JoinSet::new();
        for spec in list {
            let dot = self.dot.clone();
            let http = self.http.clone();
            let spec = spec.clone();
            // Owned copy per racing task; no query bytes are copied in
            // sequential mode.
            let query = query.to_vec();
            tasks.spawn(async move {
                let result = exchange_one(&dot, &http, &spec, &query).await;
                (spec, result)
            });
        }
        let mut last_error = None;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((_spec, Ok(message))) => {
                    tasks.abort_all();
                    return Ok(message);
                }
                Ok((spec, Err(err))) => {
                    warn!(upstream = %spec, error = %err, "upstream attempt failed");
                    last_error = Some(err);
                }
                Err(err) if err.is_cancelled() => {}
                Err(err) => warn!(error = %err, "upstream attempt task failed"),
            }
        }
        Err(last_error.unwrap_or_else(|| Error::Config("`upstream` must not be empty".into())))
    }
}

async fn exchange_one(
    dot: &DotClient,
    http: &reqwest::Client,
    spec: &Upstream,
    query: &[u8],
) -> Result<Message> {
    match spec {
        Upstream::Udp(addr) => upstream::exchange(*addr, query).await,
        Upstream::Tls { addr, server_name } => dot.exchange(*addr, server_name, query).await,
        Upstream::Https { url } => upstream_https::exchange(http, url, query).await,
    }
}
