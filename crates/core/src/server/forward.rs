//! Upstream selection and exchange, split out of `server.rs` to keep both
//! files small. Routing comes from the compiled runtime DNS settings.

use hickory_proto::op::{Message, ResponseCode};
use hickory_server::server::Request;
use tracing::warn;

use super::Forwarder;
use super::query::QueryMeta;
use crate::dns_settings::{LoadBalance, runtime};
use crate::endpoint::Upstream;
use crate::error::{Error, Result};
use crate::upstream::{self, ExpectedQuery};
use crate::upstream_https;
use crate::upstream_tls::DotClient;

fn is_retryable(message: &Message) -> bool {
    matches!(
        message.metadata.response_code,
        ResponseCode::ServFail | ResponseCode::Refused
    )
}

/// Normalizes a retryable upstream failure into a clean SERVFAIL response.
fn as_servfail(mut message: Message) -> Message {
    message.metadata.response_code = ResponseCode::ServFail;
    message.metadata.truncation = false;
    message.answers.clear();
    message.authorities.clear();
    message.additionals.clear();
    message
}

impl Forwarder {
    /// Sends the query to the selected primary list, then the shared fallback
    /// list when every primary entry fails. `sequential` tries in order;
    /// `parallel` races all entries and keeps the first usable answer, aborting
    /// the losers (each attempt is also bounded by the upstream timeout).
    /// RETRYABLE failures (SERVFAIL/REFUSED) are skipped in favor of the next
    /// upstream and trigger fallback like transport errors.
    pub(super) async fn resolve(
        &self,
        request: &Request,
        meta: Option<&QueryMeta>,
    ) -> Result<Message> {
        let settings = runtime::current(&self.dns);
        let query = request.as_slice();
        let expected = ExpectedQuery::from_parts(
            request.metadata.id,
            request.metadata.op_code,
            request.queries.queries().iter().map(|query| {
                (
                    query.original().name().clone(),
                    query.query_type(),
                    query.query_class(),
                )
            }),
        );
        let (primary, fallback) = match meta {
            Some(meta) => settings.upstreams_for(&meta.name, meta.qtype),
            None => settings.default_upstreams(),
        };
        let mode = settings.load_balance();
        let primary_result = self.resolve_list(primary, query, &expected, mode).await;
        if matches!(&primary_result, Ok(message) if !is_retryable(message)) {
            return primary_result;
        }
        if fallback.is_empty() {
            return primary_result;
        }
        warn!("all selected upstreams failed, trying fallback upstreams");
        let fallback_result = self.resolve_list(fallback, query, &expected, mode).await;
        match fallback_result {
            Ok(message) if is_retryable(&message) => Ok(as_servfail(message)),
            other => other,
        }
    }

    async fn resolve_list(
        &self,
        list: &[Upstream],
        query: &[u8],
        expected: &ExpectedQuery,
        mode: LoadBalance,
    ) -> Result<Message> {
        match mode {
            LoadBalance::Sequential => self.resolve_sequential(list, query, expected).await,
            LoadBalance::Parallel => self.resolve_parallel(list, query, expected).await,
        }
    }

    async fn resolve_sequential(
        &self,
        list: &[Upstream],
        query: &[u8],
        expected: &ExpectedQuery,
    ) -> Result<Message> {
        let mut last_error = None;
        let mut failed_rcode = None;
        for spec in list {
            match exchange_one(&self.dot, &self.http, spec, query, expected).await {
                Ok(message) if is_retryable(&message) => {
                    warn!(
                        upstream = %spec,
                        code = %message.metadata.response_code,
                        "upstream returned a retryable failure"
                    );
                    failed_rcode = Some(message);
                }
                Ok(message) => return Ok(message),
                Err(err) => {
                    warn!(upstream = %spec, error = %err, "upstream attempt failed");
                    last_error = Some(err);
                }
            }
        }
        match (last_error, failed_rcode) {
            (None, Some(message)) => Ok(as_servfail(message)),
            (Some(err), _) => Err(err),
            (None, None) => Err(Error::Config("`upstream` must not be empty".into())),
        }
    }

    async fn resolve_parallel(
        &self,
        list: &[Upstream],
        query: &[u8],
        expected: &ExpectedQuery,
    ) -> Result<Message> {
        let mut tasks = tokio::task::JoinSet::new();
        for spec in list {
            let dot = self.dot.clone();
            let http = self.http.clone();
            let spec = spec.clone();
            // Owned copy per racing task; no query bytes are copied in
            // sequential mode.
            let query = query.to_vec();
            let expected = expected.clone();
            tasks.spawn(async move {
                let result = exchange_one(&dot, &http, &spec, &query, &expected).await;
                (spec, result)
            });
        }
        let mut last_error = None;
        let mut failed_rcode = None;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((_spec, Ok(message))) if is_retryable(&message) => {
                    warn!(
                        upstream = %_spec,
                        code = %message.metadata.response_code,
                        "upstream returned a retryable failure"
                    );
                    failed_rcode = Some(message);
                }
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
        match (last_error, failed_rcode) {
            (None, Some(message)) => Ok(as_servfail(message)),
            (Some(err), _) => Err(err),
            (None, None) => Err(Error::Config("`upstream` must not be empty".into())),
        }
    }
}

async fn exchange_one(
    dot: &DotClient,
    http: &reqwest::Client,
    spec: &Upstream,
    query: &[u8],
    expected: &ExpectedQuery,
) -> Result<Message> {
    match spec {
        Upstream::Udp(addr) => upstream::exchange(*addr, query, expected).await,
        Upstream::Tls { addr, server_name } => {
            dot.exchange(*addr, server_name, query, expected).await
        }
        Upstream::Https { url } => upstream_https::exchange(http, url, query, expected).await,
    }
}
