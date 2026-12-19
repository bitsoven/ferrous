//! Request handling, policy decisions and cache/forward orchestration.

use std::time::Instant;

use async_trait::async_trait;
use hickory_server::net::runtime::Time;
use hickory_server::proto::op::{Message, ResponseCode};
use hickory_server::proto::rr::RecordType;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use tracing::warn;

use super::Forwarder;
use super::query::{LogFields, QueryMeta, log_identity, query_meta, unix_now};
use crate::cache::Key;
use crate::dns_settings::runtime;
use crate::error::Result;
use crate::filter::Outcome;
use crate::querylog::Entry as LogEntry;
use crate::reply::{reply, send_blocked, send_nodata, send_relayed};

#[async_trait]
impl RequestHandler for Forwarder {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let started = Instant::now();
        let meta = query_meta(request);
        let fallback = log_identity(request);
        let (info, fields) = self
            .answer(request, &mut response_handle, meta.as_ref())
            .await;

        if let Some(log) = &self.query_log {
            let identity = match (&meta, fallback) {
                (Some(meta), _) => Some((meta.name.clone(), u16::from(meta.qtype))),
                (None, Some(identity)) => Some(identity),
                (None, None) => None,
            };
            if let Some((name, qtype)) = identity {
                log.log(LogEntry {
                    ts_unix: unix_now(),
                    client: request.src().ip().to_string(),
                    name,
                    qtype,
                    rcode: u16::from(info.response_code),
                    blocked: fields.blocked,
                    latency_us: started.elapsed().as_micros() as u64,
                    category: fields.category,
                    reason: fields.reason,
                });
            }
        }
        info
    }
}

impl Forwarder {
    /// Resolves an alias target (rewrite/Safe Search CNAME) through upstream
    /// routing with the target's query metadata.
    pub(crate) async fn resolve_alias(
        &self,
        request: &Request,
    ) -> Result<hickory_proto::op::Message> {
        let meta = query_meta(request);
        self.resolve(request, meta.as_ref()).await
    }

    /// Policy order: pause, client access, rate limit, disallowed domains,
    /// blocklists/services, then cache/upstream (plus IPv6-disabled NODATA and
    /// rebinding protection). Every block decision deliberately precedes the
    /// cache so a changed policy applies immediately.
    async fn answer<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: &mut R,
        meta: Option<&QueryMeta>,
    ) -> (ResponseInfo, LogFields) {
        let client = request.src().ip();

        let Some(meta) = meta else {
            return (
                reply(request, ResponseCode::FormErr, response_handle).await,
                LogFields::blocked("malformed:query".to_string(), Some("malformed".to_string())),
            );
        };

        // "Block everything" cuts even allowlisted names.
        if let Some(reason) = self.guardian.pause_reason(client) {
            return (
                send_blocked(request, &self.filter.blocking(), response_handle).await,
                LogFields::blocked(reason.to_string(), None),
            );
        }

        let settings = runtime::current(&self.dns);
        if !settings.permits_client(client) {
            return (
                reply(request, ResponseCode::Refused, response_handle).await,
                LogFields::blocked("access:client".to_string(), Some("access".to_string())),
            );
        }
        if !settings.allows_rate(client, Instant::now()) {
            return (
                reply(request, ResponseCode::Refused, response_handle).await,
                LogFields::blocked("rate:limited".to_string(), Some("rate".to_string())),
            );
        }

        if settings.disallows_domain(&meta.name) {
            return (
                reply(request, ResponseCode::Refused, response_handle).await,
                LogFields::blocked("access:domain".to_string(), Some("access".to_string())),
            );
        }

        if meta.qtype == RecordType::AAAA && !settings.enable_ipv6() {
            return (
                send_nodata(request, response_handle).await,
                LogFields::default(),
            );
        }

        // Explicit rewrites first, then Safe Search; both sit before list and
        // service filtering so local names bypass blocklists but not pauses.
        if let Some((info, fields)) = self
            .apply_safety(request, response_handle, &meta.name, meta.qtype)
            .await
        {
            return (info, fields);
        }

        match self.filter.evaluate(client, &meta.name, meta.qtype) {
            Outcome::Allowed | Outcome::Unlisted => {
                self.forward(request, response_handle, meta).await
            }
            Outcome::Blocked { category } => {
                if let Some(alert) =
                    self.guardian
                        .record_attempt(client, &meta.name, category.as_deref())
                {
                    self.guardian.spawn_alert(alert);
                }
                let reason = format!("list:{}", category.as_deref().unwrap_or("blocked"));
                (
                    send_blocked(request, &self.filter.blocking(), response_handle).await,
                    LogFields::blocked(reason, category),
                )
            }
            Outcome::RuleBlocked => {
                if let Some(alert) =
                    self.guardian
                        .record_attempt(client, &meta.name, Some("custom"))
                {
                    self.guardian.spawn_alert(alert);
                }
                (
                    send_blocked(request, &self.filter.blocking(), response_handle).await,
                    LogFields::blocked("rule:custom".to_string(), Some("custom".to_string())),
                )
            }
            Outcome::ServiceBlocked { service } => (
                send_blocked(request, &self.filter.blocking(), response_handle).await,
                LogFields::blocked(format!("service:{service}"), Some("service".to_string())),
            ),
            Outcome::Tracked { category } => {
                if let Some(reason) = self.guardian.quota_block(client, &category, unix_now()) {
                    if let Some(alert) =
                        self.guardian
                            .record_attempt(client, &meta.name, Some(&category))
                    {
                        self.guardian.spawn_alert(alert);
                    }
                    (
                        send_blocked(request, &self.filter.blocking(), response_handle).await,
                        LogFields::blocked(reason, Some(category)),
                    )
                } else {
                    let (info, mut fields) = self.forward(request, response_handle, meta).await;
                    if !fields.blocked {
                        if fields.category.is_none() {
                            fields.category = Some(category.clone());
                        }
                        if let Some(alert) = self.guardian.record_allowed_activity(
                            client,
                            &meta.name,
                            Some(&category),
                        ) {
                            self.guardian.spawn_alert(alert);
                        }
                    }
                    (info, fields)
                }
            }
        }
    }

    /// Cache lookup, then upstream. Used for allowed, tracked-under-quota and
    /// policy-free queries alike.
    async fn forward<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: &mut R,
        meta: &QueryMeta,
    ) -> (ResponseInfo, LogFields) {
        let settings = runtime::current(&self.dns);
        if let Some(mut cached) = self.cache_lookup(&meta.key) {
            if settings.rebinding_blocks(&meta.name, &cached) {
                return self.refuse_rebinding(request, response_handle).await;
            }
            cached.metadata.id = request.metadata.id;
            return (
                send_relayed(request, cached, response_handle).await,
                LogFields::default(),
            );
        }

        match self.resolve(request, Some(meta)).await {
            Ok(mut message) => {
                if settings.rebinding_blocks(&meta.name, &message) {
                    return self.refuse_rebinding(request, response_handle).await;
                }
                self.cache_store(&meta.key, &mut message);
                (
                    send_relayed(request, message, response_handle).await,
                    LogFields::default(),
                )
            }
            Err(err) => {
                warn!(src = %request.src(), error = %err, "forwarding failed, answering servfail");
                (
                    reply(request, ResponseCode::ServFail, response_handle).await,
                    LogFields::default(),
                )
            }
        }
    }

    pub(crate) async fn refuse_rebinding<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: &mut R,
    ) -> (ResponseInfo, LogFields) {
        (
            reply(request, ResponseCode::Refused, response_handle).await,
            LogFields::blocked(
                "rebinding:private".to_string(),
                Some("rebinding".to_string()),
            ),
        )
    }

    fn cache_lookup(&self, key: &Key) -> Option<Message> {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.get(key, Instant::now())
    }

    fn cache_store(&self, key: &Key, message: &mut Message) {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.clamp_message_ttls(message);
        let _ = cache.insert(key.clone(), message, Instant::now());
    }
}
