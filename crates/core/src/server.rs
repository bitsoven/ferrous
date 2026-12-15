//! DNS serving: a TCP/UDP listener pair that forwards every query upstream.
//!
//! Phase 0 has no filtering yet; this exists to measure the forwarding path
//! against Pi-hole and AdGuard Home.

use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use hickory_server::Server;
use hickory_server::net::runtime::Time;
use hickory_server::proto::op::{Message, ResponseCode};
use hickory_server::proto::rr::{DNSClass, RecordType};
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use tracing::warn;

use crate::cache::{Cache, Key};
use crate::config::Config;
use crate::endpoint::Upstream;
use crate::error::{Error, Result};
use crate::filter::{Filter, Outcome};
use crate::guardian::Guardian;
use crate::listeners;
use crate::lists;
use crate::querylog::{Entry as LogEntry, QueryLog};
use crate::reply::{reply, send_blocked, send_relayed};
use crate::state::Store;
use crate::upstream;
use crate::upstream_https;
use crate::upstream_tls::DotClient;
use crate::wg_bridge::SharedForwarder;

/// Runs until `shutdown` resolves. Shutdown is passed in rather than read from
/// signal handling so the same entry point serves both the binary and tests.
pub async fn serve<F>(config: Config, shutdown: F) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    let store = Arc::new(Store::open(config.state_db.as_deref())?);
    let filter = lists::start(&config, Arc::clone(&store)).await?;
    let cache = Arc::new(Mutex::new(Cache::new(config.cache_capacity)));
    let query_log = listeners::start_query_log(&config)?;
    let safety = store.safety();
    let guardian = Arc::new(Guardian::new(
        Arc::clone(&store),
        config
            .query_log
            .clone()
            .map(crate::logquery::LogReader::new),
        crate::source::http_client()?,
        config.alert_webhook.clone(),
        config.alert_categories.clone(),
    )?);
    let extra_roots = match &config.upstream_ca_cert {
        Some(path) => crate::tls::load_trust_roots(path)?,
        None => Vec::new(),
    };
    let forwarder = Arc::new(Forwarder {
        upstreams: config.upstream.clone(),
        dot: DotClient::with_extra_roots(extra_roots),
        http: upstream_http_client(config.upstream_ca_cert.as_deref())?,
        filter: filter.clone(),
        guardian: Arc::clone(&guardian),
        cache: Arc::clone(&cache),
        query_log: query_log.clone(),
        safety,
    });
    seed_wireguard(&store, &config)?;
    let handler: Arc<dyn crate::wg::DnsResolver> = forwarder.clone();
    let wireguard = crate::wg_manager::WireguardManager::new(Arc::clone(&store), handler);
    wireguard.reload().await.map_err(Error::Config)?;
    let dhcp = crate::dhcp::DhcpManager::new(Arc::clone(&store));
    if let Err(err) = dhcp.reload().await {
        // A missing CAP_NET_BIND_SERVICE or busy port must not stop DNS/admin;
        // the API reports the endpoint as not running.
        tracing::warn!(error = %err, "DHCP server did not start");
    }
    let admin = listeners::start_api(
        &config,
        store,
        filter.clone(),
        Arc::clone(&cache),
        Arc::clone(&guardian),
        Arc::clone(&wireguard),
        Arc::clone(&dhcp),
    )?;
    let mut server = Server::new(SharedForwarder(Arc::clone(&forwarder)));

    listeners::register_listeners(&mut server, &config).await?;
    listeners::log_cache_ready(&cache);
    listeners::run_until_shutdown(&mut server, shutdown).await?;

    // Dropping the server releases the handler's Arcs, so the cache and the log
    // writer can be flushed rather than abandoned.
    drop(server);
    wireguard.stop().await;
    dhcp.stop().await;
    listeners::stop_api(admin).await;
    listeners::finish(&cache, query_log);
    Ok(())
}

/// Copies `[wireguard]` settings and peers into the state DB when absent.
fn seed_wireguard(store: &Store, config: &Config) -> Result<()> {
    if crate::wg_settings::seed_from_config(store, config.wireguard.as_ref())? {
        tracing::info!("seeded wireguard settings from config");
    }
    if let Some(wg) = &config.wireguard {
        let seeds: Vec<crate::wg_store::SeedPeer> = wg
            .peers
            .iter()
            .map(|peer| crate::wg_store::SeedPeer {
                name: peer
                    .name
                    .clone()
                    .unwrap_or_else(|| peer.tunnel_ip.to_string()),
                tunnel_ip: peer.tunnel_ip,
                public_key: peer.public_key.clone(),
                keepalive_secs: peer.keepalive_secs,
            })
            .collect();
        let seeded = store.seed_wireguard_peers(&seeds)?;
        if seeded > 0 {
            tracing::info!(seeded, "seeded wireguard peers from config");
        }
    }
    Ok(())
}

fn upstream_http_client(ca: Option<&Path>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(crate::config::UPSTREAM_TIMEOUT)
        .user_agent(concat!("ferrous/", env!("CARGO_PKG_VERSION")));
    if let Some(path) = ca {
        let pem = std::fs::read(path)?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|err| Error::Tls(format!("{}: {err}", path.display())))?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|err| Error::Tls(format!("upstream http client: {err}")))
}

pub(crate) struct Forwarder {
    upstreams: Vec<Upstream>,
    dot: DotClient,
    http: reqwest::Client,
    filter: Filter,
    guardian: Arc<Guardian>,
    cache: Arc<Mutex<Cache>>,
    query_log: Option<Arc<QueryLog>>,
    pub(crate) safety: Arc<crate::safety::Runtime>,
}

/// What the query log records about a decision.
#[derive(Debug, Default)]
struct LogFields {
    blocked: bool,
    category: Option<String>,
    reason: Option<String>,
}

impl LogFields {
    fn forwarded(category: Option<String>) -> Self {
        Self {
            blocked: false,
            category,
            reason: None,
        }
    }

    fn blocked(reason: String, category: Option<String>) -> Self {
        Self {
            blocked: true,
            category,
            reason: Some(reason),
        }
    }

    fn rewritten(reason: &'static str) -> Self {
        Self {
            blocked: false,
            category: None,
            reason: Some(reason.to_string()),
        }
    }
}

/// One question's cache key and identity, when the request has exactly one IN
/// question. Anything else skips cache, filtering by name and logging.
struct QueryMeta {
    name: String,
    qtype: RecordType,
    key: Key,
}

fn query_meta(request: &Request) -> Option<QueryMeta> {
    let queries = request.queries.queries();
    if queries.len() != 1 {
        return None;
    }
    let query = &queries[0];
    if query.query_class() != DNSClass::IN {
        return None;
    }

    let name = query
        .name()
        .to_string()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let qtype = query.query_type();
    let dnssec_ok = request
        .edns
        .as_ref()
        .is_some_and(|edns| edns.flags().dnssec_ok);
    let key = Key::from_request_parts(
        &name,
        u16::from(qtype),
        dnssec_ok,
        request.metadata.checking_disabled,
    );

    Some(QueryMeta { name, qtype, key })
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

impl Forwarder {
    /// Asks each upstream in order; the first answer wins.
    pub(crate) async fn resolve(&self, request: &Request) -> Result<Message> {
        let query = request.as_slice();
        let mut last_error = None;

        for upstream_spec in &self.upstreams {
            let attempt = match upstream_spec {
                Upstream::Udp(addr) => upstream::exchange(*addr, query).await,
                Upstream::Tls { addr, server_name } => {
                    self.dot.exchange(*addr, server_name, query).await
                }
                Upstream::Https { url } => upstream_https::exchange(&self.http, url, query).await,
            };
            match attempt {
                Ok(message) => return Ok(message),
                Err(err) => {
                    warn!(upstream = %upstream_spec, error = %err, "upstream attempt failed");
                    last_error = Some(err);
                }
            }
        }

        // Config validation rejects an empty upstream list, so this is only
        // reachable if every upstream failed.
        Err(last_error.unwrap_or_else(|| Error::Config("`upstream` must not be empty".into())))
    }
}

#[async_trait]
impl RequestHandler for Forwarder {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let started = Instant::now();
        let meta = query_meta(request);
        let (info, fields) = self
            .answer(request, &mut response_handle, meta.as_ref())
            .await;

        if let (Some(log), Some(meta)) = (&self.query_log, &meta) {
            log.log(LogEntry {
                ts_unix: unix_now(),
                client: request.src().ip().to_string(),
                name: meta.name.clone(),
                qtype: u16::from(meta.qtype),
                rcode: u16::from(info.response_code),
                blocked: fields.blocked,
                latency_us: started.elapsed().as_micros() as u64,
                category: fields.category,
                reason: fields.reason,
            });
        }
        info
    }
}

impl Forwarder {
    /// Pause, then lists, then quota, then cache/upstream. Every block decision
    /// deliberately precedes the cache so a changed policy applies immediately.
    async fn answer<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: &mut R,
        meta: Option<&QueryMeta>,
    ) -> (ResponseInfo, LogFields) {
        let client = request.src().ip();

        // "Block everything" cuts even allowlisted names.
        if let Some(reason) = self.guardian.pause_reason(client) {
            return (
                send_blocked(request, &self.filter.blocking(), response_handle).await,
                LogFields::blocked(reason.to_string(), None),
            );
        }

        let Some(meta) = meta else {
            return (
                self.forward(request, response_handle, None).await,
                LogFields::default(),
            );
        };

        // Explicit rewrites first, then Safe Search; both sit before list and
        // service filtering so local names bypass blocklists but not pauses.
        if let Some((info, reason)) = self
            .apply_safety(request, response_handle, &meta.name, meta.qtype)
            .await
        {
            return (info, LogFields::rewritten(reason));
        }

        match self.filter.evaluate(client, &meta.name, meta.qtype) {
            Outcome::Allowed | Outcome::Unlisted => (
                self.forward(request, response_handle, Some(meta)).await,
                LogFields::default(),
            ),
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
                    (
                        send_blocked(request, &self.filter.blocking(), response_handle).await,
                        LogFields::blocked(reason, Some(category)),
                    )
                } else {
                    (
                        self.forward(request, response_handle, Some(meta)).await,
                        LogFields::forwarded(Some(category)),
                    )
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
        meta: Option<&QueryMeta>,
    ) -> ResponseInfo {
        if let Some(meta) = meta
            && let Some(mut cached) = self.cache_lookup(&meta.key)
        {
            cached.metadata.id = request.metadata.id;
            return send_relayed(request, cached, response_handle).await;
        }

        match self.resolve(request).await {
            Ok(message) => {
                if let Some(meta) = meta {
                    self.cache_store(&meta.key, &message);
                }
                send_relayed(request, message, response_handle).await
            }
            Err(err) => {
                warn!(src = %request.src(), error = %err, "forwarding failed, answering servfail");
                reply(request, ResponseCode::ServFail, response_handle).await
            }
        }
    }

    fn cache_lookup(&self, key: &Key) -> Option<Message> {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.get(key, Instant::now())
    }

    fn cache_store(&self, key: &Key, message: &Message) {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = cache.insert(key.clone(), message, Instant::now());
    }
}
