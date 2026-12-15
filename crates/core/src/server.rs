//! DNS serving: a TCP/UDP listener pair that forwards every query upstream.
//!
//! Phase 0 has no filtering yet; this exists to measure the forwarding path
//! against Pi-hole and AdGuard Home.

use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use hickory_server::Server;
use hickory_server::net::runtime::Time;
use hickory_server::proto::op::{Message, ResponseCode};
use hickory_server::proto::rr::RecordType;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use tracing::warn;

use crate::cache::{Cache, Key};
use crate::config::Config;
use crate::dns_settings::{self, SharedDns, runtime};
use crate::error::{Error, Result};
use crate::filter::{Filter, Outcome};
use crate::guardian::Guardian;
use crate::listeners;
use crate::lists;
use crate::querylog::{Entry as LogEntry, QueryLog};
use crate::reply::{reply, send_blocked, send_nodata, send_relayed};
use crate::state::Store;
use crate::upstream_tls::DotClient;
use crate::wg_bridge::SharedForwarder;
use query::{LogFields, QueryMeta, query_meta, unix_now};

mod forward;
mod query;

/// Runs until `shutdown` resolves. Shutdown is passed in rather than read from
/// signal handling so the same entry point serves both the binary and tests.
pub async fn serve<F>(config: Config, shutdown: F) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    let store = Arc::new(Store::open(config.state_db.as_deref())?);
    let filter = lists::start(&config, Arc::clone(&store)).await?;
    let dns = dns_settings::load_or_seed(&store, &config)?;
    let encryption_settings = crate::encryption::load_or_seed(&store, &config)?;
    let cache = Arc::new(Mutex::new(Cache::with_policy(
        dns.cache.enabled,
        dns.cache.capacity,
        dns.cache.min_ttl,
        dns.cache.max_ttl,
    )));
    let shared_dns = dns_settings::shared(&dns)?;
    let querylog_settings = store.querylog_settings(config.query_log_retention_days)?;
    let querylog_retention = Arc::new(std::sync::atomic::AtomicU32::new(
        querylog_settings.retention_days,
    ));
    let query_log = listeners::start_query_log(&config, Arc::clone(&querylog_retention))?;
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
        dns: shared_dns.clone(),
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
    let encryption =
        crate::encryption::EncryptionManager::new(SharedForwarder(Arc::clone(&forwarder)));
    encryption
        .apply(&encryption_settings)
        .await
        .map_err(|err| Error::Config(format!("cannot start TLS listeners: {err}")))?;
    let admin = listeners::start_api(
        &config,
        listeners::ApiDeps {
            store,
            filter: filter.clone(),
            cache: Arc::clone(&cache),
            guardian: Arc::clone(&guardian),
            wireguard: Arc::clone(&wireguard),
            dhcp: Arc::clone(&dhcp),
            dns: shared_dns,
            querylog_retention,
            encryption: Arc::clone(&encryption),
        },
    )?;
    let mut server = Server::new(SharedForwarder(Arc::clone(&forwarder)));

    listeners::register_listeners(&mut server, &config).await?;
    listeners::log_cache_ready(&cache);
    listeners::run_until_shutdown(&mut server, shutdown).await?;

    // Dropping the server releases the handler's Arcs, so the cache and the log
    // writer can be flushed rather than abandoned.
    drop(server);
    listeners::stop_api(admin).await;
    encryption.stop().await;
    wireguard.stop().await;
    dhcp.stop().await;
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
    dns: SharedDns,
    dot: DotClient,
    http: reqwest::Client,
    filter: Filter,
    guardian: Arc<Guardian>,
    cache: Arc<Mutex<Cache>>,
    query_log: Option<Arc<QueryLog>>,
    pub(crate) safety: Arc<crate::safety::Runtime>,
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

        let Some(meta) = meta else {
            return self.forward(request, response_handle, None).await;
        };

        if settings.disallows_domain(&meta.name) {
            return (
                reply(request, ResponseCode::Refused, response_handle).await,
                LogFields::blocked("access:domain".to_string(), Some("access".to_string())),
            );
        }

        // Explicit rewrites first, then Safe Search; both sit before list and
        // service filtering so local names bypass blocklists but not pauses.
        if let Some((info, reason)) = self
            .apply_safety(request, response_handle, &meta.name, meta.qtype)
            .await
        {
            return (info, LogFields::rewritten(reason));
        }

        match self.filter.evaluate(client, &meta.name, meta.qtype) {
            Outcome::Allowed | Outcome::Unlisted => {
                self.forward(request, response_handle, Some(meta)).await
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
                    (
                        send_blocked(request, &self.filter.blocking(), response_handle).await,
                        LogFields::blocked(reason, Some(category)),
                    )
                } else {
                    let (info, mut fields) =
                        self.forward(request, response_handle, Some(meta)).await;
                    if !fields.blocked && fields.category.is_none() {
                        fields.category = Some(category);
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
        meta: Option<&QueryMeta>,
    ) -> (ResponseInfo, LogFields) {
        let settings = runtime::current(&self.dns);
        if let Some(meta) = meta {
            if meta.qtype == RecordType::AAAA && !settings.enable_ipv6() {
                return (
                    send_nodata(request, response_handle).await,
                    LogFields::default(),
                );
            }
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
        }

        match self.resolve(request, meta).await {
            Ok(mut message) => {
                if let Some(meta) = meta {
                    if settings.rebinding_blocks(&meta.name, &message) {
                        return self.refuse_rebinding(request, response_handle).await;
                    }
                    self.cache_store(&meta.key, &mut message);
                }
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

    async fn refuse_rebinding<R: ResponseHandler>(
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
