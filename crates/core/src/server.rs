//! DNS serving: a TCP/UDP listener pair that forwards every query upstream.
//!
//! Phase 0 has no filtering yet; this exists to measure the forwarding path
//! against Pi-hole and AdGuard Home.

use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex};

use hickory_server::Server;

use crate::cache::Cache;
use crate::config::Config;
use crate::dns_settings::{self, SharedDns};
use crate::error::{Error, Result};
use crate::filter::Filter;
use crate::guardian::Guardian;
use crate::listeners;
use crate::lists;
use crate::querylog::QueryLog;
use crate::state::Store;
use crate::upstream_tls::DotClient;
use crate::wg_bridge::SharedForwarder;

mod forward;
mod handler;
mod lan;
mod ptr;
pub(crate) mod query;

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
            log_totals: query_log.as_ref().map(|log| log.totals()),
            encryption: Arc::clone(&encryption),
            hostname_resolver: forwarder.clone(),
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
    pub(crate) dns: SharedDns,
    dot: DotClient,
    http: reqwest::Client,
    filter: Filter,
    guardian: Arc<Guardian>,
    cache: Arc<Mutex<Cache>>,
    query_log: Option<Arc<QueryLog>>,
    pub(crate) safety: Arc<crate::safety::Runtime>,
}
