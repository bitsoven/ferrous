//! Binding, registering and stopping the DNS listeners, plus the process
//! lifecycle helpers around them.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_server::Server;
use tracing::info;

use crate::cache::Cache;
use crate::config::Config;
use crate::error::{Error, Result};
use crate::filter::Filter;
use crate::guardian::Guardian;
use crate::querylog::QueryLog;
use crate::server::Forwarder;
use crate::state::Store;
use crate::wg::{self, DnsResolver, WgConfig, WgPeer};
use crate::wg_bridge::SharedForwarder;
use crate::wg_registry::{PeerRegistry, WireguardInfo};
use crate::wg_store::SeedPeer;

/// Idle TCP connections are dropped after this long, per hickory's listener
/// contract. Without it a half-open client holds a task forever.
const TCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-connection write buffer for TCP answers.
const RESPONSE_BUFFER_SIZE: usize = 4096;

pub(crate) async fn register_listeners(
    server: &mut Server<SharedForwarder>,
    config: &Config,
) -> Result<()> {
    for addr in &config.listen {
        let (udp, tcp) = bind(*addr).await?;
        server.register_socket(udp);
        server.register_listener(tcp, TCP_REQUEST_TIMEOUT, RESPONSE_BUFFER_SIZE);
        info!(%addr, "listening for DNS");
    }

    if config.tls_listen.is_none() && config.doh_listen.is_none() {
        return Ok(());
    }
    let (Some(cert), Some(key)) = (config.tls_cert.as_deref(), config.tls_key.as_deref()) else {
        return Err(Error::Config(
            "tls listeners require tls_cert and tls_key".into(),
        ));
    };
    let resolver = crate::tls::load_resolver(cert, key)?;

    if let Some(addr) = config.tls_listen {
        let listener = bind_tcp(addr).await?;
        server.register_tls_listener(listener, TCP_REQUEST_TIMEOUT, Arc::clone(&resolver))?;
        info!(%addr, "listening for DNS-over-TLS");
    }

    if let Some(addr) = config.doh_listen {
        let listener = bind_tcp(addr).await?;
        server.register_https_listener(
            listener,
            TCP_REQUEST_TIMEOUT,
            resolver,
            None,
            config.doh_path.clone(),
        )?;
        info!(%addr, path = %config.doh_path, "listening for DNS-over-HTTPS");
    }
    Ok(())
}

pub(crate) async fn run_until_shutdown<F>(
    server: &mut Server<SharedForwarder>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    let token = server.shutdown_token().clone();
    let mut cancelled = false;
    tokio::select! {
        result = server.block_until_done() => result?,
        () = shutdown => {
            info!("shutting down");
            token.cancel();
            cancelled = true;
        }
    }
    if cancelled {
        server.block_until_done().await?;
    }
    Ok(())
}

pub(crate) fn log_cache_ready(cache: &Mutex<Cache>) {
    let cache = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    info!(
        capacity = cache.capacity(),
        entries = cache.len(),
        "response cache ready"
    );
}

/// Stops the background writers: query log first (drains), then cache stats.
pub(crate) fn finish(cache: &Mutex<Cache>, query_log: Option<Arc<QueryLog>>) {
    log_cache_stats(cache);
    if let Some(log) = query_log
        && let Ok(log) = Arc::try_unwrap(log)
    {
        info!(dropped = log.dropped(), "stopping query log");
        log.shutdown();
    }
}

pub(crate) fn start_query_log(config: &Config) -> Result<Option<Arc<QueryLog>>> {
    let Some(path) = &config.query_log else {
        return Ok(None);
    };
    let log = QueryLog::start(path, config.query_log_retention_days)
        .map_err(|err| Error::QueryLog(err.to_string()))?;
    info!(
        path = %path.display(),
        retention_days = config.query_log_retention_days,
        "query log enabled"
    );
    Ok(Some(Arc::new(log)))
}

fn log_cache_stats(cache: &Mutex<Cache>) {
    let cache = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let stats = cache.stats();
    info!(
        entries = cache.len(),
        hits = stats.hits,
        misses = stats.misses,
        inserts = stats.inserts,
        evictions = stats.evictions,
        expired = stats.expired,
        rejected = stats.rejected,
        "response cache stats"
    );
}

async fn bind(addr: SocketAddr) -> Result<(tokio::net::UdpSocket, tokio::net::TcpListener)> {
    bind_pair(addr)
        .await
        .map_err(|source| Error::Bind { addr, source })
}

async fn bind_tcp(addr: SocketAddr) -> Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|source| Error::Bind { addr, source })
}

async fn bind_pair(
    addr: SocketAddr,
) -> std::io::Result<(tokio::net::UdpSocket, tokio::net::TcpListener)> {
    let udp = tokio::net::UdpSocket::bind(addr).await?;
    // Bind TCP to the address the OS actually assigned, so `:0` yields one port
    // for both protocols instead of two unrelated ephemeral ports.
    let tcp = tokio::net::TcpListener::bind(udp.local_addr()?).await?;
    Ok((udp, tcp))
}

/// A running admin API task, stopped through its oneshot.
pub(crate) struct AdminApi {
    shutdown: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

/// Starts the REST API and UI server when `api_listen` is configured.
pub(crate) fn start_api(
    config: &Config,
    store: Arc<Store>,
    filter: Filter,
    cache: Arc<Mutex<Cache>>,
    guardian: Arc<Guardian>,
    wireguard: Option<Arc<PeerRegistry>>,
) -> Result<Option<AdminApi>> {
    let Some(addr) = config.api_listen else {
        return Ok(None);
    };

    // shortcut: probe the port, then hand the address to the API server. The
    // probe catches a port already in use at startup; a race in between is
    // logged by the spawned task instead of failing startup.
    let probe = std::net::TcpListener::bind(addr).map_err(|source| Error::Bind { addr, source })?;
    drop(probe);

    let users = store.user_count()?;
    let require_login = config.api_token.is_some() || users > 0;
    if !addr.ip().is_loopback() && !require_login {
        return Err(Error::Config(
            "a non-loopback api_listen needs api_token or a user account (ferrous users add)"
                .into(),
        ));
    }
    if !require_login {
        tracing::warn!(
            "admin API has no users or token and is only reachable on loopback; create one with `ferrous users add`"
        );
    }

    let backend: Arc<dyn ferrous_api::Backend> = Arc::new(crate::backend::ApiBackend::new(
        crate::backend::ApiBackendDeps {
            store,
            filter,
            cache,
            log_path: config.query_log.clone(),
            guardian,
            alert_categories: config.alert_categories.clone(),
            alert_webhook_configured: config.alert_webhook.is_some(),
            wireguard,
        },
    )?);
    let api_config = ferrous_api::ApiConfig {
        token: config.api_token.clone(),
        ui_dir: config.ui_dir.clone(),
        require_login,
    };
    let (shutdown, wait) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let result = ferrous_api::serve(backend, addr, api_config, async {
            let _ = wait.await;
        })
        .await;
        if let Err(err) = result {
            tracing::error!(error = %err, "admin API stopped");
        }
    });
    info!(%addr, ui = config.ui_dir.is_some(), "admin API listening");
    Ok(Some(AdminApi { shutdown, task }))
}

pub(crate) async fn stop_api(api: Option<AdminApi>) {
    let Some(api) = api else {
        return;
    };
    let _ = api.shutdown.send(());
    if let Err(err) = api.task.await {
        tracing::error!(error = %err, "admin API task failed");
    }
}

/// A running WireGuard endpoint, stopped through its oneshot.
pub(crate) struct WireguardTask {
    registry: Arc<PeerRegistry>,
    shutdown: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl WireguardTask {
    pub(crate) fn registry(&self) -> Arc<PeerRegistry> {
        Arc::clone(&self.registry)
    }
}

/// Starts the embedded WireGuard DNS endpoint when configured (Phase 5).
pub(crate) fn start_wireguard(
    config: &Config,
    store: &Arc<Store>,
    forwarder: Arc<Forwarder>,
) -> Result<Option<WireguardTask>> {
    let Some(wg) = &config.wireguard else {
        return Ok(None);
    };

    // Config peers only seed an empty table; afterwards the UI/API owns them.
    let seeds: Vec<SeedPeer> = wg
        .peers
        .iter()
        .map(|peer| SeedPeer {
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
        info!(seeded, "seeded wireguard peers from config");
    }

    let private_key = wg::parse_key(&wg.private_key).map_err(Error::Config)?;
    let info = WireguardInfo {
        listen: wg.listen,
        dns_ip: wg.dns_ip,
        server_public_key: wg::encode_key(wg::public_key(private_key)),
    };
    let initial: Vec<WgPeer> = store
        .wireguard_peers()?
        .into_iter()
        .filter(|peer| peer.enabled)
        .filter_map(|peer| {
            Some(WgPeer {
                public_key: wg::parse_key(&peer.public_key).ok()?,
                tunnel_ip: peer.tunnel_ip,
                keepalive_secs: peer.keepalive_secs,
            })
        })
        .collect();
    let (registry, peers_rx) = PeerRegistry::new(Arc::clone(store), info, initial);

    // shortcut: probe the UDP port, then let the task rebind it. Catches an
    // occupied port at startup; the tiny race is logged by the task.
    std::net::UdpSocket::bind(wg.listen).map_err(|source| Error::Bind {
        addr: wg.listen,
        source,
    })?;

    let wg_config = WgConfig {
        listen: wg.listen,
        dns_ip: wg.dns_ip,
        private_key,
    };
    let handler: Arc<dyn DnsResolver> = forwarder;
    let (shutdown, wait) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let result = wg::serve(handler, wg_config, peers_rx, async {
            let _ = wait.await;
        })
        .await;
        if let Err(err) = result {
            tracing::error!(error = %err, "wireguard endpoint stopped");
        }
    });

    info!(
        listen = %wg.listen,
        dns_ip = %wg.dns_ip,
        peers = store.wireguard_peers()?.len(),
        "wireguard DNS endpoint listening"
    );
    Ok(Some(WireguardTask {
        registry,
        shutdown,
        task,
    }))
}

pub(crate) async fn stop_wireguard(task: Option<WireguardTask>) {
    let Some(task) = task else {
        return;
    };
    let _ = task.shutdown.send(());
    if let Err(err) = task.task.await {
        tracing::error!(error = %err, "wireguard task failed");
    }
}
