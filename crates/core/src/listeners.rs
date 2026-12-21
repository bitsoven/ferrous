//! Binding, registering and stopping the DNS listeners, plus the process
//! lifecycle helpers around them.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_server::Server;
use tracing::info;

use crate::cache::Cache;
use crate::config::Config;
use crate::dhcp::DhcpManager;
use crate::dns_settings::SharedDns;
use crate::error::{Error, Result};
use crate::filter::Filter;
use crate::guardian::Guardian;
use crate::querylog::QueryLog;
use crate::state::Store;
use crate::wg_bridge::SharedForwarder;
use crate::wg_manager::WireguardManager;

/// Idle TCP connections are dropped after this long, per hickory's listener
/// contract. Without it a half-open client holds a task forever.
pub(crate) const TCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-connection write buffer for TCP answers.
pub(crate) const RESPONSE_BUFFER_SIZE: usize = 4096;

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

pub(crate) fn start_query_log(
    config: &Config,
    retention: Arc<AtomicU32>,
) -> Result<Option<Arc<QueryLog>>> {
    let Some(path) = &config.query_log else {
        return Ok(None);
    };
    let log = QueryLog::start_shared(path, Arc::clone(&retention))
        .map_err(|err| Error::QueryLog(err.to_string()))?;
    info!(
        path = %path.display(),
        retention_days = retention.load(std::sync::atomic::Ordering::Relaxed),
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

pub(crate) async fn bind_tcp(addr: SocketAddr) -> Result<tokio::net::TcpListener> {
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
    devices_task: tokio::task::JoinHandle<()>,
}

/// Shared runtime handles the admin API needs.
pub(crate) struct ApiDeps {
    pub store: Arc<Store>,
    pub filter: Filter,
    pub cache: Arc<Mutex<Cache>>,
    pub guardian: Arc<Guardian>,
    pub wireguard: Arc<WireguardManager>,
    pub dhcp: Arc<DhcpManager>,
    pub dns: SharedDns,
    pub querylog_retention: Arc<AtomicU32>,
    pub log_totals: Option<Arc<crate::querylog::LogTotals>>,
    pub encryption: Arc<crate::encryption::EncryptionManager>,
    pub hostname_resolver: Arc<dyn crate::devices::HostnameResolver>,
}

/// Starts the REST API and UI server when `api_listen` is configured.
pub(crate) fn start_api(config: &Config, deps: ApiDeps) -> Result<Option<AdminApi>> {
    let ApiDeps {
        store,
        filter,
        cache,
        guardian,
        wireguard,
        dhcp,
        dns,
        querylog_retention,
        log_totals,
        encryption,
        hostname_resolver,
    } = deps;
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

    let devices = crate::devices::Devices::with_resolver(
        Arc::clone(&store),
        config.dhcp_lease_files.clone(),
        config.query_log.clone(),
        Some(hostname_resolver),
    );
    let devices_task = devices.start_collector();
    let backend: Arc<dyn ferrous_api::Backend> = Arc::new(crate::backend::ApiBackend::new(
        crate::backend::ApiBackendDeps {
            store,
            filter,
            cache,
            log_path: config.query_log.clone(),
            log_totals,
            guardian,
            alert_categories: config.alert_categories.clone(),
            alert_webhook_configured: config.alert_webhook.is_some(),
            wireguard,
            dhcp,
            devices,
            dns,
            querylog_retention,
            encryption,
        },
    )?);
    let api_config = ferrous_api::ApiConfig {
        token: config.api_token.clone(),
        require_login,
        cookie_secure: config.api_cookie_secure,
        ui_dir: config.ui_dir.clone(),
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
    Ok(Some(AdminApi {
        shutdown,
        task,
        devices_task,
    }))
}

pub(crate) async fn stop_api(api: Option<AdminApi>) {
    let Some(api) = api else {
        return;
    };
    api.devices_task.abort();
    let _ = api.shutdown.send(());
    if let Err(err) = api.task.await {
        tracing::error!(error = %err, "admin API task failed");
    }
}
