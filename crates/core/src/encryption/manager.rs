//! Owns the running DoT/DoH listeners: start, stop, rebind and roll back to
//! the previous listeners when a new configuration cannot be applied.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ferrous_api::{EncryptionRunningView, normalize_doh_path};
use hickory_server::Server;
use rustls::server::ResolvesServerCert;
use tokio::sync::{Mutex, oneshot};
use tracing::{info, warn};

use crate::error::{Error, Result};
use crate::listeners::{TCP_REQUEST_TIMEOUT, bind_tcp};
use crate::tls;
use crate::wg_bridge::SharedForwarder;

use super::EncryptionSettings;

#[derive(Clone)]
struct ListenerConfig {
    tls_listen: Option<SocketAddr>,
    doh_listen: Option<SocketAddr>,
    doh_path: String,
}

impl ListenerConfig {
    fn from_settings(settings: &EncryptionSettings) -> Result<Self> {
        let path = normalize_doh_path(&settings.doh_path).map_err(Error::Config)?;
        let tls_listen = parse_listen("tlsListen", settings.tls_listen.as_deref())?;
        let doh_listen = parse_listen("dohListen", settings.doh_listen.as_deref())?;
        if tls_listen.is_some() && tls_listen == doh_listen {
            return Err(Error::Config(
                "tlsListen and dohListen must use different addresses".into(),
            ));
        }
        Ok(Self {
            tls_listen,
            doh_listen,
            doh_path: path,
        })
    }

    fn enabled(&self) -> bool {
        self.tls_listen.is_some() || self.doh_listen.is_some()
    }
}

fn parse_listen(field: &str, raw: Option<&str>) -> Result<Option<SocketAddr>> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let addr: SocketAddr = raw
        .parse()
        .map_err(|_| Error::Config(format!("invalid {field} `{raw}`: expected ADDR:PORT")))?;
    if addr.port() == 0 {
        return Err(Error::Config(format!(
            "invalid {field} `{raw}`: port must not be 0"
        )));
    }
    Ok(Some(addr))
}

struct Active {
    config: ListenerConfig,
    resolver: Arc<dyn ResolvesServerCert>,
    shutdown: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    dot: bool,
    doh: bool,
}

struct Stopped {
    config: ListenerConfig,
    resolver: Arc<dyn ResolvesServerCert>,
}

pub(crate) struct EncryptionManager {
    handler: SharedForwarder,
    active: Mutex<Option<Active>>,
}

impl EncryptionManager {
    pub(crate) fn new(handler: SharedForwarder) -> Arc<Self> {
        Arc::new(Self {
            handler,
            active: Mutex::new(None),
        })
    }

    /// Applies listener settings live, loading the certificate from the paths
    /// in `settings`. On any failure the previous listeners are restored.
    pub(crate) async fn apply(&self, settings: &EncryptionSettings) -> Result<()> {
        let config = ListenerConfig::from_settings(settings)?;
        let resolver = if config.enabled() {
            Some(load_certificate(settings)?)
        } else {
            None
        };
        let mut active = self.active.lock().await;
        let previous = active.take();
        let stopped = match previous {
            Some(old) => Some(stop_active(old).await),
            None => None,
        };
        match self.start(&config, resolver).await {
            Ok(started) => {
                *active = started;
                Ok(())
            }
            Err(err) => {
                if let Some(old) = stopped {
                    self.restore(old, &mut active).await;
                }
                Err(err)
            }
        }
    }

    async fn restore(&self, old: Stopped, active: &mut Option<Active>) {
        match self.start(&old.config, Some(old.resolver)).await {
            Ok(restored) => *active = restored,
            Err(err) => {
                *active = None;
                warn!(error = %err, "could not restore previous TLS listeners");
            }
        }
    }

    async fn start(
        &self,
        config: &ListenerConfig,
        resolver: Option<Arc<dyn ResolvesServerCert>>,
    ) -> Result<Option<Active>> {
        if !config.enabled() {
            return Ok(None);
        }
        let Some(resolver) = resolver else {
            return Err(Error::Config(
                "enabling a TLS listener requires a certificate".into(),
            ));
        };
        // Bind every socket before registering any listener so a failed bind
        // drops the already-bound socket instead of leaving a task behind.
        let dot = match config.tls_listen {
            Some(addr) => Some((addr, bind_tcp(addr).await?)),
            None => None,
        };
        let doh = match config.doh_listen {
            Some(addr) => Some((addr, bind_tcp(addr).await?)),
            None => None,
        };
        let mut server = Server::new(self.handler.clone());
        if let Some((addr, listener)) = dot {
            server.register_tls_listener(listener, TCP_REQUEST_TIMEOUT, Arc::clone(&resolver))?;
            info!(%addr, "listening for DNS-over-TLS");
        }
        if let Some((addr, listener)) = doh {
            server.register_https_listener(
                listener,
                TCP_REQUEST_TIMEOUT,
                resolver.clone(),
                None,
                config.doh_path.clone(),
            )?;
            info!(%addr, path = %config.doh_path, "listening for DNS-over-HTTPS");
        }
        let (shutdown, wait) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut server = server;
            tokio::select! {
                result = server.block_until_done() => {
                    if let Err(err) = result {
                        warn!(error = %err, "TLS DNS listener stopped unexpectedly");
                    }
                }
                _ = wait => {
                    server.shutdown_token().cancel();
                    if let Err(err) = server.block_until_done().await {
                        warn!(error = %err, "TLS DNS shutdown failed");
                    }
                }
            }
        });
        Ok(Some(Active {
            config: config.clone(),
            resolver,
            shutdown,
            task,
            dot: config.tls_listen.is_some(),
            doh: config.doh_listen.is_some(),
        }))
    }

    pub(crate) async fn running(&self) -> EncryptionRunningView {
        let active = self.active.lock().await;
        match active.as_ref() {
            Some(active) if !active.task.is_finished() => EncryptionRunningView {
                dot: active.dot,
                doh: active.doh,
            },
            _ => EncryptionRunningView::default(),
        }
    }

    pub(crate) async fn stop(&self) {
        let current = self.active.lock().await.take();
        if let Some(current) = current {
            let _ = stop_active(current).await;
        }
    }
}

fn load_certificate(settings: &EncryptionSettings) -> Result<Arc<dyn ResolvesServerCert>> {
    let (Some(cert), Some(key)) = (settings.cert_path.as_deref(), settings.key_path.as_deref())
    else {
        return Err(Error::Config(
            "enabling a TLS listener requires a certificate".into(),
        ));
    };
    tls::load_resolver(Path::new(cert), Path::new(key))
}

async fn stop_active(active: Active) -> Stopped {
    let Active {
        config,
        resolver,
        shutdown,
        mut task,
        ..
    } = active;
    let _ = shutdown.send(());
    if tokio::time::timeout(Duration::from_secs(2), &mut task)
        .await
        .is_err()
    {
        task.abort();
    }
    Stopped { config, resolver }
}
