//! Owns the running WireGuard endpoint: start, stop and rebind it when the UI
//! changes listen address, DNS IP, server key or the enabled flag.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, oneshot};

use crate::error::Result;
use crate::state::Store;
use crate::wg::{self, DnsResolver, WgConfig};
use crate::wg_registry::{PeerRegistry, WireguardInfo, enabled_peers};
use crate::wg_settings::{self, WireguardSettings};

struct Running {
    registry: Arc<PeerRegistry>,
    shutdown: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

pub(crate) struct WireguardManager {
    store: Arc<Store>,
    handler: Arc<dyn DnsResolver>,
    running: Mutex<Option<Running>>,
}

impl WireguardManager {
    pub(crate) fn new(store: Arc<Store>, handler: Arc<dyn DnsResolver>) -> Arc<Self> {
        Arc::new(Self {
            store,
            handler,
            running: Mutex::new(None),
        })
    }

    pub(crate) fn settings(&self) -> Result<WireguardSettings> {
        wg_settings::load(&self.store)
    }

    pub(crate) async fn registry(&self) -> Option<Arc<PeerRegistry>> {
        self.running
            .lock()
            .await
            .as_ref()
            .map(|running| Arc::clone(&running.registry))
    }

    pub(crate) async fn reload(&self) -> std::result::Result<(), String> {
        let settings = wg_settings::load(&self.store).map_err(|err| err.to_string())?;
        self.apply(&settings).await
    }

    /// Stops the current endpoint (if any) and starts it from `settings`.
    pub(crate) async fn apply(
        &self,
        settings: &WireguardSettings,
    ) -> std::result::Result<(), String> {
        let mut running = self.running.lock().await;
        if let Some(current) = running.take() {
            let _ = current.shutdown.send(());
            let _ = tokio::time::timeout(Duration::from_secs(2), current.task).await;
        }

        if !settings.enabled || !settings.configured() {
            return Ok(());
        }
        let listen = settings.listen.expect("configured");
        let dns_ip = settings.dns_ip.expect("configured");
        let private_key = settings.private_key.expect("configured");

        // Fail before touching any state if the port cannot be bound.
        std::net::UdpSocket::bind(listen).map_err(|err| format!("cannot bind {listen}: {err}"))?;

        let peers = enabled_peers(&self.store).map_err(|err| err.to_string())?;
        let info = WireguardInfo {
            dns_ip,
            server_public_key: wg::encode_key(wg::public_key(private_key)),
        };
        let (registry, peers_rx) = PeerRegistry::new(Arc::clone(&self.store), info, peers);

        let (shutdown, wait) = oneshot::channel();
        let handler = Arc::clone(&self.handler);
        let config = WgConfig {
            listen,
            dns_ip,
            private_key,
        };
        let task = tokio::spawn(async move {
            let result = wg::serve(handler, config, peers_rx, async {
                let _ = wait.await;
            })
            .await;
            if let Err(err) = result {
                tracing::error!(error = %err, "wireguard endpoint stopped");
            }
        });

        tracing::info!(
            %listen,
            %dns_ip,
            peers = registry.peer_count(),
            "wireguard endpoint running"
        );
        *running = Some(Running {
            registry,
            shutdown,
            task,
        });
        Ok(())
    }

    pub(crate) async fn stop(&self) {
        let mut running = self.running.lock().await;
        if let Some(current) = running.take() {
            let _ = current.shutdown.send(());
            let _ = tokio::time::timeout(Duration::from_secs(2), current.task).await;
        }
    }
}
