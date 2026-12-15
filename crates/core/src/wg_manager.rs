//! Owns the running WireGuard endpoint: start, stop and rebind it when the UI
//! changes listen address, DNS IP, server key or the enabled flag.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, oneshot};

use crate::error::Result;
use crate::state::Store;
use crate::wg::{self, DnsResolver, WgConfig};
use crate::wg_registry::{PeerRegistry, WireguardInfo, enabled_peers};
use crate::wg_settings::{self, WireguardSettings};

struct Running {
    id: u64,
    registry: Arc<PeerRegistry>,
    shutdown: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

pub(crate) struct WireguardManager {
    store: Arc<Store>,
    handler: Arc<dyn DnsResolver>,
    running: Arc<Mutex<Option<Running>>>,
    next_id: AtomicU64,
}

impl WireguardManager {
    pub(crate) fn new(store: Arc<Store>, handler: Arc<dyn DnsResolver>) -> Arc<Self> {
        Arc::new(Self {
            store,
            handler,
            running: Arc::new(Mutex::new(None)),
            next_id: AtomicU64::new(1),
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

        // Bind once here (std -> tokio) so the endpoint owns a ready socket.
        let std_socket = std::net::UdpSocket::bind(listen)
            .map_err(|err| format!("cannot bind {listen}: {err}"))?;
        std_socket
            .set_nonblocking(true)
            .map_err(|err| format!("cannot configure {listen}: {err}"))?;
        let socket = tokio::net::UdpSocket::from_std(std_socket)
            .map_err(|err| format!("cannot start {listen}: {err}"))?;

        let peers = enabled_peers(&self.store).map_err(|err| err.to_string())?;
        let info = WireguardInfo {
            dns_ip,
            server_public_key: wg::encode_key(wg::public_key(private_key)),
        };
        let (registry, peers_rx) = PeerRegistry::new(Arc::clone(&self.store), info, peers);

        let (shutdown, wait) = oneshot::channel();
        let handler = Arc::clone(&self.handler);
        let config = WgConfig {
            dns_ip,
            private_key,
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let running_state = Arc::clone(&self.running);
        let task = tokio::spawn(async move {
            let result = wg::serve(socket, handler, config, peers_rx, async {
                let _ = wait.await;
            })
            .await;
            if let Err(err) = result {
                tracing::error!(error = %err, "wireguard endpoint stopped");
                let mut state = running_state.lock().await;
                if state.as_ref().is_some_and(|running| running.id == id) {
                    *state = None;
                }
            }
        });

        tracing::info!(
            %listen,
            %dns_ip,
            peers = registry.peer_count(),
            "wireguard endpoint running"
        );
        *running = Some(Running {
            id,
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
