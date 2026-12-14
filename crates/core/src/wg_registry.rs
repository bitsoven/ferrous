//! Live registry of WireGuard peers: the store is authoritative, and changes are
//! pushed to the running endpoint through a watch channel (sessions rebuild, so
//! phones re-handshake within a second or two).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::sync::watch;

use crate::error::Result;
use crate::state::Store;
use crate::wg::{self, WgPeer};

#[derive(Debug, Clone)]
pub(crate) struct WireguardInfo {
    pub listen: SocketAddr,
    pub dns_ip: Ipv4Addr,
    pub server_public_key: String,
}

pub(crate) struct PeerRegistry {
    store: Arc<Store>,
    info: WireguardInfo,
    tx: watch::Sender<Vec<WgPeer>>,
}

impl PeerRegistry {
    pub(crate) fn new(
        store: Arc<Store>,
        info: WireguardInfo,
        initial: Vec<WgPeer>,
    ) -> (Arc<Self>, watch::Receiver<Vec<WgPeer>>) {
        let (tx, rx) = watch::channel(initial);
        (Arc::new(Self { store, info, tx }), rx)
    }

    pub(crate) fn info(&self) -> &WireguardInfo {
        &self.info
    }

    /// Loads enabled peers from the store and publishes them to the endpoint.
    pub(crate) fn reload(&self) -> Result<()> {
        let peers = self
            .store
            .wireguard_peers()?
            .into_iter()
            .filter(|peer| peer.enabled)
            .filter_map(|peer| {
                let public_key = wg::parse_key(&peer.public_key).ok()?;
                Some(WgPeer {
                    public_key,
                    tunnel_ip: peer.tunnel_ip,
                    keepalive_secs: peer.keepalive_secs,
                })
            })
            .collect();
        self.tx.send_replace(peers);
        Ok(())
    }
}
