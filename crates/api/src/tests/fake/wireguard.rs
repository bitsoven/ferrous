use crate::{
    ApiError, NewWireguardPeer, WireguardPeerCreated, WireguardPeerPatch, WireguardPeerView,
    WireguardView,
};

use super::{FakeBackend, alloc_id};

pub(super) fn seed() -> WireguardView {
    WireguardView {
        enabled: true,
        listen: Some("0.0.0.0:51820".into()),
        dns_ip: Some("10.64.0.1".into()),
        server_public_key: Some("server-pk".into()),
        peers: vec![seed_peer()],
    }
}

fn seed_peer() -> WireguardPeerView {
    WireguardPeerView {
        id: 1,
        name: "phone".into(),
        tunnel_ip: "10.64.0.2".into(),
        public_key: "pk-1".into(),
        enabled: true,
        keepalive_secs: Some(25),
        created_unix: 1_700_000_000,
        client_configured: false,
    }
}

pub(super) fn get(backend: &FakeBackend) -> Result<WireguardView, ApiError> {
    Ok(backend.lock().wireguard.clone())
}

pub(super) fn add_peer(
    backend: &FakeBackend,
    new: NewWireguardPeer,
) -> Result<WireguardPeerCreated, ApiError> {
    let mut state = backend.lock();
    let id = alloc_id(&mut state);
    let peer = WireguardPeerView {
        id,
        name: new.name.unwrap_or_else(|| format!("peer-{id}")),
        tunnel_ip: new.tunnel_ip,
        public_key: format!("pk-{id}"),
        enabled: true,
        keepalive_secs: new.keepalive_secs,
        created_unix: 1_700_000_000,
        client_configured: false,
    };
    let private_key = format!("priv-{id}");
    let client_config = new.endpoint.map(|endpoint| {
        format!("[Interface]\nPrivateKey = {private_key}\nEndpoint = {endpoint}\n")
    });
    state.wireguard.peers.push(peer.clone());
    Ok(WireguardPeerCreated {
        peer,
        private_key,
        client_config,
    })
}

pub(super) fn patch_peer(
    backend: &FakeBackend,
    id: i64,
    patch: WireguardPeerPatch,
) -> Result<WireguardPeerView, ApiError> {
    let mut state = backend.lock();
    let peer = state
        .wireguard
        .peers
        .iter_mut()
        .find(|peer| peer.id == id)
        .ok_or(ApiError::NotFound)?;
    if let Some(name) = patch.name {
        peer.name = name;
    }
    if let Some(enabled) = patch.enabled {
        peer.enabled = enabled;
    }
    if let Some(keepalive) = patch.keepalive_secs {
        peer.keepalive_secs = Some(keepalive);
    }
    Ok(peer.clone())
}

pub(super) fn delete_peer(backend: &FakeBackend, id: i64) -> Result<(), ApiError> {
    let mut state = backend.lock();
    let before = state.wireguard.peers.len();
    state.wireguard.peers.retain(|peer| peer.id != id);
    if state.wireguard.peers.len() == before {
        Err(ApiError::NotFound)
    } else {
        Ok(())
    }
}
