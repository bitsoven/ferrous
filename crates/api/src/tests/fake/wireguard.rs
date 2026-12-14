use crate::{
    ApiError, NewWireguardPeer, WireguardPeerCreated, WireguardPeerPatch, WireguardPeerView,
    WireguardSettingsUpdate, WireguardView,
};

use super::{FakeBackend, alloc_id};

pub(super) fn seed() -> WireguardView {
    WireguardView {
        configured: true,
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

pub(super) fn update_settings(
    backend: &FakeBackend,
    update: WireguardSettingsUpdate,
) -> Result<WireguardView, ApiError> {
    let mut state = backend.lock();
    state.last_wireguard_update = Some(update.clone());
    if let Some(error) = state.wireguard_settings_error.clone() {
        return Err(error);
    }
    let listen = update.listen.or_else(|| state.wireguard.listen.clone());
    let dns_ip = update.dns_ip.or_else(|| state.wireguard.dns_ip.clone());
    if update.enabled && (listen.is_none() || dns_ip.is_none()) {
        return Err(ApiError::Invalid(
            "listen and dnsIp are required to enable wireguard".into(),
        ));
    }
    if let Some(listen) = &listen {
        listen
            .parse::<std::net::SocketAddr>()
            .map_err(|_| ApiError::Invalid(format!("invalid listen address: {listen}")))?;
    }
    if let Some(dns_ip) = &dns_ip {
        dns_ip
            .parse::<std::net::IpAddr>()
            .map_err(|_| ApiError::Invalid(format!("invalid dns ip: {dns_ip}")))?;
    }
    let rotate = update.rotate_server_key.unwrap_or(false);
    state.wireguard.listen = listen;
    state.wireguard.dns_ip = dns_ip;
    if rotate {
        state.wireguard.server_public_key = Some("server-pk-rotated".into());
    }
    state.wireguard.configured = state.wireguard.server_public_key.is_some()
        && state.wireguard.listen.is_some()
        && state.wireguard.dns_ip.is_some();
    state.wireguard.enabled = update.enabled && state.wireguard.configured;
    Ok(state.wireguard.clone())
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
