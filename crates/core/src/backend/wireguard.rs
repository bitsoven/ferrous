//! WireGuard peer management API methods: list, create (key generation), patch,
//! delete. Private keys are returned once and never stored server-side.

use std::net::Ipv4Addr;

use ferrous_api::{
    ApiError, NewWireguardPeer, WireguardPeerCreated, WireguardPeerPatch, WireguardPeerView,
    WireguardView,
};

use super::{ApiBackend, api};
use crate::wg;
use crate::wg_store::StoredPeer;

impl ApiBackend {
    pub(super) async fn wireguard_api(&self) -> Result<WireguardView, ApiError> {
        let Some(registry) = &self.wireguard else {
            return Ok(WireguardView {
                enabled: false,
                listen: None,
                dns_ip: None,
                server_public_key: None,
                peers: self.peer_views()?,
            });
        };
        let info = registry.info();
        Ok(WireguardView {
            enabled: true,
            listen: Some(info.listen.to_string()),
            dns_ip: Some(info.dns_ip.to_string()),
            server_public_key: Some(info.server_public_key.clone()),
            peers: self.peer_views()?,
        })
    }

    pub(super) async fn add_wireguard_peer_api(
        &self,
        new: NewWireguardPeer,
    ) -> Result<WireguardPeerCreated, ApiError> {
        let Some(registry) = &self.wireguard else {
            return Err(ApiError::Invalid(
                "WireGuard is not configured: add a [wireguard] section and restart".into(),
            ));
        };
        let info = registry.info();
        let tunnel_ip: Ipv4Addr = new
            .tunnel_ip
            .trim()
            .parse()
            .map_err(|_| ApiError::Invalid(format!("invalid tunnel IP `{}`", new.tunnel_ip)))?;
        if tunnel_ip == info.dns_ip {
            return Err(ApiError::Invalid(format!(
                "tunnel IP {tunnel_ip} collides with dns_ip"
            )));
        }
        let endpoint = new.endpoint.as_deref().map(str::trim).filter(|value| {
            !value.is_empty() && value.contains(':') && !value.chars().any(char::is_whitespace)
        });
        if new
            .endpoint
            .as_deref()
            .is_some_and(|raw| !raw.trim().is_empty())
            && endpoint.is_none()
        {
            return Err(ApiError::Invalid(
                "endpoint must look like host:port (e.g. vpn.example.com:51820)".into(),
            ));
        }

        let (private_key, public_key) = wg::generate_keypair().map_err(ApiError::Unavailable)?;
        let name = new
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map_or_else(|| format!("peer {tunnel_ip}"), str::to_owned);

        let peer = self
            .store
            .insert_wireguard_peer(
                &name,
                tunnel_ip,
                &wg::encode_key(public_key),
                new.keepalive_secs,
            )
            .map_err(api)?;
        registry.reload().map_err(api)?;

        let client_config = endpoint.map(|endpoint| {
            format!(
                "[Interface]\nPrivateKey = {}\nAddress = {tunnel_ip}/32\nDNS = {}\n\n[Peer]\nPublicKey = {}\nEndpoint = {endpoint}\nAllowedIPs = {}/32\nPersistentKeepalive = {}\n",
                wg::encode_key(private_key),
                info.dns_ip,
                info.server_public_key,
                info.dns_ip,
                new.keepalive_secs.unwrap_or(25)
            )
        });

        Ok(WireguardPeerCreated {
            peer: peer_view(&self.store, &peer)?,
            private_key: wg::encode_key(private_key),
            client_config,
        })
    }

    pub(super) async fn patch_wireguard_peer_api(
        &self,
        id: i64,
        patch: WireguardPeerPatch,
    ) -> Result<WireguardPeerView, ApiError> {
        let Some(registry) = &self.wireguard else {
            return Err(ApiError::Invalid(
                "WireGuard is not configured: add a [wireguard] section and restart".into(),
            ));
        };
        let existing = self
            .store
            .wireguard_peer(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;

        if let Some(name) = &patch.name {
            self.store.set_wireguard_peer_name(id, name).map_err(api)?;
        }
        if let Some(enabled) = patch.enabled
            && enabled != existing.enabled
        {
            self.store
                .set_wireguard_peer_enabled(id, enabled)
                .map_err(api)?;
        }
        if let Some(keepalive) = patch.keepalive_secs
            && Some(keepalive) != existing.keepalive_secs
        {
            self.store
                .set_wireguard_peer_keepalive(id, Some(keepalive))
                .map_err(api)?;
        }
        registry.reload().map_err(api)?;

        let updated = self
            .store
            .wireguard_peer(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;
        peer_view(&self.store, &updated)
    }

    pub(super) async fn delete_wireguard_peer_api(&self, id: i64) -> Result<(), ApiError> {
        let Some(registry) = &self.wireguard else {
            return Err(ApiError::Invalid(
                "WireGuard is not configured: add a [wireguard] section and restart".into(),
            ));
        };
        self.store.delete_wireguard_peer(id).map_err(api)?;
        registry.reload().map_err(api)
    }

    fn peer_views(&self) -> Result<Vec<WireguardPeerView>, ApiError> {
        self.store
            .wireguard_peers()
            .map_err(api)?
            .iter()
            .map(|peer| peer_view(&self.store, peer))
            .collect()
    }
}

fn peer_view(
    store: &crate::state::Store,
    peer: &StoredPeer,
) -> Result<WireguardPeerView, ApiError> {
    let client_configured = store
        .client_by_ip(std::net::IpAddr::V4(peer.tunnel_ip))
        .map_err(api)?
        .is_some();
    Ok(WireguardPeerView {
        id: peer.id,
        name: peer.name.clone(),
        tunnel_ip: peer.tunnel_ip.to_string(),
        public_key: peer.public_key.clone(),
        enabled: peer.enabled,
        keepalive_secs: peer.keepalive_secs,
        created_unix: peer.created_unix,
        client_configured,
    })
}
