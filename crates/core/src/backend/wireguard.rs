//! WireGuard endpoint settings and peer management API methods.
//!
//! The UI owns listen address, DNS IP and the server key (generated here, never
//! returned); peers are stored with public keys only and private keys are shown
//! exactly once when a peer is created.

use std::net::{Ipv4Addr, SocketAddr};

use ferrous_api::{
    ApiError, NewWireguardPeer, WireguardPeerCreated, WireguardPeerPatch, WireguardPeerView,
    WireguardSettingsUpdate, WireguardView,
};

use super::{ApiBackend, api};
use crate::wg;
use crate::wg_settings;
use crate::wg_store::StoredPeer;

impl ApiBackend {
    pub(super) async fn wireguard_api(&self) -> Result<WireguardView, ApiError> {
        let settings = self.wireguard.settings().map_err(api)?;
        let running = self.wireguard.registry().await.is_some();
        Ok(WireguardView {
            configured: settings.configured(),
            enabled: settings.enabled && running,
            listen: settings.listen.map(|addr| addr.to_string()),
            dns_ip: settings.dns_ip.map(|ip| ip.to_string()),
            server_public_key: settings.server_public_key(),
            peers: self.peer_views()?,
        })
    }

    pub(super) async fn update_wireguard_settings_api(
        &self,
        update: WireguardSettingsUpdate,
    ) -> Result<WireguardView, ApiError> {
        let previous = self.wireguard.settings().map_err(api)?;
        let mut next = previous.clone();

        if let Some(listen) = &update.listen {
            next.listen = Some(listen.trim().parse::<SocketAddr>().map_err(|_| {
                ApiError::Invalid(format!(
                    "invalid listen address `{listen}` (expected ADDR:PORT)"
                ))
            })?);
        }
        if let Some(dns) = &update.dns_ip {
            next.dns_ip = Some(
                dns.trim()
                    .parse::<Ipv4Addr>()
                    .map_err(|_| ApiError::Invalid(format!("invalid dnsIp `{dns}`")))?,
            );
        }
        next.enabled = update.enabled;
        if update.rotate_server_key.unwrap_or(false) || next.private_key.is_none() {
            let (private, _) = wg::generate_keypair().map_err(ApiError::Unavailable)?;
            next.private_key = Some(private);
        }
        if next.enabled && !next.configured() {
            return Err(ApiError::Invalid(
                "a listen address and dnsIp are required to enable WireGuard".into(),
            ));
        }
        if let Some(dns) = next.dns_ip
            && self
                .store
                .wireguard_peers()
                .map_err(api)?
                .iter()
                .any(|peer| peer.tunnel_ip == dns)
        {
            return Err(ApiError::Invalid(format!(
                "dnsIp {dns} collides with an existing peer tunnel IP"
            )));
        }

        wg_settings::save(&self.store, &next).map_err(api)?;
        if let Err(err) = self.wireguard.apply(&next).await {
            // Do not leave the UI claiming a configuration the endpoint could
            // not bind; restore and restart the previous settings.
            let _ = wg_settings::save(&self.store, &previous);
            let _ = self.wireguard.apply(&previous).await;
            return Err(ApiError::Invalid(format!(
                "cannot apply WireGuard settings: {err}"
            )));
        }
        self.wireguard_api().await
    }

    pub(super) async fn add_wireguard_peer_api(
        &self,
        new: NewWireguardPeer,
    ) -> Result<WireguardPeerCreated, ApiError> {
        let registry = self.require_registry().await?;
        let info = registry.info();
        let tunnel_ip: Ipv4Addr = new
            .tunnel_ip
            .trim()
            .parse()
            .map_err(|_| ApiError::Invalid(format!("invalid tunnel IP `{}`", new.tunnel_ip)))?;
        if tunnel_ip == info.dns_ip {
            return Err(ApiError::Invalid(format!(
                "tunnel IP {tunnel_ip} collides with dnsIp"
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
        let registry = self.require_registry().await?;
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
        let registry = self.require_registry().await?;
        self.store.delete_wireguard_peer(id).map_err(api)?;
        registry.reload().map_err(api)
    }

    async fn require_registry(
        &self,
    ) -> Result<std::sync::Arc<crate::wg_registry::PeerRegistry>, ApiError> {
        self.wireguard.registry().await.ok_or_else(|| {
            ApiError::Invalid("WireGuard is not enabled: configure it in the WireGuard tab".into())
        })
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
