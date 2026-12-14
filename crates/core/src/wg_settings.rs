//! Persisted WireGuard endpoint settings: listen address, virtual DNS IP and the
//! server key pair. The UI owns these; `[wireguard]` in the config file only
//! seeds an empty state database for compatibility.

use std::net::{Ipv4Addr, SocketAddr};

use crate::config::WireguardConfig;
use crate::error::{Error, Result};
use crate::state::Store;
use crate::wg;

const ENABLED: &str = "wireguard_enabled";
const LISTEN: &str = "wireguard_listen";
const DNS_IP: &str = "wireguard_dns_ip";
const PRIVATE_KEY: &str = "wireguard_private_key";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireguardSettings {
    pub enabled: bool,
    pub listen: Option<SocketAddr>,
    pub dns_ip: Option<Ipv4Addr>,
    pub private_key: Option<[u8; 32]>,
}

impl WireguardSettings {
    /// Everything needed to run the endpoint is present.
    pub fn configured(&self) -> bool {
        self.listen.is_some() && self.dns_ip.is_some() && self.private_key.is_some()
    }

    pub fn server_public_key(&self) -> Option<String> {
        self.private_key
            .map(|key| wg::encode_key(wg::public_key(key)))
    }
}

pub(crate) fn load(store: &Store) -> Result<WireguardSettings> {
    Ok(WireguardSettings {
        enabled: store.setting(ENABLED)?.as_deref() == Some("1"),
        listen: parse_setting(store.setting(LISTEN)?, "wireguard_listen")?,
        dns_ip: parse_setting(store.setting(DNS_IP)?, "wireguard_dns_ip")?,
        private_key: store
            .setting(PRIVATE_KEY)?
            .map(|text| wg::parse_key(&text).map_err(Error::Config))
            .transpose()?,
    })
}

pub(crate) fn save(store: &Store, settings: &WireguardSettings) -> Result<()> {
    store.set_setting(ENABLED, if settings.enabled { "1" } else { "0" })?;
    store.set_setting(
        LISTEN,
        &settings
            .listen
            .map(|addr| addr.to_string())
            .unwrap_or_default(),
    )?;
    store.set_setting(
        DNS_IP,
        &settings.dns_ip.map(|ip| ip.to_string()).unwrap_or_default(),
    )?;
    store.set_setting(
        PRIVATE_KEY,
        &settings.private_key.map(wg::encode_key).unwrap_or_default(),
    )?;
    Ok(())
}

/// Copies a `[wireguard]` config section into the store when nothing is saved
/// yet. Returns true when seeding happened.
pub(crate) fn seed_from_config(store: &Store, config: Option<&WireguardConfig>) -> Result<bool> {
    let Some(config) = config else {
        return Ok(false);
    };
    if store.setting(LISTEN)?.is_some() || store.setting(PRIVATE_KEY)?.is_some() {
        return Ok(false);
    }
    let settings = WireguardSettings {
        enabled: true,
        listen: Some(config.listen),
        dns_ip: Some(config.dns_ip),
        private_key: Some(wg::parse_key(&config.private_key).map_err(Error::Config)?),
    };
    save(store, &settings)?;
    Ok(true)
}

fn parse_setting<T: std::str::FromStr>(
    value: Option<String>,
    name: &'static str,
) -> Result<Option<T>> {
    match value.as_deref() {
        None | Some("") => Ok(None),
        Some(text) => text
            .parse()
            .map(Some)
            .map_err(|_| Error::State(format!("invalid stored {name}: `{text}`"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open(None).expect("store")
    }

    #[test]
    fn settings_round_trip() {
        let store = store();
        let settings = WireguardSettings {
            enabled: true,
            listen: Some("0.0.0.0:51820".parse().expect("addr")),
            dns_ip: Some("10.64.0.1".parse().expect("ip")),
            private_key: Some([7u8; 32]),
        };
        assert!(settings.configured());
        save(&store, &settings).expect("save");
        let loaded = load(&store).expect("load");
        assert_eq!(loaded, settings);
        assert_eq!(
            loaded.server_public_key(),
            Some(wg::encode_key(wg::public_key([7u8; 32])))
        );

        let disabled = WireguardSettings {
            enabled: false,
            ..loaded
        };
        save(&store, &disabled).expect("save");
        assert!(!load(&store).expect("load").enabled);
    }

    #[test]
    fn config_seeds_only_an_empty_store() {
        let store = store();
        let config = WireguardConfig {
            listen: "0.0.0.0:51820".parse().expect("addr"),
            private_key: wg::encode_key([9u8; 32]),
            dns_ip: "10.64.0.1".parse().expect("ip"),
            peers: Vec::new(),
        };
        assert!(seed_from_config(&store, Some(&config)).expect("seed"));
        assert!(!seed_from_config(&store, Some(&config)).expect("reseed"));
        let settings = load(&store).expect("load");
        assert!(settings.enabled);
        assert_eq!(settings.private_key, Some([9u8; 32]));
    }
}
