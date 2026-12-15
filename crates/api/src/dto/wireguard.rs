use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireguardPeerView {
    pub id: i64,
    pub name: String,
    pub tunnel_ip: String,
    pub public_key: String,
    pub enabled: bool,
    pub keepalive_secs: Option<u16>,
    pub created_unix: i64,
    /// True when a Client row already exists for this tunnel IP.
    pub client_configured: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireguardView {
    /// Server key, listen address and DNS IP are all configured.
    pub configured: bool,
    /// Configured and switched on.
    pub enabled: bool,
    pub listen: Option<String>,
    pub dns_ip: Option<String>,
    pub server_public_key: Option<String>,
    pub peers: Vec<WireguardPeerView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireguardSettingsUpdate {
    pub enabled: bool,
    /// Required when enabling (and when no previous value exists).
    pub listen: Option<String>,
    /// Required when enabling (and when no previous value exists).
    pub dns_ip: Option<String>,
    /// Generate a fresh server key pair; invalidates every client profile.
    pub rotate_server_key: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewWireguardPeer {
    pub name: Option<String>,
    pub tunnel_ip: String,
    pub keepalive_secs: Option<u16>,
    /// Public host:port the phone should dial; when present a client config is returned.
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireguardPeerCreated {
    pub peer: WireguardPeerView,
    /// Shown exactly once, never stored server-side.
    pub private_key: String,
    /// Ready-to-paste WireGuard profile; None when no endpoint was supplied.
    pub client_config: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireguardPeerPatch {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub keepalive_secs: Option<u16>,
}
