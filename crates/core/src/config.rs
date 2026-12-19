//! TOML configuration.
//!
//! Phase 1 adds blocklist sources, an optional Pi-hole `adlists.list`, and an
//! allowlist. Options for later phases are deliberately absent (RULES §6).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::endpoint::Upstream;
use crate::error::{Error, Result};

/// Upstream timeout. Hard-coded rather than configurable: a dead upstream must
/// not hang a query forever, and nothing so far needs to tune this.
pub(crate) const UPSTREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Refresh interval for sources that do not set their own.
pub const DEFAULT_INTERVAL_HOURS: u64 = 24;

/// Default number of cached responses. 0 disables the cache.
pub const DEFAULT_CACHE_CAPACITY: usize = 10_000;

/// Default query-log retention in days (phase 2 privacy policy).
pub const DEFAULT_QUERY_LOG_RETENTION_DAYS: u32 = 7;

/// Path hickory matches exactly for DoH queries.
pub const DEFAULT_DOH_PATH: &str = "/dns-query";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Addresses to serve DNS on. Port 53 needs elevated privileges; use 5300
    /// for local testing.
    pub listen: Vec<SocketAddr>,

    /// Upstreams, tried in order: `1.1.1.1:53` (plain UDP),
    /// `tls://1.1.1.1:853#cloudflare-dns.com` (DoT), or
    /// `https://cloudflare-dns.com/dns-query` (DoH).
    pub upstream: Vec<Upstream>,

    /// Extra trusted CA certificate(s) in PEM for DoT/DoH upstreams, e.g. a
    /// private CA or a local test certificate. Public roots stay trusted.
    #[serde(default)]
    pub upstream_ca_cert: Option<PathBuf>,

    /// Subscribe to the built-in bundle (StevenBlack + AdGuard DNS + OISD small).
    #[serde(default)]
    pub default_lists: bool,

    /// Extra blocklist subscriptions.
    #[serde(default)]
    pub lists: Vec<ListSource>,

    /// Path to a Pi-hole `adlists.list`; its URLs are added as subscriptions.
    #[serde(default)]
    pub adlists_file: Option<PathBuf>,

    /// Domains (and their subdomains) or `*` wildcard patterns that always win
    /// over block rules.
    #[serde(default)]
    pub allowlist: Vec<String>,

    /// Response cache capacity in entries. `0` disables caching.
    #[serde(default = "default_cache_capacity")]
    pub cache_capacity: usize,

    /// SQLite query log path. Unset means no query log (the default).
    #[serde(default)]
    pub query_log: Option<PathBuf>,

    /// Query log retention in days. Must be 1..=365; there is no unbounded mode.
    #[serde(default = "default_retention_days")]
    pub query_log_retention_days: u32,

    /// Serve DNS-over-TLS on this address. Needs `tls_cert` and `tls_key`.
    #[serde(default)]
    pub tls_listen: Option<SocketAddr>,

    /// Serve DNS-over-HTTPS on this address. Needs `tls_cert` and `tls_key`.
    #[serde(default)]
    pub doh_listen: Option<SocketAddr>,

    /// PEM certificate chain for the TLS listeners (leaf first).
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,

    /// PEM private key for the TLS listeners (PKCS#8, PKCS#1 or SEC1).
    #[serde(default)]
    pub tls_key: Option<PathBuf>,

    /// Exact DoH request path. hickory does not prefix-match; `/dns-query`.
    #[serde(default = "default_doh_path")]
    pub doh_path: String,

    /// SQLite state database for subscriptions and clients. Unset uses
    /// in-memory state: config lists still work, but API/UI changes do not
    /// persist and no API listener is allowed.
    #[serde(default)]
    pub state_db: Option<PathBuf>,

    /// Serve the admin REST API (and optionally the UI) on this address.
    #[serde(default)]
    pub api_listen: Option<SocketAddr>,

    /// Bearer token required by the API. Mandatory for non-loopback listeners.
    #[serde(default)]
    pub api_token: Option<String>,

    /// Mark admin session cookies `Secure` (enable when serving the UI over HTTPS).
    #[serde(default)]
    pub api_cookie_secure: bool,

    /// Directory containing the built UI (`index.html` + assets) to serve at `/`.
    #[serde(default)]
    pub ui_dir: Option<PathBuf>,

    /// DHCP lease files for passive device discovery (dnsmasq, ISC dhcpd, Kea
    /// CSV). When empty, common system paths are auto-detected if present.
    #[serde(default)]
    pub dhcp_lease_files: Vec<PathBuf>,

    /// Webhook URL for Guardian attempt alerts and time-request notifications.
    #[serde(default)]
    pub alert_webhook: Option<String>,

    /// Blocked-list categories whose repeated attempts raise an alert.
    #[serde(default = "default_alert_categories")]
    pub alert_categories: Vec<String>,

    /// Embedded WireGuard DNS endpoint (Phase 5). Off unless configured.
    #[serde(default)]
    pub wireguard: Option<WireguardConfig>,
}

/// Embedded WireGuard endpoint that carries DNS-over-tunnel for off-network
/// devices. Keys are WireGuard base64 or hex.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardConfig {
    /// UDP address to listen on, e.g. `0.0.0.0:51820`.
    pub listen: SocketAddr,
    /// Server private key (base64 or hex).
    pub private_key: String,
    /// Virtual DNS address peers query, e.g. `10.64.0.1`.
    pub dns_ip: std::net::Ipv4Addr,
    #[serde(default)]
    pub peers: Vec<WireguardPeer>,
}

/// One phone/laptop allowed onto the tunnel. Its `tunnel_ip` is the identity
/// used for blocklists and Guardian quotas (add a client row with that IP).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardPeer {
    /// Peer public key (base64 or hex).
    pub public_key: String,
    /// The peer's address inside the tunnel, e.g. `10.64.0.2`.
    pub tunnel_ip: std::net::Ipv4Addr,
    #[serde(default)]
    pub name: Option<String>,
    /// WireGuard keepalive interval, useful behind NAT.
    #[serde(default)]
    pub keepalive_secs: Option<u16>,
}

fn default_alert_categories() -> Vec<String> {
    ["adult", "security", "gambling", "proxy"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn default_cache_capacity() -> usize {
    DEFAULT_CACHE_CAPACITY
}

fn default_retention_days() -> u32 {
    DEFAULT_QUERY_LOG_RETENTION_DAYS
}

fn default_doh_path() -> String {
    DEFAULT_DOH_PATH.to_string()
}

/// Matches the serde defaults, so `..Config::default()` in tests builds the same
/// configuration a minimal TOML file would.
impl Default for Config {
    fn default() -> Self {
        Self {
            listen: Vec::new(),
            upstream: Vec::new(),
            upstream_ca_cert: None,
            default_lists: false,
            lists: Vec::new(),
            adlists_file: None,
            allowlist: Vec::new(),
            cache_capacity: DEFAULT_CACHE_CAPACITY,
            query_log: None,
            query_log_retention_days: DEFAULT_QUERY_LOG_RETENTION_DAYS,
            tls_listen: None,
            doh_listen: None,
            tls_cert: None,
            tls_key: None,
            doh_path: DEFAULT_DOH_PATH.to_string(),
            state_db: None,
            api_listen: None,
            api_token: None,
            api_cookie_secure: false,
            ui_dir: None,
            dhcp_lease_files: Vec::new(),
            alert_webhook: None,
            alert_categories: default_alert_categories(),
            wireguard: None,
        }
    }
}

/// One blocklist subscription.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListSource {
    /// `http(s)://` URL, or a local file path for static imports.
    pub url: String,
    /// How often to re-fetch. `0` is rejected; there is no "never refresh".
    #[serde(default = "default_interval_hours")]
    pub interval_hours: u64,
    /// `auto` (default), `hosts`, `abp`, or `plain`.
    #[serde(default = "default_format")]
    pub format: String,
    /// Category used for quotas and alerts (default `ads`).
    #[serde(default = "default_list_category")]
    pub category: String,
    /// `block` (default) or `track` (classify only, for quotas).
    #[serde(default = "default_list_action")]
    pub action: String,
}

fn default_list_category() -> String {
    "ads".to_string()
}

fn default_list_action() -> String {
    "block".to_string()
}

fn default_interval_hours() -> u64 {
    DEFAULT_INTERVAL_HOURS
}

fn default_format() -> String {
    "auto".to_string()
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let config: Self = toml::from_str(&text)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        if self.listen.is_empty() {
            return Err(Error::Config("`listen` must not be empty".into()));
        }
        if self.upstream.is_empty() {
            return Err(Error::Config("`upstream` must not be empty".into()));
        }
        for source in &self.lists {
            if source.interval_hours == 0 {
                return Err(Error::Config(format!(
                    "list `{}`: interval_hours must be at least 1",
                    source.url
                )));
            }
            if source.url.trim().is_empty() {
                return Err(Error::Config("list url must not be empty".into()));
            }
            ferrous_blocklist::Format::parse_name(&source.format)
                .map_err(|err| Error::Config(format!("list `{}`: {err}", source.url)))?;
            crate::state::validate_category(&source.category)
                .map_err(|err| Error::Config(format!("list `{}`: {err}", source.url)))?;
            crate::state::validate_action(&source.action)
                .map_err(|err| Error::Config(format!("list `{}`: {err}", source.url)))?;
        }
        if !(1..=365).contains(&self.query_log_retention_days) {
            return Err(Error::Config(format!(
                "query_log_retention_days must be 1..=365 (got {})",
                self.query_log_retention_days
            )));
        }
        self.validate_tls()?;
        self.validate_api()?;
        self.validate_wireguard()?;
        Ok(())
    }

    fn validate_wireguard(&self) -> Result<()> {
        let Some(wg) = &self.wireguard else {
            return Ok(());
        };
        crate::wg::parse_key(&wg.private_key)
            .map_err(|err| Error::Config(format!("wireguard private_key: {err}")))?;

        let mut seen = std::collections::HashSet::new();
        for peer in &wg.peers {
            crate::wg::parse_key(&peer.public_key)
                .map_err(|err| Error::Config(format!("wireguard peer public_key: {err}")))?;
            if peer.tunnel_ip == wg.dns_ip {
                return Err(Error::Config(format!(
                    "wireguard peer tunnel_ip {} collides with dns_ip",
                    peer.tunnel_ip
                )));
            }
            if !seen.insert(peer.tunnel_ip) {
                return Err(Error::Config(format!(
                    "wireguard peer tunnel_ip {} is duplicated",
                    peer.tunnel_ip
                )));
            }
        }
        Ok(())
    }

    fn validate_api(&self) -> Result<()> {
        if self.api_listen.is_some() && self.state_db.is_none() {
            return Err(Error::Config(
                "api_listen requires state_db so list and client changes persist".into(),
            ));
        }
        if self.ui_dir.is_some() && self.api_listen.is_none() {
            return Err(Error::Config(
                "ui_dir requires api_listen (the API serves the UI)".into(),
            ));
        }
        if let Some(token) = &self.api_token
            && token.trim().is_empty()
        {
            return Err(Error::Config("api_token must not be empty".into()));
        }
        if let Some(dir) = &self.ui_dir
            && !dir.join("index.html").is_file()
        {
            return Err(Error::Config(format!(
                "ui_dir `{}` does not contain index.html",
                dir.display()
            )));
        }
        if let Some(url) = &self.alert_webhook
            && !(url.starts_with("http://") || url.starts_with("https://"))
        {
            return Err(Error::Config(
                "alert_webhook must be an http:// or https:// URL".into(),
            ));
        }
        for category in &self.alert_categories {
            crate::state::validate_category(category).map_err(|_| {
                Error::Config(format!("alert_categories: invalid category `{category}`"))
            })?;
        }
        Ok(())
    }

    fn validate_tls(&self) -> Result<()> {
        let wants_tls = self.tls_listen.is_some() || self.doh_listen.is_some();
        let has_material = self.tls_cert.is_some() || self.tls_key.is_some();

        if wants_tls && (self.tls_cert.is_none() || self.tls_key.is_none()) {
            return Err(Error::Config(
                "tls_listen/doh_listen require both tls_cert and tls_key".into(),
            ));
        }
        if !wants_tls && has_material {
            return Err(Error::Config(
                "tls_cert/tls_key set without tls_listen or doh_listen".into(),
            ));
        }
        if !self.doh_path.starts_with('/')
            || self.doh_path.len() < 2
            || self.doh_path.ends_with('/')
        {
            return Err(Error::Config(format!(
                "doh_path must be an exact path such as /dns-query (got `{}`)",
                self.doh_path
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
