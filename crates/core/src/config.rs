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

/// Default query-log retention in days (PLAN.md Phase 2 policy).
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
        }
        if !(1..=365).contains(&self.query_log_retention_days) {
            return Err(Error::Config(format!(
                "query_log_retention_days must be 1..=365 (got {})",
                self.query_log_retention_days
            )));
        }
        self.validate_tls()?;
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
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    const BASICS: &str = r#"
        listen = ["127.0.0.1:5300"]
        upstream = ["1.1.1.1:53"]
    "#;

    #[test]
    fn parses_a_normal_config() {
        let config = parse(
            r#"
            listen = ["127.0.0.1:5300"]
            upstream = ["1.1.1.1:53", "9.9.9.9:53"]
            "#,
        )
        .expect("valid config");
        assert_eq!(config.listen.len(), 1);
        assert_eq!(config.upstream.len(), 2);
        assert!(config.lists.is_empty());
        assert!(!config.default_lists);
    }

    #[test]
    fn parses_phase1_sources_with_defaults() {
        let config = parse(&format!(
            r#"{BASICS}
            default_lists = true
            adlists_file = "adlists.list"
            allowlist = ["trusted.example"]
            [[lists]]
            url = "https://lists.example/block.txt"
            format = "abp"
            "#
        ))
        .expect("valid config");

        assert!(config.default_lists);
        assert_eq!(config.lists.len(), 1);
        assert_eq!(config.lists[0].interval_hours, DEFAULT_INTERVAL_HOURS);
        assert_eq!(config.lists[0].format, "abp");
        assert_eq!(config.allowlist, ["trusted.example"]);
    }

    #[test]
    fn rejects_zero_interval() {
        let err = parse(&format!(
            r#"{BASICS}
            [[lists]]
            url = "https://lists.example/block.txt"
            interval_hours = 0
            "#
        ))
        .expect_err("zero interval");
        assert!(matches!(err, Error::Config(m) if m.contains("interval_hours")));
    }

    #[test]
    fn rejects_unknown_format() {
        let err = parse(&format!(
            r#"{BASICS}
            [[lists]]
            url = "https://lists.example/block.txt"
            format = "rpz"
            "#
        ))
        .expect_err("unknown format");
        assert!(matches!(err, Error::Config(m) if m.contains("format")));
    }

    #[test]
    fn parses_encrypted_upstreams_in_order() {
        let config = parse(
            r#"
            listen = ["127.0.0.1:5300"]
            upstream = [
                "1.1.1.1:53",
                "tls://1.1.1.1:853#cloudflare-dns.com",
                "https://dns.quad9.net/dns-query",
            ]
            "#,
        )
        .expect("valid config");
        assert_eq!(config.upstream.len(), 3);
        assert!(matches!(config.upstream[0], Upstream::Udp(_)));
        assert!(matches!(config.upstream[1], Upstream::Tls { .. }));
        assert!(matches!(config.upstream[2], Upstream::Https { .. }));
    }

    #[test]
    fn rejects_unparseable_upstream_entry() {
        let err = parse(
            r#"
            listen = ["127.0.0.1:5300"]
            upstream = ["tls://1.1.1.1:853"]
            "#,
        )
        .expect_err("missing DoT server name");
        assert!(matches!(err, Error::Toml(_)));
    }

    #[test]
    fn rejects_empty_upstream() {
        let err = parse(
            r#"
            listen = ["127.0.0.1:5300"]
            upstream = []
            "#,
        )
        .expect_err("empty upstream");
        assert!(matches!(err, Error::Config(m) if m.contains("upstream")));
    }

    #[test]
    fn rejects_missing_upstream() {
        let err = parse(r#"listen = ["127.0.0.1:5300"]"#).expect_err("missing upstream");
        assert!(matches!(err, Error::Toml(_)));
    }

    #[test]
    fn rejects_empty_listen() {
        let err = parse(
            r#"
            listen = []
            upstream = ["1.1.1.1:53"]
            "#,
        )
        .expect_err("empty listen");
        assert!(matches!(err, Error::Config(m) if m.contains("listen")));
    }

    #[test]
    fn rejects_unknown_keys() {
        let err = parse(
            r#"
            listen = ["127.0.0.1:5300"]
            upstream = ["1.1.1.1:53"]
            cache = true
            "#,
        )
        .expect_err("unknown key");
        assert!(matches!(err, Error::Toml(_)));
    }

    #[test]
    fn rejects_malformed_address() {
        let err = parse(
            r#"
            listen = ["not-an-addr"]
            upstream = ["1.1.1.1:53"]
            "#,
        )
        .expect_err("bad addr");
        assert!(matches!(err, Error::Toml(_)));
    }

    #[test]
    fn phase2_defaults() {
        let config = parse(BASICS).expect("valid config");
        assert_eq!(config.cache_capacity, DEFAULT_CACHE_CAPACITY);
        assert_eq!(config.query_log, None);
        assert_eq!(
            config.query_log_retention_days,
            DEFAULT_QUERY_LOG_RETENTION_DAYS
        );
    }

    #[test]
    fn parses_cache_and_query_log_settings() {
        let config = parse(&format!(
            r#"{BASICS}
            cache_capacity = 0
            query_log = "/tmp/ferrous-queries.db"
            query_log_retention_days = 30
            "#
        ))
        .expect("valid config");
        assert_eq!(config.cache_capacity, 0);
        assert_eq!(
            config.query_log.as_deref(),
            Some(std::path::Path::new("/tmp/ferrous-queries.db"))
        );
        assert_eq!(config.query_log_retention_days, 30);
    }

    #[test]
    fn rejects_out_of_range_retention() {
        for days in [0, 366] {
            let err = parse(&format!("{BASICS}\nquery_log_retention_days = {days}"))
                .expect_err("bad retention");
            assert!(matches!(err, Error::Config(m) if m.contains("query_log_retention_days")));
        }
    }

    #[test]
    fn parses_tls_listeners() {
        let config = parse(&format!(
            r#"{BASICS}
            tls_listen = "127.0.0.1:8530"
            doh_listen = "127.0.0.1:8443"
            tls_cert = "/etc/ferrous/cert.pem"
            tls_key = "/etc/ferrous/key.pem"
            "#
        ))
        .expect("valid tls config");
        assert_eq!(
            config.tls_listen,
            Some("127.0.0.1:8530".parse().expect("addr"))
        );
        assert_eq!(config.doh_path, DEFAULT_DOH_PATH);
    }

    #[test]
    fn rejects_tls_listener_without_material() {
        let err =
            parse(&format!("{BASICS}\ntls_listen = \"127.0.0.1:8530\"")).expect_err("missing cert");
        assert!(matches!(err, Error::Config(m) if m.contains("tls_cert")));
    }

    #[test]
    fn rejects_material_without_listener() {
        let err = parse(&format!(
            r#"{BASICS}
            tls_cert = "/etc/ferrous/cert.pem"
            tls_key = "/etc/ferrous/key.pem"
            "#
        ))
        .expect_err("orphan cert");
        assert!(matches!(err, Error::Config(m) if m.contains("without")));
    }

    #[test]
    fn rejects_bad_doh_path() {
        for path in ["dns-query", "/dns-query/", "/"] {
            let err = parse(&format!(
                r#"{BASICS}
                doh_path = "{path}"
                "#
            ))
            .expect_err("bad doh path");
            assert!(matches!(err, Error::Config(m) if m.contains("doh_path")));
        }
    }
}
