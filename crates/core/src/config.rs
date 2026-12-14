//! TOML configuration for the forwarding resolver.
//!
//! Phase 0 exposes only what the forwarding path needs: where to listen and
//! which upstreams to ask. Options for later phases are deliberately absent
//! (RULES §6).

use std::net::SocketAddr;
use std::path::Path;

use serde::Deserialize;

use crate::error::{Error, Result};

/// Upstream timeout. Hard-coded rather than configurable: a dead upstream must
/// not hang a query forever, and Phase 0 has no need to tune this.
pub(crate) const UPSTREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Addresses to serve DNS on. Port 53 needs elevated privileges; use 5353
    /// for local testing.
    pub listen: Vec<SocketAddr>,

    /// Plain-DNS upstreams, tried in order.
    pub upstream: Vec<SocketAddr>,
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
            return Err(Error::Config("`listen` must not be empty"));
        }
        if self.upstream.is_empty() {
            return Err(Error::Config("`upstream` must not be empty"));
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

    #[test]
    fn parses_a_normal_config() {
        let config = parse(
            r#"
            listen = ["127.0.0.1:5353"]
            upstream = ["1.1.1.1:53", "9.9.9.9:53"]
            "#,
        )
        .expect("valid config");
        assert_eq!(config.listen.len(), 1);
        assert_eq!(config.upstream.len(), 2);
    }

    #[test]
    fn rejects_empty_upstream() {
        let err = parse(
            r#"
            listen = ["127.0.0.1:5353"]
            upstream = []
            "#,
        )
        .expect_err("empty upstream");
        assert!(matches!(err, Error::Config(m) if m.contains("upstream")));
    }

    #[test]
    fn rejects_missing_upstream() {
        let err = parse(r#"listen = ["127.0.0.1:5353"]"#).expect_err("missing upstream");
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
            listen = ["127.0.0.1:5353"]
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
}
