//! Upstream endpoint specification parsed from config (Phase 2).
//!
//! One config list, tried in order. Accepted forms:
//! - `1.1.1.1:53` or `udp://1.1.1.1:53`   plain DNS over UDP
//! - `tls://1.1.1.1:853#cloudflare-dns.com`  DNS-over-TLS (address plus SNI name)
//! - `https://cloudflare-dns.com/dns-query`  DNS-over-HTTPS (RFC 8484 POST)

use std::fmt;
use std::net::SocketAddr;

use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};

use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    Udp(SocketAddr),
    Tls {
        addr: SocketAddr,
        server_name: String,
    },
    Https {
        url: String,
    },
}

impl Upstream {
    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(Error::Config("upstream entry must not be empty".into()));
        }
        if let Some(rest) = raw.strip_prefix("udp://") {
            return Ok(Self::Udp(parse_addr(rest, raw)?));
        }
        if let Some(rest) = raw.strip_prefix("tls://") {
            return parse_tls(rest, raw);
        }
        if let Some(rest) = raw.strip_prefix("https://") {
            let host = rest.split('/').next().unwrap_or_default();
            if host.is_empty() {
                return Err(Error::Config(format!("upstream `{raw}`: missing host")));
            }
            return Ok(Self::Https {
                url: raw.to_string(),
            });
        }
        if raw.contains("://") {
            return Err(Error::Config(format!(
                "upstream `{raw}`: unsupported scheme (use udp://, tls:// or https://)"
            )));
        }
        Ok(Self::Udp(parse_addr(raw, raw)?))
    }
}

fn parse_tls(rest: &str, whole: &str) -> Result<Upstream> {
    let Some((addr_part, name_part)) = rest.split_once('#') else {
        return Err(Error::Config(format!(
            "upstream `{whole}`: DoT needs a server name, e.g. tls://1.1.1.1:853#cloudflare-dns.com"
        )));
    };
    let addr = parse_addr(addr_part, whole)?;
    let server_name = name_part.trim().trim_end_matches('.').to_ascii_lowercase();
    if server_name.is_empty() || server_name.contains(['/', '#', ' ']) {
        return Err(Error::Config(format!(
            "upstream `{whole}`: invalid server name `{name_part}`"
        )));
    }
    Ok(Upstream::Tls { addr, server_name })
}

fn parse_addr(raw: &str, whole: &str) -> Result<SocketAddr> {
    raw.parse::<SocketAddr>().map_err(|_| {
        Error::Config(format!(
            "upstream `{whole}`: expected ADDR:PORT (got `{raw}`)"
        ))
    })
}

impl fmt::Display for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Upstream::Udp(addr) => write!(f, "udp://{addr}"),
            Upstream::Tls { addr, server_name } => write!(f, "tls://{addr}#{server_name}"),
            Upstream::Https { url } => f.write_str(url),
        }
    }
}

impl<'de> Deserialize<'de> for Upstream {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct UpstreamVisitor;

        impl Visitor<'_> for UpstreamVisitor {
            type Value = Upstream;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an upstream address or URL (udp, tls://ADDR#NAME, https://)")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Upstream, E> {
                Upstream::parse(value).map_err(|err| E::custom(err.to_string()))
            }
        }

        deserializer.deserialize_str(UpstreamVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp() -> SocketAddr {
        "1.1.1.1:53".parse().expect("addr")
    }

    #[test]
    fn parses_plain_and_udp_scheme() {
        assert_eq!(
            Upstream::parse("1.1.1.1:53").expect("plain"),
            Upstream::Udp(udp())
        );
        assert_eq!(
            Upstream::parse("udp://1.1.1.1:53").expect("udp scheme"),
            Upstream::Udp(udp())
        );
        assert_eq!(
            Upstream::parse("[2606:4700:4700::1111]:53").expect("v6"),
            Upstream::Udp("[2606:4700:4700::1111]:53".parse().expect("v6 addr"))
        );
    }

    #[test]
    fn parses_dot_with_server_name() {
        let parsed = Upstream::parse("tls://1.1.1.1:853#Cloudflare-DNS.com.").expect("dot");
        assert_eq!(
            parsed,
            Upstream::Tls {
                addr: "1.1.1.1:853".parse().expect("addr"),
                server_name: "cloudflare-dns.com".to_string(),
            }
        );
    }

    #[test]
    fn parses_doh_url() {
        let parsed = Upstream::parse("https://cloudflare-dns.com/dns-query").expect("doh");
        assert_eq!(
            parsed,
            Upstream::Https {
                url: "https://cloudflare-dns.com/dns-query".to_string(),
            }
        );
    }

    #[test]
    fn rejects_bad_upstreams() {
        for bad in [
            "",
            "not-an-address",
            "http://insecure.example/dns-query",
            "quic://1.1.1.1:853#cloudflare-dns.com",
            "https://",
            "tls://1.1.1.1:853",
            "tls://not-an-addr#name.example",
            "tls://1.1.1.1:853#",
        ] {
            assert!(Upstream::parse(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn displays_in_config_form() {
        assert_eq!(Upstream::Udp(udp()).to_string(), "udp://1.1.1.1:53");
        assert_eq!(
            Upstream::parse("tls://1.1.1.1:853#dns.example")
                .expect("dot")
                .to_string(),
            "tls://1.1.1.1:853#dns.example"
        );
    }
}
