//! Reverse-DNS hostname lookup for passive device discovery.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::PTR;
use hickory_proto::rr::{Name, RData, RecordType};
use hickory_server::net::xfer::Protocol;
use hickory_server::server::Request;

use super::Forwarder;
use super::query::query_meta;
use crate::dns_settings::runtime;

#[async_trait::async_trait]
impl crate::devices::HostnameResolver for Forwarder {
    fn is_configured(&self) -> bool {
        runtime::current(&self.dns).has_private_reverse()
    }

    async fn lookup_hostname(&self, ip: IpAddr) -> Option<String> {
        if !self.is_configured() {
            return None;
        }
        self.resolve_ptr(ip).await
    }
}

impl Forwarder {
    async fn resolve_ptr(&self, ip: IpAddr) -> Option<String> {
        let reverse = reverse_name(ip);
        let name = Name::from_str(&reverse).ok()?;
        let mut message = Message::new(0, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(name, RecordType::PTR));
        let bytes = message.to_vec().ok()?;
        let request =
            Request::from_bytes(bytes, SocketAddr::from(([127, 0, 0, 1], 0)), Protocol::Udp)
                .ok()?;
        let meta = query_meta(&request);
        let answer = self.resolve(&request, meta.as_ref()).await.ok()?;
        let host = answer
            .answers
            .iter()
            .find_map(|record| match &record.data {
                RData::PTR(PTR(name)) => Some(name.to_ascii()),
                _ => None,
            })?;
        clean_hostname(&host)
    }
}

fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(v6) => {
            let mut out = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                out.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
            }
            out.push_str("ip6.arpa.");
            out
        }
    }
}

fn clean_hostname(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > 253 || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let valid = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    valid.then(|| host.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names_for_v4_and_v6() {
        assert_eq!(
            reverse_name("192.168.1.25".parse().expect("ip")),
            "25.1.168.192.in-addr.arpa."
        );
        let v6: IpAddr = "2001:db8::1".parse().expect("ip");
        assert_eq!(
            reverse_name(v6),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
        );
    }

    #[test]
    fn hostnames_are_cleaned_and_validated() {
        assert_eq!(
            clean_hostname("Kids-iPhone.lan.").as_deref(),
            Some("Kids-iPhone.lan")
        );
        for bad in [
            "",
            " ",
            "192.168.1.5",
            "bad host",
            "a..b",
            "-bad.lan",
            "x".repeat(260).as_str(),
        ] {
            assert_eq!(clean_hostname(bad), None, "should reject {bad:?}");
        }
    }
}
