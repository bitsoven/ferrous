//! Reverse-DNS hostname lookup for passive device discovery.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::PTR;
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_server::net::xfer::Protocol;
use hickory_server::server::Request;

use super::Forwarder;
use super::lan::{clean_hostname, default_gateway_v4, lookup_mdns, lookup_netbios};
use super::query::query_meta;
use crate::dns_settings::runtime;
use crate::upstream::{self, ExpectedQuery};

#[async_trait::async_trait]
impl crate::devices::HostnameResolver for Forwarder {
    async fn lookup_hostname(&self, ip: IpAddr) -> Option<String> {
        if runtime::current(&self.dns).has_private_reverse()
            && let Some(name) = self.resolve_ptr(ip).await
        {
            return Some(name);
        }
        if ip.is_ipv4()
            && let Some(gateway) = default_gateway_v4()
            && let Some(name) = self
                .resolve_ptr_server(ip, SocketAddr::from((gateway, 53)))
                .await
        {
            return Some(name);
        }
        if let Some(name) = lookup_mdns(ip).await {
            return Some(name);
        }
        lookup_netbios(ip).await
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
        ptr_host(&answer)
    }

    async fn resolve_ptr_server(&self, ip: IpAddr, server: SocketAddr) -> Option<String> {
        let reverse = reverse_name(ip);
        let name = Name::from_str(&reverse).ok()?;
        let mut message = Message::new(0, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(name.clone(), RecordType::PTR));
        let bytes = message.to_vec().ok()?;
        let expected =
            ExpectedQuery::from_parts(0, OpCode::Query, [(name, RecordType::PTR, DNSClass::IN)]);
        let answer = tokio::time::timeout(
            Duration::from_millis(600),
            upstream::exchange(server, &bytes, &expected),
        )
        .await
        .ok()?
        .ok()?;
        ptr_host(&answer)
    }
}

fn ptr_host(message: &Message) -> Option<String> {
    message
        .answers
        .iter()
        .find_map(|record| match &record.data {
            RData::PTR(PTR(name)) => clean_hostname(&name.to_ascii()),
            _ => None,
        })
}

pub(super) fn reverse_name(ip: IpAddr) -> String {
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
