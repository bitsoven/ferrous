//! Typed DHCPv4 settings and validation shared by the API and the server.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use ferrous_api::DhcpSettingsInput;

use crate::error::{Error, Result};
use crate::state::DhcpSettingsRow;

pub(crate) const DEFAULT_LEASE_TIME_SECS: u32 = 86_400;
pub(crate) const MIN_LEASE_TIME_SECS: u32 = 60;
pub(crate) const MAX_LEASE_TIME_SECS: u32 = 604_800;
/// Upper bound on pool size so a hostile packet cannot trigger a huge scan.
pub(crate) const MAX_POOL_SIZE: u32 = 65_536;
/// A declined address is not offered again for this long.
pub(crate) const DECLINE_COOLDOWN_SECS: i64 = 3600;
const MAX_DNS_SERVERS: usize = 8;
const MAX_HOSTNAME_CHARS: usize = 63;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DhcpSettings {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub range_start: Option<Ipv4Addr>,
    pub range_end: Option<Ipv4Addr>,
    pub subnet_mask: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub lease_time_secs: u32,
    pub dns_servers: Vec<Ipv4Addr>,
}

impl Default for DhcpSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 67)),
            range_start: None,
            range_end: None,
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: None,
            lease_time_secs: DEFAULT_LEASE_TIME_SECS,
            dns_servers: Vec::new(),
        }
    }
}

impl DhcpSettings {
    pub(crate) fn from_input(input: &DhcpSettingsInput) -> Result<Self> {
        let dns_raw = input
            .dns_servers
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(",");
        parse(
            input.enabled,
            &input.listen,
            &input.range_start,
            &input.range_end,
            &input.subnet_mask,
            &input.gateway,
            input.lease_time_secs,
            &dns_raw,
        )
        .map_err(Error::Config)
    }

    pub(crate) fn from_row(row: &DhcpSettingsRow) -> Result<Self> {
        parse(
            row.enabled,
            &row.listen,
            &row.range_start,
            &row.range_end,
            &row.subnet_mask,
            &row.gateway,
            row.lease_time_secs,
            &row.dns_servers,
        )
        .map_err(|message| Error::State(format!("invalid stored dhcp settings: {message}")))
    }

    pub(crate) fn to_row(&self) -> DhcpSettingsRow {
        DhcpSettingsRow {
            enabled: self.enabled,
            listen: self.listen.to_string(),
            range_start: self
                .range_start
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            range_end: self.range_end.map(|ip| ip.to_string()).unwrap_or_default(),
            subnet_mask: self.subnet_mask.to_string(),
            gateway: self.gateway.map(|ip| ip.to_string()).unwrap_or_default(),
            lease_time_secs: self.lease_time_secs,
            dns_servers: self
                .dns_servers
                .iter()
                .map(Ipv4Addr::to_string)
                .collect::<Vec<_>>()
                .join(","),
        }
    }

    /// DNS servers advertised via option 6; empty config means advertise us.
    pub(crate) fn advertised_dns(&self, server_id: Ipv4Addr) -> Vec<Ipv4Addr> {
        if self.dns_servers.is_empty() {
            vec![server_id]
        } else {
            self.dns_servers.clone()
        }
    }

    pub(crate) fn in_range(&self, ip: Ipv4Addr) -> bool {
        match (self.range_start, self.range_end) {
            (Some(start), Some(end)) => ip >= start && ip <= end,
            _ => false,
        }
    }

    /// Validates a static reservation IP against the configured DHCP network
    /// when a range or gateway is set: rejects the gateway, network/broadcast
    /// addresses and addresses outside the subnet. Unconfigured defaults allow
    /// any unicast IP.
    pub(crate) fn validate_static_ip(&self, ip: Ipv4Addr) -> std::result::Result<(), String> {
        let Some(anchor) = self.range_start.or(self.gateway) else {
            return Ok(());
        };
        validate_unicast("static lease ip", ip)?;
        if self.gateway == Some(ip) {
            return Err(format!("static lease ip `{ip}` must not be the gateway"));
        }
        let mask = u32::from(self.subnet_mask);
        let network = u32::from(anchor) & mask;
        let broadcast = network | !mask;
        let bits = u32::from(ip);
        if bits & mask != network {
            return Err(format!(
                "static lease ip `{ip}` is outside the configured DHCP subnet"
            ));
        }
        if bits == network || bits == broadcast {
            return Err(format!(
                "static lease ip `{ip}` must be a usable host address, not the network or broadcast address"
            ));
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)] // mirrors the stored row fields one-to-one
fn parse(
    enabled: bool,
    listen: &str,
    range_start: &str,
    range_end: &str,
    subnet_mask: &str,
    gateway: &str,
    lease_time_secs: u32,
    dns_servers: &str,
) -> std::result::Result<DhcpSettings, String> {
    let listen = parse_listen(listen)?;
    if !(MIN_LEASE_TIME_SECS..=MAX_LEASE_TIME_SECS).contains(&lease_time_secs) {
        return Err(format!(
            "leaseTimeSecs must be between {MIN_LEASE_TIME_SECS} and {MAX_LEASE_TIME_SECS}"
        ));
    }
    let subnet_mask = parse_mask(subnet_mask)?;
    let dns_servers = parse_dns_servers(dns_servers)?;

    let start_raw = range_start.trim();
    let end_raw = range_end.trim();
    if start_raw.is_empty() != end_raw.is_empty() {
        return Err("rangeStart and rangeEnd must be set together".into());
    }
    let range_start = (!start_raw.is_empty())
        .then(|| parse_ipv4("rangeStart", start_raw))
        .transpose()?;
    let range_end = (!end_raw.is_empty())
        .then(|| parse_ipv4("rangeEnd", end_raw))
        .transpose()?;
    let gateway_raw = gateway.trim();
    let gateway = (!gateway_raw.is_empty())
        .then(|| parse_ipv4("gateway", gateway_raw))
        .transpose()?;

    if let (Some(start), Some(end)) = (range_start, range_end) {
        validate_range(start, end, subnet_mask, gateway)?;
    }
    if let Some(gateway) = gateway {
        validate_unicast("gateway", gateway)?;
    }
    if enabled && (range_start.is_none() || gateway.is_none()) {
        return Err("rangeStart, rangeEnd and gateway are required to enable DHCP".into());
    }
    Ok(DhcpSettings {
        enabled,
        listen,
        range_start,
        range_end,
        subnet_mask,
        gateway,
        lease_time_secs,
        dns_servers,
    })
}

fn parse_listen(raw: &str) -> std::result::Result<SocketAddr, String> {
    let addr: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid listen address `{raw}` (expected IPv4 ADDR:PORT)"))?;
    let IpAddr::V4(ip) = addr.ip() else {
        return Err("listen address must be IPv4".into());
    };
    if addr.port() == 0 {
        return Err("listen port must not be 0".into());
    }
    if ip.is_multicast() || ip.is_broadcast() {
        return Err("listen address must be unicast or 0.0.0.0".into());
    }
    Ok(addr)
}

fn parse_mask(raw: &str) -> std::result::Result<Ipv4Addr, String> {
    let mask = raw
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("invalid subnetMask `{raw}`"))?;
    let bits = u32::from(mask);
    let inverse = !bits;
    let prefix = bits.leading_ones();
    let contiguous = inverse & inverse.wrapping_add(1) == 0;
    if !contiguous || !(1..=30).contains(&prefix) {
        return Err(format!(
            "subnetMask must be a contiguous IPv4 mask between /1 and /30, got `{mask}`"
        ));
    }
    Ok(mask)
}

fn parse_dns_servers(raw: &str) -> std::result::Result<Vec<Ipv4Addr>, String> {
    let mut servers = Vec::new();
    for part in raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let ip = parse_ipv4("dnsServers", part)?;
        if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
            return Err(format!(
                "dnsServers entry `{part}` must be a unicast IPv4 address"
            ));
        }
        if !servers.contains(&ip) {
            servers.push(ip);
        }
    }
    if servers.len() > MAX_DNS_SERVERS {
        return Err(format!("at most {MAX_DNS_SERVERS} dnsServers are allowed"));
    }
    Ok(servers)
}

fn parse_ipv4(field: &str, raw: &str) -> std::result::Result<Ipv4Addr, String> {
    raw.trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("invalid {field} `{raw}`"))
}

fn validate_unicast(field: &str, ip: Ipv4Addr) -> std::result::Result<(), String> {
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return Err(format!("{field} `{ip}` must be a unicast IPv4 address"));
    }
    Ok(())
}

fn validate_range(
    start: Ipv4Addr,
    end: Ipv4Addr,
    mask: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
) -> std::result::Result<(), String> {
    validate_unicast("rangeStart", start)?;
    validate_unicast("rangeEnd", end)?;
    if start > end {
        return Err("rangeStart must not be greater than rangeEnd".into());
    }
    let mask_bits = u32::from(mask);
    let network = u32::from(start) & mask_bits;
    let broadcast = network | !mask_bits;
    if u32::from(end) & mask_bits != network {
        return Err("rangeStart and rangeEnd must be in the same subnet as subnetMask".into());
    }
    if u32::from(start) == network || u32::from(start) == broadcast {
        return Err("rangeStart must be a usable host address".into());
    }
    if u32::from(end) == network || u32::from(end) == broadcast {
        return Err("rangeEnd must be a usable host address".into());
    }
    let size = u32::from(end) - u32::from(start) + 1;
    if size > MAX_POOL_SIZE {
        return Err(format!(
            "DHCP pool may contain at most {MAX_POOL_SIZE} addresses"
        ));
    }
    if let Some(gateway) = gateway {
        validate_unicast("gateway", gateway)?;
        let gw_bits = u32::from(gateway);
        if gw_bits & mask_bits != network {
            return Err("gateway must be in the same subnet as subnetMask".into());
        }
        if gw_bits == network || gw_bits == broadcast {
            return Err("gateway must be a usable host address".into());
        }
        if gateway >= start && gateway <= end {
            return Err("gateway must not be inside the DHCP range".into());
        }
    }
    Ok(())
}

/// Normalizes a static reservation's MAC, IP and hostname.
pub(crate) fn validate_static_lease(
    mac: &str,
    ip: &str,
    hostname: Option<&str>,
) -> std::result::Result<(String, Ipv4Addr, Option<String>), String> {
    let mac = crate::devices::normalize_mac(mac.trim())
        .ok_or_else(|| format!("invalid MAC address `{mac}`"))?;
    let first = mac
        .get(..2)
        .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        .unwrap_or(0);
    if first == 0 || first & 1 != 0 {
        return Err("MAC address must be a non-zero unicast address".into());
    }
    let ip = parse_ipv4("ip", ip)?;
    validate_unicast("ip", ip)?;
    let hostname = match hostname.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) => Some(validate_hostname(name)?),
        None => None,
    };
    Ok((mac, ip, hostname))
}

fn validate_hostname(name: &str) -> std::result::Result<String, String> {
    if name.chars().count() > MAX_HOSTNAME_CHARS {
        return Err(format!(
            "hostname must be at most {MAX_HOSTNAME_CHARS} characters"
        ));
    }
    if name.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err("hostname must not contain whitespace or control characters".into());
    }
    Ok(name.to_string())
}

/// Cleans a hostname option received from a DHCP client: printable, trimmed,
/// bounded; invalid values become `None`.
pub(crate) fn sanitize_client_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches(|ch: char| ch == '\0' || ch.is_whitespace());
    let cleaned: String = trimmed
        .chars()
        .filter(|ch| ch.is_ascii_graphic())
        .take(MAX_HOSTNAME_CHARS)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}
