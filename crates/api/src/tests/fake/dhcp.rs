use std::net::{Ipv4Addr, SocketAddr};

use crate::{
    ApiError, DhcpLeaseView, DhcpSettingsInput, DhcpStaticLeaseInput, DhcpStaticLeaseView, DhcpView,
};

use super::{FakeBackend, alloc_id};

pub(super) fn seed_settings() -> DhcpView {
    DhcpView {
        enabled: true,
        running: true,
        listen: "0.0.0.0:67".into(),
        range_start: "192.168.1.100".into(),
        range_end: "192.168.1.200".into(),
        subnet_mask: "255.255.255.0".into(),
        gateway: "192.168.1.1".into(),
        lease_time_secs: 86_400,
        dns_servers: vec!["192.168.1.2".into()],
        active_leases: 1,
    }
}

pub(super) fn seed_leases() -> Vec<DhcpLeaseView> {
    vec![DhcpLeaseView {
        mac: "aa:bb:cc:dd:ee:ff".into(),
        ip: "192.168.1.100".into(),
        hostname: Some("phone".into()),
        expires_unix: Some(1_700_100_000),
        is_static: false,
    }]
}

pub(super) fn seed_static_leases() -> Vec<DhcpStaticLeaseView> {
    vec![DhcpStaticLeaseView {
        id: 1,
        mac: "aa:bb:cc:dd:ee:01".into(),
        ip: "192.168.1.20".into(),
        hostname: Some("printer".into()),
    }]
}

pub(super) fn get(backend: &FakeBackend) -> Result<DhcpView, ApiError> {
    let state = backend.lock();
    Ok(DhcpView {
        active_leases: state.dhcp_leases.len(),
        ..state.dhcp.clone()
    })
}

pub(super) fn update_settings(
    backend: &FakeBackend,
    input: DhcpSettingsInput,
) -> Result<DhcpView, ApiError> {
    let normalized = validate_settings(&input)?;
    let mut state = backend.lock();
    state.last_dhcp_update = Some(input);
    state.dhcp.enabled = normalized.enabled;
    state.dhcp.running = normalized.enabled;
    state.dhcp.listen = normalized.listen;
    state.dhcp.range_start = normalized.range_start;
    state.dhcp.range_end = normalized.range_end;
    state.dhcp.subnet_mask = normalized.subnet_mask;
    state.dhcp.gateway = normalized.gateway;
    state.dhcp.lease_time_secs = normalized.lease_time_secs;
    state.dhcp.dns_servers = normalized.dns_servers;
    let mut view = state.dhcp.clone();
    view.active_leases = state.dhcp_leases.len();
    Ok(view)
}

pub(super) fn leases(backend: &FakeBackend) -> Result<Vec<DhcpLeaseView>, ApiError> {
    Ok(backend.lock().dhcp_leases.clone())
}

pub(super) fn static_leases(backend: &FakeBackend) -> Result<Vec<DhcpStaticLeaseView>, ApiError> {
    Ok(backend.lock().dhcp_static_leases.clone())
}

pub(super) fn add_static(
    backend: &FakeBackend,
    input: DhcpStaticLeaseInput,
) -> Result<DhcpStaticLeaseView, ApiError> {
    let (mac, ip, hostname) = validate_static(&input)?;
    let mut state = backend.lock();
    ensure_unique(&state.dhcp_static_leases, &mac, &ip, None)?;
    let id = alloc_id(&mut state);
    let view = DhcpStaticLeaseView {
        id,
        mac,
        ip,
        hostname,
    };
    state.dhcp_static_leases.push(view.clone());
    Ok(view)
}

pub(super) fn patch_static(
    backend: &FakeBackend,
    id: i64,
    input: DhcpStaticLeaseInput,
) -> Result<DhcpStaticLeaseView, ApiError> {
    let (mac, ip, hostname) = validate_static(&input)?;
    let mut state = backend.lock();
    if !state.dhcp_static_leases.iter().any(|row| row.id == id) {
        return Err(ApiError::NotFound);
    }
    ensure_unique(&state.dhcp_static_leases, &mac, &ip, Some(id))?;
    let row = state
        .dhcp_static_leases
        .iter_mut()
        .find(|row| row.id == id)
        .ok_or(ApiError::NotFound)?;
    row.mac = mac;
    row.ip = ip;
    row.hostname = hostname;
    Ok(row.clone())
}

pub(super) fn delete_static(backend: &FakeBackend, id: i64) -> Result<(), ApiError> {
    let mut state = backend.lock();
    let before = state.dhcp_static_leases.len();
    state.dhcp_static_leases.retain(|row| row.id != id);
    if state.dhcp_static_leases.len() == before {
        Err(ApiError::NotFound)
    } else {
        Ok(())
    }
}

fn ensure_unique(
    rows: &[DhcpStaticLeaseView],
    mac: &str,
    ip: &str,
    skip_id: Option<i64>,
) -> Result<(), ApiError> {
    if rows
        .iter()
        .any(|row| Some(row.id) != skip_id && (row.mac == mac || row.ip == ip))
    {
        return Err(ApiError::Conflict(
            "static lease already exists for this MAC or IP".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_settings(input: &DhcpSettingsInput) -> Result<DhcpSettingsInput, ApiError> {
    let listen: SocketAddr = input
        .listen
        .trim()
        .parse()
        .map_err(|_| ApiError::Invalid(format!("invalid listen address `{}`", input.listen)))?;
    if !listen.is_ipv4() || listen.port() == 0 {
        return Err(ApiError::Invalid(
            "listen must be an IPv4 address with a non-zero port".into(),
        ));
    }
    if !(60..=604_800).contains(&input.lease_time_secs) {
        return Err(ApiError::Invalid(
            "leaseTimeSecs must be between 60 and 604800".into(),
        ));
    }
    let mask = parse_ip("subnetMask", &input.subnet_mask)?;
    validate_mask(mask)?;
    let mut dns_servers = Vec::new();
    for server in &input.dns_servers {
        dns_servers.push(parse_ip("dnsServers", server)?.to_string());
    }
    let start_raw = input.range_start.trim();
    let end_raw = input.range_end.trim();
    if start_raw.is_empty() != end_raw.is_empty() {
        return Err(ApiError::Invalid(
            "rangeStart and rangeEnd must be set together".into(),
        ));
    }
    let range_start = (!start_raw.is_empty())
        .then(|| parse_ip("rangeStart", start_raw))
        .transpose()?;
    let range_end = (!end_raw.is_empty())
        .then(|| parse_ip("rangeEnd", end_raw))
        .transpose()?;
    let gateway_raw = input.gateway.trim();
    let gateway = (!gateway_raw.is_empty())
        .then(|| parse_ip("gateway", gateway_raw))
        .transpose()?;
    if let (Some(start), Some(end)) = (range_start, range_end) {
        validate_range(start, end, mask, gateway)?;
    }
    if input.enabled && (range_start.is_none() || gateway.is_none()) {
        return Err(ApiError::Invalid(
            "rangeStart, rangeEnd and gateway are required to enable DHCP".into(),
        ));
    }
    Ok(DhcpSettingsInput {
        enabled: input.enabled,
        listen: listen.to_string(),
        range_start: range_start.map(|ip| ip.to_string()).unwrap_or_default(),
        range_end: range_end.map(|ip| ip.to_string()).unwrap_or_default(),
        subnet_mask: mask.to_string(),
        gateway: gateway.map(|ip| ip.to_string()).unwrap_or_default(),
        lease_time_secs: input.lease_time_secs,
        dns_servers,
    })
}

fn parse_ip(field: &str, raw: &str) -> Result<Ipv4Addr, ApiError> {
    let ip: Ipv4Addr = raw
        .trim()
        .parse()
        .map_err(|_| ApiError::Invalid(format!("invalid {field} `{raw}`")))?;
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return Err(ApiError::Invalid(format!(
            "{field} `{ip}` must be a unicast IPv4 address"
        )));
    }
    Ok(ip)
}

fn validate_mask(mask: Ipv4Addr) -> Result<(), ApiError> {
    let bits = u32::from(mask);
    let inverse = !bits;
    let prefix = bits.leading_ones();
    if inverse & inverse.wrapping_add(1) != 0 || !(1..=30).contains(&prefix) {
        return Err(ApiError::Invalid(
            "subnetMask must be a contiguous mask between /1 and /30".into(),
        ));
    }
    Ok(())
}

fn validate_range(
    start: Ipv4Addr,
    end: Ipv4Addr,
    mask: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
) -> Result<(), ApiError> {
    if start > end {
        return Err(ApiError::Invalid(
            "rangeStart must not be greater than rangeEnd".into(),
        ));
    }
    let mask_bits = u32::from(mask);
    let network = u32::from(start) & mask_bits;
    let broadcast = network | !mask_bits;
    if u32::from(end) & mask_bits != network {
        return Err(ApiError::Invalid(
            "rangeStart and rangeEnd must share the subnet mask".into(),
        ));
    }
    if u32::from(start) == network
        || u32::from(start) == broadcast
        || u32::from(end) == network
        || u32::from(end) == broadcast
    {
        return Err(ApiError::Invalid(
            "the DHCP range must not include the network or broadcast address".into(),
        ));
    }
    if let Some(gateway) = gateway {
        let gateway_bits = u32::from(gateway);
        if gateway_bits & mask_bits != network {
            return Err(ApiError::Invalid(
                "gateway must be in the same subnet as subnetMask".into(),
            ));
        }
        if gateway >= start && gateway <= end {
            return Err(ApiError::Invalid(
                "gateway must not be inside the DHCP range".into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_static(
    input: &DhcpStaticLeaseInput,
) -> Result<(String, String, Option<String>), ApiError> {
    let mac = normalize_mac(&input.mac)
        .ok_or_else(|| ApiError::Invalid(format!("invalid MAC address `{}`", input.mac)))?;
    let first = u8::from_str_radix(&mac[..2], 16).unwrap_or(0);
    if first == 0 || first & 1 != 0 {
        return Err(ApiError::Invalid(
            "MAC address must be a non-zero unicast address".into(),
        ));
    }
    let ip = parse_ip("ip", &input.ip)?.to_string();
    let hostname = match input
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(name) => {
            if name.chars().count() > 63
                || name.chars().any(|ch| ch.is_control() || ch.is_whitespace())
            {
                return Err(ApiError::Invalid("invalid hostname".into()));
            }
            Some(name.to_string())
        }
        None => None,
    };
    Ok((mac, ip, hostname))
}

fn normalize_mac(raw: &str) -> Option<String> {
    let hex: Vec<u8> = raw
        .bytes()
        .filter(|byte| *byte != b':' && *byte != b'-')
        .collect();
    if hex.len() != 12 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (index, pair) in hex.chunks(2).enumerate() {
        if index > 0 {
            out.push(':');
        }
        out.push(char::from(pair[0].to_ascii_lowercase()));
        out.push(char::from(pair[1].to_ascii_lowercase()));
    }
    Some(out)
}
