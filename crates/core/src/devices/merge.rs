//! Merge of discovery sources into persistent per-device records.
//!
//! Identity: `mac:<mac>` when a MAC is known (neighbors and leases merge by
//! MAC), otherwise `ip:<ip>`. Client, WireGuard and DNS records merge by the
//! device's chosen IP. Records stay in the map for the process lifetime;
//! devices not seen in a refresh become `online = false`.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use super::types::{
    DNS_ONLINE_WINDOW_SECS, DeviceRecord, DnsActivity, Lease, Neighbor, Observations, ip_key,
    mac_key, normalize_mac,
};

#[derive(Default)]
struct Builder {
    mac: Option<String>,
    ip: Option<IpAddr>,
    hostname: Option<String>,
    interface: Option<String>,
    wireguard: bool,
    wg_name: Option<String>,
    sources: BTreeSet<&'static str>,
    neighbor_online: bool,
    valid_lease: bool,
    lease_expires: Option<i64>,
    client: Option<(i64, String)>,
    dns: Option<DnsActivity>,
    present: bool,
}

impl Builder {
    /// Online: active neighbor, WireGuard peer, valid unexpired lease, or DNS
    /// activity within [`DNS_ONLINE_WINDOW_SECS`].
    fn online(&self, now: i64) -> bool {
        self.neighbor_online
            || self.wireguard
            || self.valid_lease
            || self
                .dns
                .as_ref()
                .is_some_and(|dns| now - dns.last_seen_unix <= DNS_ONLINE_WINDOW_SECS)
    }

    fn last_seen(&self, now: i64) -> Option<i64> {
        if self.present {
            Some(now)
        } else {
            self.dns.as_ref().map(|dns| dns.last_seen_unix)
        }
    }
}

pub fn apply(records: &mut HashMap<String, DeviceRecord>, observations: &Observations, now: i64) {
    let builders = build(observations, now);
    for (key, builder) in &builders {
        upsert(records, key, builder, now);
    }
    for (key, record) in records.iter_mut() {
        if !builders.contains_key(key) {
            record.online = false;
            record.queries_24h = 0;
        }
    }
}

fn build(observations: &Observations, now: i64) -> HashMap<String, Builder> {
    let mut builders: HashMap<String, Builder> = HashMap::new();
    let mut aliases: HashMap<IpAddr, String> = HashMap::new();

    let (neighbor_by_mac, macless_neighbors) = group_neighbors(&observations.neighbors);
    let (lease_by_mac, macless_leases) = group_leases(&observations.leases, now);
    add_mac_devices(&neighbor_by_mac, &lease_by_mac, &mut builders, &mut aliases);
    add_macless_neighbors(&macless_neighbors, &mut builders, &mut aliases);
    add_macless_leases(&macless_leases, &mut builders, &mut aliases);
    attach_clients(&mut builders, &mut aliases, &observations.clients);
    attach_wireguard(&mut builders, &mut aliases, &observations.wg_peers);
    attach_dns(&mut builders, &mut aliases, &observations.dns);
    builders
}

fn add_mac_devices(
    neighbor_by_mac: &HashMap<String, Vec<&Neighbor>>,
    lease_by_mac: &HashMap<String, Vec<&Lease>>,
    builders: &mut HashMap<String, Builder>,
    aliases: &mut HashMap<IpAddr, String>,
) {
    let mut macs: BTreeSet<String> = BTreeSet::new();
    macs.extend(neighbor_by_mac.keys().cloned());
    macs.extend(lease_by_mac.keys().cloned());
    for mac in macs {
        let neighbors = neighbor_by_mac.get(&mac).map(Vec::as_slice).unwrap_or(&[]);
        let leases = lease_by_mac.get(&mac).map(Vec::as_slice).unwrap_or(&[]);
        let key = mac_key(&mac);
        let builder = mac_builder(&mac, neighbors, leases);
        for neighbor in neighbors {
            aliases.entry(neighbor.ip).or_insert_with(|| key.clone());
        }
        for lease in leases {
            aliases.entry(lease.ip).or_insert_with(|| key.clone());
        }
        builders.insert(key, builder);
    }
}

fn add_macless_neighbors(
    neighbors: &[&Neighbor],
    builders: &mut HashMap<String, Builder>,
    aliases: &mut HashMap<IpAddr, String>,
) {
    for neighbor in neighbors {
        let key = aliases
            .get(&neighbor.ip)
            .cloned()
            .unwrap_or_else(|| ip_key(neighbor.ip));
        let builder = builders.entry(key.clone()).or_insert_with(|| Builder {
            ip: Some(neighbor.ip),
            ..Builder::default()
        });
        builder.ip.get_or_insert(neighbor.ip);
        builder.sources.insert("neighbor");
        builder.neighbor_online |= neighbor.online;
        builder.present = true;
        if builder.interface.is_none() {
            builder.interface = neighbor.interface.clone();
        }
        aliases.insert(neighbor.ip, key);
    }
}

fn add_macless_leases(
    leases: &[&Lease],
    builders: &mut HashMap<String, Builder>,
    aliases: &mut HashMap<IpAddr, String>,
) {
    for lease in leases {
        let key = aliases
            .get(&lease.ip)
            .cloned()
            .unwrap_or_else(|| ip_key(lease.ip));
        let builder = builders.entry(key.clone()).or_insert_with(|| Builder {
            ip: Some(lease.ip),
            ..Builder::default()
        });
        builder.ip.get_or_insert(lease.ip);
        builder.sources.insert("dhcp");
        builder.valid_lease = true;
        builder.present = true;
        if builder.hostname.is_none() {
            builder.hostname = clean_hostname(lease.hostname.as_deref());
        }
        if builder.lease_expires.is_none() {
            builder.lease_expires = lease.expires_unix;
        }
        aliases.insert(lease.ip, key);
    }
}

type Grouped<'a> = (HashMap<String, Vec<&'a Neighbor>>, Vec<&'a Neighbor>);

fn group_neighbors(neighbors: &[Neighbor]) -> Grouped<'_> {
    let mut by_mac: HashMap<String, Vec<&Neighbor>> = HashMap::new();
    let mut macless = Vec::new();
    for neighbor in neighbors {
        match neighbor.mac.as_deref().and_then(normalize_mac) {
            Some(mac) => by_mac.entry(mac).or_default().push(neighbor),
            None => macless.push(neighbor),
        }
    }
    (by_mac, macless)
}

fn group_leases(leases: &[Lease], now: i64) -> (HashMap<String, Vec<&Lease>>, Vec<&Lease>) {
    let mut by_mac: HashMap<String, Vec<&Lease>> = HashMap::new();
    let mut macless = Vec::new();
    for lease in leases {
        if lease.expires_unix.is_some_and(|expires| expires <= now) {
            continue;
        }
        match lease.mac.as_deref().and_then(normalize_mac) {
            Some(mac) => by_mac.entry(mac).or_default().push(lease),
            None => macless.push(lease),
        }
    }
    (by_mac, macless)
}

fn mac_builder(mac: &str, neighbors: &[&Neighbor], leases: &[&Lease]) -> Builder {
    // Prefer a currently online neighbor IP, then any neighbor IP, then a lease.
    let ip = neighbors
        .iter()
        .find(|neighbor| neighbor.online)
        .or_else(|| neighbors.first())
        .map(|neighbor| neighbor.ip)
        .or_else(|| leases.first().map(|lease| lease.ip));
    let interface = neighbors
        .iter()
        .find(|neighbor| Some(neighbor.ip) == ip)
        .or_else(|| neighbors.first())
        .and_then(|neighbor| neighbor.interface.clone());
    let hostname = leases
        .iter()
        .find(|lease| Some(lease.ip) == ip)
        .or_else(|| leases.first())
        .and_then(|lease| clean_hostname(lease.hostname.as_deref()));
    let lease_expires = leases
        .iter()
        .find(|lease| Some(lease.ip) == ip && lease.expires_unix.is_some())
        .or_else(|| leases.iter().find(|lease| lease.expires_unix.is_some()))
        .and_then(|lease| lease.expires_unix);

    let mut builder = Builder {
        mac: Some(mac.to_string()),
        ip,
        hostname,
        interface,
        lease_expires,
        ..Builder::default()
    };
    for neighbor in neighbors {
        builder.sources.insert("neighbor");
        builder.neighbor_online |= neighbor.online;
        builder.present = true;
    }
    for _ in leases {
        builder.sources.insert("dhcp");
        builder.valid_lease = true;
        builder.present = true;
    }
    builder
}

fn clean_hostname(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

fn attach_clients(
    builders: &mut HashMap<String, Builder>,
    aliases: &mut HashMap<IpAddr, String>,
    clients: &[super::types::ClientRecord],
) {
    for client in clients {
        let key = aliases
            .get(&client.ip)
            .cloned()
            .unwrap_or_else(|| ip_key(client.ip));
        let builder = builders.entry(key.clone()).or_insert_with(|| Builder {
            ip: Some(client.ip),
            ..Builder::default()
        });
        builder.ip.get_or_insert(client.ip);
        builder.client = Some((client.id, client.name.clone()));
        builder.sources.insert("client");
        builder.present = true;
        aliases.insert(client.ip, key);
    }
}

fn attach_wireguard(
    builders: &mut HashMap<String, Builder>,
    aliases: &mut HashMap<IpAddr, String>,
    peers: &[super::types::WgPeer],
) {
    for peer in peers {
        let key = aliases
            .get(&peer.ip)
            .cloned()
            .unwrap_or_else(|| ip_key(peer.ip));
        let builder = builders.entry(key.clone()).or_insert_with(|| Builder {
            ip: Some(peer.ip),
            ..Builder::default()
        });
        builder.ip.get_or_insert(peer.ip);
        builder.wireguard = true;
        builder.wg_name = Some(peer.name.clone());
        builder.sources.insert("wireguard");
        builder.present = true;
        aliases.insert(peer.ip, key);
    }
}

fn attach_dns(
    builders: &mut HashMap<String, Builder>,
    aliases: &mut HashMap<IpAddr, String>,
    activities: &[DnsActivity],
) {
    for activity in activities {
        if let Some(key) = aliases.get(&activity.ip) {
            let Some(builder) = builders.get_mut(key) else {
                continue;
            };
            // MAC devices count queries for their current IP only.
            if builder.mac.is_some() && builder.ip != Some(activity.ip) {
                continue;
            }
            attach_dns_activity(builder, activity);
            continue;
        }
        let key = ip_key(activity.ip);
        let builder = builders.entry(key.clone()).or_insert_with(|| Builder {
            ip: Some(activity.ip),
            ..Builder::default()
        });
        builder.ip.get_or_insert(activity.ip);
        attach_dns_activity(builder, activity);
        aliases.insert(activity.ip, key);
    }
}

fn attach_dns_activity(builder: &mut Builder, activity: &DnsActivity) {
    builder.sources.insert("dns");
    builder.dns = Some(activity.clone());
}

fn upsert(records: &mut HashMap<String, DeviceRecord>, key: &str, builder: &Builder, now: i64) {
    let last_seen = builder.last_seen(now);
    let first_seen = last_seen.map_or(now, |ts| now.min(ts));
    let entry = records
        .entry(key.to_string())
        .or_insert_with(|| DeviceRecord {
            key: key.to_string(),
            mac: builder.mac.clone(),
            ip: builder.ip,
            hostname: None,
            interface: None,
            connection: "lan".to_string(),
            sources: BTreeSet::new(),
            first_seen_unix: first_seen,
            last_seen_unix: None,
            online: false,
            queries_24h: 0,
            lease_expires_unix: None,
            client_id: None,
            client_name: None,
            wireguard_peer_name: None,
        });
    if builder.mac.is_some() {
        entry.mac = builder.mac.clone();
    }
    if builder.ip.is_some() {
        entry.ip = builder.ip;
    }
    if builder.hostname.is_some() {
        entry.hostname = builder.hostname.clone();
    }
    if builder.interface.is_some() {
        entry.interface = builder.interface.clone();
    }
    if builder.wireguard {
        entry.connection = "wireguard".to_string();
        entry.wireguard_peer_name = builder.wg_name.clone();
    }
    entry
        .sources
        .extend(builder.sources.iter().map(|source| source.to_string()));
    if builder.lease_expires.is_some() {
        entry.lease_expires_unix = builder.lease_expires;
    }
    entry.client_id = builder.client.as_ref().map(|(id, _)| *id);
    entry.client_name = builder.client.as_ref().map(|(_, name)| name.clone());
    entry.online = builder.online(now);
    entry.queries_24h = builder.dns.as_ref().map_or(0, |dns| dns.queries_24h);
    if let Some(ts) = last_seen {
        entry.last_seen_unix = Some(entry.last_seen_unix.map_or(ts, |prev| prev.max(ts)));
    }
}
