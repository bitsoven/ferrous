//! Source records and the merged per-device record kept in memory.

use std::collections::BTreeSet;
use std::net::IpAddr;

use ferrous_api::DEVICE_TYPES;

/// DNS-only devices (and dns presence) count as online within this window.
pub const DNS_ONLINE_WINDOW_SECS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub ip: IpAddr,
    pub mac: Option<String>,
    pub interface: Option<String>,
    /// Kernel neighbor state counts as active (reachable/stale/delay/probe).
    pub online: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub ip: IpAddr,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    /// `None` means an infinite lease.
    pub expires_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRecord {
    pub id: i64,
    pub name: String,
    pub ip: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeer {
    pub name: String,
    pub ip: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsActivity {
    pub ip: IpAddr,
    pub queries_24h: u64,
    pub last_seen_unix: i64,
}

#[derive(Debug, Default)]
pub struct Observations {
    pub neighbors: Vec<Neighbor>,
    pub leases: Vec<Lease>,
    pub clients: Vec<ClientRecord>,
    pub wg_peers: Vec<WgPeer>,
    pub dns: Vec<DnsActivity>,
}

/// In-memory inventory entry; kept for the process lifetime so offline devices
/// stay visible.
#[derive(Debug, Clone)]
pub struct DeviceRecord {
    pub key: String,
    pub mac: Option<String>,
    pub ip: Option<IpAddr>,
    pub hostname: Option<String>,
    pub interface: Option<String>,
    pub connection: String,
    pub sources: BTreeSet<String>,
    pub first_seen_unix: i64,
    pub last_seen_unix: Option<i64>,
    pub online: bool,
    pub queries_24h: u64,
    pub lease_expires_unix: Option<i64>,
    pub client_id: Option<i64>,
    pub client_name: Option<String>,
    pub wireguard_peer_name: Option<String>,
}

/// Lowercase colon-separated MAC, or `None` when `raw` is not a 6-byte MAC.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let hex: Vec<u8> = raw
        .bytes()
        .filter(|byte| *byte != b':' && *byte != b'-')
        .collect();
    if hex.len() != 12 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = String::with_capacity(17);
    for index in 0..6 {
        if index > 0 {
            out.push(':');
        }
        out.push(char::from(hex[index * 2].to_ascii_lowercase()));
        out.push(char::from(hex[index * 2 + 1].to_ascii_lowercase()));
    }
    Some(out)
}

pub fn mac_key(mac: &str) -> String {
    format!("mac:{mac}")
}

pub fn ip_key(ip: IpAddr) -> String {
    format!("ip:{ip}")
}

pub fn is_valid_device_type(raw: &str) -> bool {
    DEVICE_TYPES.contains(&raw)
}

const CONSOLE: &[&str] = &["playstation", "xbox", "nintendo"];
const PRINTER: &[&str] = &[
    "printer", "eprint", "canon", "epson", "brother", "xerox", "lexmark", "ricoh",
];
const TV: &[&str] = &[
    "bravia",
    "chromecast",
    "roku",
    "appletv",
    "apple tv",
    "fire tv",
    "smarttv",
    "androidtv",
    "television",
    " tv",
    "tv-",
    "-tv",
    "tv ",
];
const SPEAKER: &[&str] = &["sonos", "speaker", "homepod", "alexa", "soundbar"];
const TABLET: &[&str] = &["ipad", "tablet", "kindle"];
const PHONE: &[&str] = &[
    "iphone", "android", "phone", "pixel", "galaxy", "oneplus", "xiaomi", "redmi", "huawei",
];
const LAPTOP: &[&str] = &["laptop", "macbook", "notebook", "thinkpad", "chromebook"];
const DESKTOP: &[&str] = &["desktop", "imac", "macmini", "mac mini", "workstation"];
const ROUTER: &[&str] = &[
    "router", "gateway", "fritz", "openwrt", "unifi", "ubiquiti", "netgear", "tp-link", "mikrotik",
];
const SERVER: &[&str] = &["server", "nas", "synology", "qnap", "proxmox", "truenas"];
const IOT: &[&str] = &[
    "espressif",
    "shelly",
    "tasmota",
    "tuya",
    "sonoff",
    "esp32",
    "esp8266",
    "sensor",
    "thermostat",
    "camera",
    "smart",
];

const TYPE_KEYWORDS: &[(&str, &[&str])] = &[
    ("console", CONSOLE),
    ("printer", PRINTER),
    ("tv", TV),
    ("speaker", SPEAKER),
    ("tablet", TABLET),
    ("phone", PHONE),
    ("laptop", LAPTOP),
    ("desktop", DESKTOP),
    ("router", ROUTER),
    ("server", SERVER),
    ("iot", IOT),
];

/// Best-effort device type from hostname, vendor and WireGuard peer name.
pub fn classify(
    hostname: Option<&str>,
    vendor: Option<&str>,
    peer_name: Option<&str>,
) -> &'static str {
    let text = format!(
        "{} {} {}",
        hostname.unwrap_or_default(),
        vendor.unwrap_or_default(),
        peer_name.unwrap_or_default()
    )
    .to_ascii_lowercase();
    TYPE_KEYWORDS
        .iter()
        .find(|(_, words)| words.iter().any(|word| text.contains(word)))
        .map_or("other", |(device_type, _)| device_type)
}
