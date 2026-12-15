//! Tolerant DHCP lease file parsers: dnsmasq, ISC dhcpd and Kea CSV.
//!
//! Bad lines are skipped (debug-logged); a malformed lease never aborts the
//! rest of the file. Unexpired leases only (`None` expiry means infinite).

use std::net::IpAddr;
use std::path::PathBuf;

use super::types::{Lease, normalize_mac};

pub const DEFAULT_PATHS: &[&str] = &[
    "/var/lib/misc/dnsmasq.leases",
    "/var/lib/dhcp/dhcpd.leases",
    "/var/lib/kea/kea-leases4.csv",
];

pub fn default_paths() -> Vec<PathBuf> {
    DEFAULT_PATHS.iter().map(PathBuf::from).collect()
}

/// Reads existing lease files, returning leases that have not expired at `now`.
pub fn read_leases(paths: &[PathBuf], now: i64) -> Vec<Lease> {
    let mut leases = Vec::new();
    for path in paths {
        if !path.is_file() {
            continue;
        }
        match std::fs::read_to_string(path) {
            Ok(content) => leases.extend(parse_file(&content, now)),
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "cannot read dhcp lease file");
            }
        }
    }
    leases
}

/// Detects the format from content and drops leases expired at `now`.
pub fn parse_file(content: &str, now: i64) -> Vec<Lease> {
    let parsed = match detect(content) {
        Format::Dnsmasq => parse_dnsmasq(content),
        Format::Isc => parse_isc(content),
        Format::Kea => parse_kea(content),
    };
    parsed
        .into_iter()
        .filter(|lease| lease.expires_unix.is_none_or(|expires| expires > now))
        .collect()
}

enum Format {
    Dnsmasq,
    Isc,
    Kea,
}

fn detect(content: &str) -> Format {
    let has_isc_block = content.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("lease ") && trimmed.ends_with('{')
    });
    if has_isc_block {
        return Format::Isc;
    }
    let header = content
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .unwrap_or_default()
        .to_ascii_lowercase();
    if header.contains("address") && header.contains("hwaddr") {
        Format::Kea
    } else {
        Format::Dnsmasq
    }
}

pub fn parse_dnsmasq(content: &str) -> Vec<Lease> {
    content.lines().filter_map(parse_dnsmasq_line).collect()
}

fn parse_dnsmasq_line(line: &str) -> Option<Lease> {
    let mut fields = line.split_whitespace();
    let expiry = fields.next()?;
    let expiry: i64 = match expiry.parse() {
        Ok(value) => value,
        Err(_) => {
            tracing::debug!(line, "skipping malformed dnsmasq lease line");
            return None;
        }
    };
    let mac_field = fields.next()?;
    let ip = match fields.next()?.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => {
            tracing::debug!(line, "skipping malformed dnsmasq lease line");
            return None;
        }
    };
    let host_field = fields.next()?;
    let mac = if mac_field == "*" {
        None
    } else {
        match normalize_mac(mac_field) {
            Some(mac) => Some(mac),
            None => {
                tracing::debug!(line, "skipping malformed dnsmasq lease line");
                return None;
            }
        }
    };
    let hostname = (host_field != "*" && !host_field.is_empty()).then(|| host_field.to_string());
    Some(Lease {
        ip,
        mac,
        hostname,
        expires_unix: (expiry > 0).then_some(expiry),
    })
}

pub fn parse_isc(content: &str) -> Vec<Lease> {
    let mut leases = Vec::new();
    let mut current: Option<IscLease> = None;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("lease ") {
            current = parse_isc_header(rest).map(|ip| IscLease {
                ip: Some(ip),
                ..IscLease::default()
            });
            continue;
        }
        let Some(lease) = current.as_mut() else {
            continue;
        };
        if line.starts_with('}') {
            if let Some(finished) = current.take().and_then(IscLease::finish) {
                leases.push(finished);
            }
            continue;
        }
        lease.apply(line);
    }
    leases
}

#[derive(Default)]
struct IscLease {
    ip: Option<IpAddr>,
    mac: Option<String>,
    hostname: Option<String>,
    expires_unix: Option<i64>,
    state: Option<String>,
}

impl IscLease {
    fn apply(&mut self, line: &str) {
        let body = line.trim_end_matches(';').trim();
        if let Some(rest) = body.strip_prefix("ends ") {
            let rest = rest.trim();
            if rest != "never" {
                self.expires_unix = parse_isc_time(rest);
            }
        } else if let Some(rest) = body.strip_prefix("hardware ethernet ") {
            self.mac = normalize_mac(rest.trim());
        } else if let Some(rest) = body.strip_prefix("client-hostname ") {
            let name = rest.trim().trim_matches('"');
            if !name.is_empty() {
                self.hostname = Some(name.to_string());
            }
        } else if let Some(rest) = body.strip_prefix("binding state ") {
            self.state = Some(rest.trim().to_ascii_lowercase());
        }
    }

    fn finish(self) -> Option<Lease> {
        if matches!(self.state.as_deref(), Some("free" | "abandoned" | "backup")) {
            return None;
        }
        Some(Lease {
            ip: self.ip?,
            mac: self.mac,
            hostname: self.hostname,
            expires_unix: self.expires_unix,
        })
    }
}

fn parse_isc_header(rest: &str) -> Option<IpAddr> {
    let ip = rest.split_whitespace().next()?;
    ip.parse().ok()
}

fn parse_isc_time(text: &str) -> Option<i64> {
    let mut parts = text.split_whitespace();
    parts.next()?; // weekday number
    let date = parts.next()?;
    let time = parts.next()?;
    let naive =
        chrono::NaiveDateTime::parse_from_str(&format!("{date} {time}"), "%Y/%m/%d %H:%M:%S")
            .ok()?;
    Some(naive.and_utc().timestamp())
}

struct KeaColumns {
    addr: usize,
    hw: usize,
    expire: Option<usize>,
    host: Option<usize>,
    state: Option<usize>,
}

pub fn parse_kea(content: &str) -> Vec<Lease> {
    let mut lines = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let Some(header_line) = lines.next() else {
        return Vec::new();
    };
    let Some(columns) = kea_columns(header_line) else {
        return Vec::new();
    };
    lines
        .filter_map(|line| parse_kea_row(line, &columns))
        .collect()
}

fn kea_columns(header_line: &str) -> Option<KeaColumns> {
    let header: Vec<String> = split_csv_line(header_line)
        .into_iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    let find = |name: &str| header.iter().position(|column| column == name);
    Some(KeaColumns {
        addr: find("address")?,
        hw: find("hwaddr")?,
        expire: find("expire"),
        host: find("hostname"),
        state: find("state"),
    })
}

fn parse_kea_row(line: &str, columns: &KeaColumns) -> Option<Lease> {
    let fields = split_csv_line(line);
    let ip = fields
        .get(columns.addr)
        .and_then(|value| value.trim().parse::<IpAddr>().ok());
    let Some(ip) = ip else {
        tracing::debug!(line, "skipping malformed kea lease line");
        return None;
    };
    if columns
        .state
        .and_then(|col| fields.get(col))
        .is_some_and(|state| matches!(state.trim(), "1" | "2"))
    {
        return None;
    }
    let expires_unix = match columns.expire {
        Some(col) => match fields
            .get(col)
            .and_then(|value| value.trim().parse::<i64>().ok())
        {
            Some(expiry) => Some(expiry),
            None => {
                tracing::debug!(line, "skipping malformed kea lease line");
                return None;
            }
        },
        None => None,
    };
    let mac = fields
        .get(columns.hw)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .and_then(normalize_mac);
    let hostname = columns
        .host
        .and_then(|col| fields.get(col))
        .map(|value| value.trim().trim_matches('"'))
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    Some(Lease {
        ip,
        mac,
        hostname,
        expires_unix,
    })
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => fields.push(std::mem::take(&mut current)),
            _ => current.push(ch),
        }
    }
    fields.push(current);
    fields
}
