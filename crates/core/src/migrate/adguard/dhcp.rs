//! AdGuard DHCPv4 settings and static reservations.

use std::net::Ipv4Addr;

use serde_json::{Map, Value};

use crate::dhcp::{DhcpSettings, validate_static_lease};
use crate::error::Result;
use crate::migrate::Importer;
use crate::state::DhcpSettingsRow;

use super::value::{
    MAX_ENTRIES, Skipped, as_object, bool_field, get, has_key, string_field, truncate, u64_field,
};

const LABEL: &str = "AdGuard Home dhcp";

pub(super) fn import_dhcp(imp: &mut Importer<'_>, root: &Map<String, Value>) -> Result<()> {
    let Some(value) = get(root, "dhcp") else {
        return Ok(());
    };
    let Some(map) = as_object(value) else {
        imp.warn(format!("{LABEL}: not a mapping; ignored"));
        return Ok(());
    };
    import_static_leases(imp, map)?;
    import_settings(imp, map)?;
    warn_unsupported(imp, map);
    Ok(())
}

// Single loop reports every invalid reservation with its index before continuing.
fn import_static_leases(imp: &mut Importer<'_>, map: &Map<String, Value>) -> Result<()> {
    let Some(value) = get(map, "static_leases") else {
        return Ok(());
    };
    let Some(items) = value.as_array() else {
        imp.warn(format!("{LABEL}: `static_leases` is not a list; ignored"));
        return Ok(());
    };
    if items.len() > MAX_ENTRIES {
        imp.warn(format!(
            "{LABEL}: `static_leases` has {} entries; only the first {MAX_ENTRIES} were read",
            items.len()
        ));
    }
    let mut invalid = Skipped::default();
    for (index, item) in items.iter().take(MAX_ENTRIES).enumerate() {
        let Some(entry) = as_object(item) else {
            invalid.push(format!("#{}", index + 1));
            continue;
        };
        let Some(mac) = entry.get("mac").and_then(Value::as_str) else {
            invalid.push(format!("#{}: missing mac", index + 1));
            continue;
        };
        let Some(ip) = entry.get("ip").and_then(Value::as_str) else {
            invalid.push(format!("#{}: missing ip", index + 1));
            continue;
        };
        let hostname = match entry.get("hostname") {
            None | Some(Value::Null) => None,
            Some(Value::String(name)) => Some(name.as_str()),
            Some(_) => {
                invalid.push(format!("#{}: hostname is not a string", index + 1));
                continue;
            }
        };
        match validate_static_lease(mac, ip, hostname) {
            Ok((mac, ip, hostname)) => {
                match imp
                    .store
                    .insert_dhcp_static_lease(&mac, ip, hostname.as_deref())
                {
                    Ok(_) => imp.report.static_leases_added += 1,
                    Err(crate::error::Error::Conflict(_)) => imp.report.static_leases_skipped += 1,
                    Err(err) => return Err(err),
                }
            }
            Err(err) => invalid.push(format!(
                "{} {}: {}",
                truncate(mac, 32),
                truncate(ip, 32),
                truncate(&err, 60)
            )),
        }
    }
    invalid.warn(
        imp,
        &format!("{LABEL}.static_leases"),
        "reservation",
        "reservations",
        "invalid, not imported",
    );
    Ok(())
}

// Merges v4 fields and legacy aliases onto the saved row before one validation/save.
fn import_settings(imp: &mut Importer<'_>, map: &Map<String, Value>) -> Result<()> {
    let v4_value = get(map, "dhcpv4").or_else(|| get(map, "ipv4_conf"));
    let v4_map = match v4_value {
        Some(value) => match as_object(value) {
            Some(map) => Some(map),
            None => {
                imp.warn(format!("{LABEL}: DHCPv4 section is not a mapping; ignored"));
                None
            }
        },
        None => None,
    };
    let v4_fields = [
        "gateway_ip",
        "subnet_mask",
        "range_start",
        "range_end",
        "lease_duration",
    ];
    let has_v4 = v4_map.is_some_and(|m| v4_fields.iter().any(|key| has_key(m, key)));
    let has_dns = has_key(map, "v4_dns_servers")
        || has_key(map, "dns_servers")
        || v4_map.is_some_and(|m| has_key(m, "dns_servers") || has_key(m, "v4_dns_servers"));
    let has_enabled = has_key(map, "enabled");
    if !has_v4 && !has_dns && !has_enabled {
        return Ok(());
    }
    let mut row = imp.store.dhcp_settings_row()?;
    let mut applied = false;
    if let Some(enabled) = bool_field(imp, LABEL, map, "enabled") {
        row.enabled = enabled;
        applied = true;
    }
    if let Some(v4) = v4_map {
        applied |= apply_v4_fields(imp, v4, &mut row);
        if get(v4, "options")
            .is_some_and(|value| value.as_array().is_none_or(|items| !items.is_empty()))
        {
            imp.warn(format!("{LABEL}: `dhcpv4.options` not imported"));
        }
    }
    if let Some(dns) = dns_servers_field(imp, map, v4_map) {
        row.dns_servers = dns;
        applied = true;
    }
    if !applied {
        return Ok(());
    }
    match DhcpSettings::from_row(&row) {
        Ok(settings) => {
            imp.store.save_dhcp_settings_row(&settings.to_row())?;
            imp.report.dhcp_settings_imported = true;
        }
        Err(err) => imp.warn(format!(
            "{LABEL}: settings not imported ({})",
            truncate(&err.to_string(), 160)
        )),
    }
    Ok(())
}

fn apply_v4_fields(
    imp: &mut Importer<'_>,
    v4: &Map<String, Value>,
    row: &mut DhcpSettingsRow,
) -> bool {
    let mut applied = false;
    if let Some(value) = string_field(imp, LABEL, v4, "range_start") {
        row.range_start = value;
        applied = true;
    }
    if let Some(value) = string_field(imp, LABEL, v4, "range_end") {
        row.range_end = value;
        applied = true;
    }
    if let Some(value) = string_field(imp, LABEL, v4, "subnet_mask") {
        row.subnet_mask = value;
        applied = true;
    }
    if let Some(value) = string_field(imp, LABEL, v4, "gateway_ip") {
        row.gateway = value;
        applied = true;
    }
    if let Some(value) = u64_field(imp, LABEL, v4, "lease_duration") {
        match u32::try_from(value) {
            Ok(secs) => {
                row.lease_time_secs = secs;
                applied = true;
            }
            Err(_) => imp.warn(format!(
                "{LABEL}: `lease_duration` {value} is too large; ignored"
            )),
        }
    }
    applied
}

// Accepts nested, legacy top-level and comma-separated DNS server forms in one place.
fn dns_servers_field(
    imp: &mut Importer<'_>,
    map: &Map<String, Value>,
    v4: Option<&Map<String, Value>>,
) -> Option<String> {
    let (key, value) = if let Some(value) = v4.and_then(|m| get(m, "dns_servers")) {
        ("dhcpv4.dns_servers", value)
    } else if let Some(value) = get(map, "v4_dns_servers") {
        ("v4_dns_servers", value)
    } else {
        let value = get(map, "dns_servers")?;
        ("dns_servers", value)
    };
    let raw: Vec<String> = match value {
        Value::String(text) => text
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect(),
        Value::Array(items) => {
            let mut out = Vec::new();
            let mut bad = Skipped::default();
            for item in items.iter().take(MAX_ENTRIES) {
                match item.as_str() {
                    Some(text) if !text.trim().is_empty() => out.push(text.trim().to_owned()),
                    Some(_) => {}
                    None => bad.push("non-string DNS server"),
                }
            }
            bad.warn(
                imp,
                &format!("{LABEL}.{key}"),
                "entry",
                "entries",
                "ignored",
            );
            out
        }
        _ => {
            imp.warn(format!(
                "{LABEL}: `{key}` is not a list of strings; ignored"
            ));
            return None;
        }
    };
    let raw_count = raw.len();
    let mut valid = Vec::new();
    let mut bad = Skipped::default();
    for entry in raw {
        match entry.parse::<Ipv4Addr>() {
            Ok(ip) if !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast() => {
                if !valid.contains(&ip.to_string()) {
                    valid.push(ip.to_string());
                }
            }
            _ => bad.push(entry),
        }
    }
    bad.warn(
        imp,
        &format!("{LABEL}.{key}"),
        "DNS server",
        "DNS servers",
        "invalid, ignored",
    );
    if raw_count > 0 && valid.is_empty() {
        return None;
    }
    Some(valid.join(","))
}

fn warn_unsupported(imp: &mut Importer<'_>, map: &Map<String, Value>) {
    for key in ["dhcpv6", "ipv6_conf"] {
        if let Some(value) = get(map, key)
            && v6_configured(value)
        {
            imp.warn(format!("{LABEL}: IPv6 DHCP configuration not imported"));
            break;
        }
    }
    if let Some(interface) = string_field(imp, LABEL, map, "interface_name")
        && !interface.is_empty()
    {
        imp.warn(format!(
            "{LABEL}: `interface_name` not imported; listen address left unchanged"
        ));
    }
    if let Some(domain) = string_field(imp, LABEL, map, "local_domain_name")
        && !domain.is_empty()
        && domain != "lan"
    {
        imp.warn(format!("{LABEL}: `local_domain_name` not imported"));
    }
}

fn v6_configured(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            get(map, "range_start")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.trim().is_empty())
                || get(map, "ra_slaac_only").and_then(Value::as_bool) == Some(true)
                || get(map, "ra_allow_slaac").and_then(Value::as_bool) == Some(true)
                || get(map, "enabled").and_then(Value::as_bool) == Some(true)
        }
        Value::String(text) => !text.trim().is_empty(),
        other => other.as_bool() == Some(true),
    }
}
