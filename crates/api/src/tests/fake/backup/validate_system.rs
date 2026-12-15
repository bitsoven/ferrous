//! Fake-backend validation for blocking, DHCP and device sections.

use std::collections::HashSet;

use crate::{
    ApiError, BackupBlocking, BackupDevice, BackupDhcp, BackupStaticLease, BlockingView,
    DEVICE_TYPES, DhcpSettingsInput, DhcpStaticLeaseInput,
};

use super::super::dhcp;

type BackupDhcpSettings = crate::BackupDhcpSettings;

pub(super) fn prepare_blocking(raw: &BackupBlocking) -> Result<BlockingView, ApiError> {
    let mode = raw.mode.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "default" | "nxdomain" | "refused" | "custom") {
        return Err(ApiError::Invalid(format!(
            "invalid blocking mode `{}`",
            raw.mode
        )));
    }
    let ipv4 = parse_optional_ip::<std::net::Ipv4Addr>(raw.ipv4.as_deref(), "ipv4")?;
    let ipv6 = parse_optional_ip::<std::net::Ipv6Addr>(raw.ipv6.as_deref(), "ipv6")?;
    if mode == "custom" && (ipv4.is_none() || ipv6.is_none()) {
        return Err(ApiError::Invalid(
            "custom blocking mode requires both ipv4 and ipv6".into(),
        ));
    }
    Ok(BlockingView { mode, ipv4, ipv6 })
}

fn parse_optional_ip<T: std::str::FromStr + ToString>(
    raw: Option<&str>,
    field: &str,
) -> Result<Option<String>, ApiError> {
    raw.map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<T>()
                .map(|ip| ip.to_string())
                .map_err(|_| ApiError::Invalid(format!("invalid {field} `{value}`")))
        })
        .transpose()
}

pub(super) fn prepare_dhcp(
    raw: &BackupDhcp,
) -> Result<(BackupDhcpSettings, Vec<BackupStaticLease>), ApiError> {
    let normalized = dhcp::validate_settings(&DhcpSettingsInput {
        enabled: raw.settings.enabled,
        listen: raw.settings.listen.clone(),
        range_start: raw.settings.range_start.clone(),
        range_end: raw.settings.range_end.clone(),
        subnet_mask: raw.settings.subnet_mask.clone(),
        gateway: raw.settings.gateway.clone(),
        lease_time_secs: raw.settings.lease_time_secs,
        dns_servers: raw.settings.dns_servers.clone(),
    })?;
    let mut macs = HashSet::new();
    let mut ips = HashSet::new();
    let mut leases = Vec::with_capacity(raw.static_leases.len());
    for lease in &raw.static_leases {
        let (mac, ip, hostname) = dhcp::validate_static(&DhcpStaticLeaseInput {
            mac: lease.mac.clone(),
            ip: lease.ip.clone(),
            hostname: lease.hostname.clone(),
        })?;
        if !macs.insert(mac.clone()) || !ips.insert(ip.clone()) {
            return Err(ApiError::Invalid("duplicate static lease MAC or IP".into()));
        }
        leases.push(BackupStaticLease { mac, ip, hostname });
    }
    Ok((
        BackupDhcpSettings {
            enabled: normalized.enabled,
            listen: normalized.listen,
            range_start: normalized.range_start,
            range_end: normalized.range_end,
            subnet_mask: normalized.subnet_mask,
            gateway: normalized.gateway,
            lease_time_secs: normalized.lease_time_secs,
            dns_servers: normalized.dns_servers,
        },
        leases,
    ))
}

pub(super) fn prepare_devices(raw: Vec<BackupDevice>) -> Result<Vec<BackupDevice>, ApiError> {
    let mut keys = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for device in raw {
        let key = device.key.trim();
        if key.is_empty() || !keys.insert(key.to_string()) {
            return Err(ApiError::Invalid("bad or duplicate device key".into()));
        }
        let label = prepare_label(device.label)?;
        let device_type = prepare_device_type(device.device_type)?;
        if label.is_none() && device_type.is_none() {
            return Err(ApiError::Invalid(
                "device override must set label or deviceType".into(),
            ));
        }
        out.push(BackupDevice {
            key: key.to_string(),
            label,
            device_type,
        });
    }
    Ok(out)
}

fn prepare_label(raw: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.chars().count() > 80 {
        return Err(ApiError::Invalid("device label too long".into()));
    }
    Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
}

fn prepare_device_type(raw: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if !DEVICE_TYPES.contains(&trimmed) {
        return Err(ApiError::Invalid(format!(
            "unknown device type `{trimmed}`"
        )));
    }
    Ok(Some(trimmed.to_string()))
}
