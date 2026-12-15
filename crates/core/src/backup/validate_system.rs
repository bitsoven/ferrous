//! Validation for the remaining backup sections: blocking, rewrites, DNS,
//! DHCP, query-log settings and device overrides.

use std::collections::HashSet;

use ferrous_api::{
    BackupBlocking, BackupDevice, BackupDhcp, BackupQueryLog, BackupRewrite, DEVICE_TYPES,
    DhcpSettingsInput, DnsSettingsView,
};

use super::config_error;
use super::types::{ValidDevice, ValidRewrite, ValidStaticLease};
use crate::blocking::BlockingSettings;
use crate::dhcp::DhcpSettings;
use crate::error::{Error, Result};
use crate::querylog_settings::QueryLogSettings;

const MAX_DEVICE_KEY_CHARS: usize = 200;
const MAX_DEVICE_LABEL_CHARS: usize = 80;

pub(super) struct SystemValid {
    pub blocking: BlockingSettings,
    pub rewrites: Vec<ValidRewrite>,
    pub safe_search_enabled: bool,
    pub dns_json: String,
    pub dhcp: DhcpSettings,
    pub static_leases: Vec<ValidStaticLease>,
    pub query_log: QueryLogSettings,
    pub devices: Vec<ValidDevice>,
}

pub(super) struct SystemSections {
    pub blocking: BackupBlocking,
    pub rewrites: Vec<BackupRewrite>,
    pub safe_search_enabled: bool,
    pub dns: DnsSettingsView,
    pub dhcp: BackupDhcp,
    pub query_log: BackupQueryLog,
    pub devices: Vec<BackupDevice>,
}

pub(super) fn validate_system(sections: SystemSections) -> Result<SystemValid> {
    let blocking = BlockingSettings::from_parts(
        &sections.blocking.mode,
        sections.blocking.ipv4.as_deref(),
        sections.blocking.ipv6.as_deref(),
    )
    .map_err(Error::Config)?;
    let rewrites = validate_rewrites(sections.rewrites)?;
    let dns_json = validate_dns(sections.dns)?;
    let (dhcp, static_leases) = validate_dhcp(&sections.dhcp)?;
    crate::querylog_settings::validate_retention(sections.query_log.retention_days)?;
    let query_log = QueryLogSettings {
        retention_days: sections.query_log.retention_days,
        anonymize_clients: sections.query_log.anonymize_clients,
    };
    let devices = validate_devices(sections.devices)?;
    Ok(SystemValid {
        blocking,
        rewrites,
        safe_search_enabled: sections.safe_search_enabled,
        dns_json,
        dhcp,
        static_leases,
        query_log,
        devices,
    })
}

fn validate_rewrites(raw: Vec<BackupRewrite>) -> Result<Vec<ValidRewrite>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for rewrite in raw {
        let (domain, kind, answer) = crate::safety::rewrites::normalize_new(
            &rewrite.domain,
            &rewrite.answer,
            Some(&rewrite.kind),
        )
        .map_err(Error::Config)?;
        let kind = kind.as_str().to_string();
        if !seen.insert((domain.clone(), kind.clone())) {
            return Err(config_error(format!(
                "duplicate rewrite for `{domain}` ({kind})"
            )));
        }
        out.push(ValidRewrite {
            domain,
            kind,
            answer,
        });
    }
    Ok(out)
}

fn validate_dns(view: DnsSettingsView) -> Result<String> {
    let settings = crate::backend::dns::to_core(view).normalized()?;
    // Compile now so a setting that persists but cannot run is rejected before
    // the transaction starts; the live backend compiles again after commit.
    let _compiled = crate::dns_settings::RuntimeDns::compile(&settings)?;
    settings.to_db_json()
}

fn validate_dhcp(raw: &BackupDhcp) -> Result<(DhcpSettings, Vec<ValidStaticLease>)> {
    let input = DhcpSettingsInput {
        enabled: raw.settings.enabled,
        listen: raw.settings.listen.clone(),
        range_start: raw.settings.range_start.clone(),
        range_end: raw.settings.range_end.clone(),
        subnet_mask: raw.settings.subnet_mask.clone(),
        gateway: raw.settings.gateway.clone(),
        lease_time_secs: raw.settings.lease_time_secs,
        dns_servers: raw.settings.dns_servers.clone(),
    };
    let settings = DhcpSettings::from_input(&input)?;
    let mut macs = HashSet::new();
    let mut ips = HashSet::new();
    let mut leases = Vec::with_capacity(raw.static_leases.len());
    for lease in &raw.static_leases {
        let (mac, ip, hostname) =
            crate::dhcp::validate_static_lease(&lease.mac, &lease.ip, lease.hostname.as_deref())
                .map_err(Error::Config)?;
        settings.validate_static_ip(ip).map_err(Error::Config)?;
        if !macs.insert(mac.clone()) {
            return Err(config_error(format!("duplicate static lease MAC `{mac}`")));
        }
        if !ips.insert(ip) {
            return Err(config_error(format!("duplicate static lease IP `{ip}`")));
        }
        leases.push(ValidStaticLease { mac, ip, hostname });
    }
    Ok((settings, leases))
}

fn validate_devices(raw: Vec<BackupDevice>) -> Result<Vec<ValidDevice>> {
    let mut keys = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for device in raw {
        let key = device.key.trim();
        if key.is_empty() || key.chars().count() > MAX_DEVICE_KEY_CHARS {
            return Err(config_error(format!(
                "device key must be 1..={MAX_DEVICE_KEY_CHARS} characters"
            )));
        }
        if !keys.insert(key.to_string()) {
            return Err(config_error(format!("duplicate device override `{key}`")));
        }
        let label = match device.label {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.chars().count() > MAX_DEVICE_LABEL_CHARS {
                    return Err(config_error(format!(
                        "device `{key}` label must be at most {MAX_DEVICE_LABEL_CHARS} characters"
                    )));
                }
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            }
            None => None,
        };
        let device_type = match device.device_type {
            Some(raw) => {
                let trimmed = raw.trim();
                if !DEVICE_TYPES.contains(&trimmed) {
                    return Err(config_error(format!(
                        "device `{key}` has unknown deviceType `{raw}`"
                    )));
                }
                Some(trimmed.to_string())
            }
            None => None,
        };
        if label.is_none() && device_type.is_none() {
            return Err(config_error(format!(
                "device override `{key}` must set label or deviceType"
            )));
        }
        out.push(ValidDevice {
            key: key.to_string(),
            label,
            device_type,
        });
    }
    Ok(out)
}
