//! Backup export: reads the non-secret configuration sections from the store.

use ferrous_api::{
    BACKUP_FORMAT, BACKUP_VERSION, BackupBlocking, BackupClient, BackupData, BackupDevice,
    BackupDhcp, BackupDhcpSettings, BackupDocument, BackupGuardian, BackupList, BackupQueryLog,
    BackupQuota, BackupRewrite, BackupRule, BackupSafety, BackupSchedule, BackupService,
    BackupStaticLease, DnsSettingsView,
};

use crate::dhcp::DhcpSettings;
use crate::dns_settings::DnsSettings;
use crate::error::Result;
use crate::state::Store;

/// Builds the backup document from persisted configuration. List counters and
/// cache state are not included, and transient pause flags are left out.
pub(crate) fn export(
    store: &Store,
    alert_categories: Vec<String>,
    default_retention_days: u32,
) -> Result<BackupDocument> {
    Ok(BackupDocument {
        format: BACKUP_FORMAT.to_string(),
        version: BACKUP_VERSION,
        created_unix: crate::state::unix_now(),
        data: BackupData {
            lists: export_lists(store)?,
            clients: export_clients(store)?,
            guardian: BackupGuardian { alert_categories },
            services: export_services(store)?,
            rules: export_rules(store)?,
            blocking: export_blocking(store)?,
            rewrites: export_rewrites(store)?,
            safety: BackupSafety {
                safe_search_enabled: store.safe_search_enabled()?,
            },
            dns: export_dns(store)?,
            dhcp: export_dhcp(store)?,
            query_log: export_query_log(store, default_retention_days)?,
            devices: export_devices(store)?,
        },
    })
}

fn export_lists(store: &Store) -> Result<Vec<BackupList>> {
    Ok(store
        .lists()?
        .into_iter()
        .map(|row| BackupList {
            id: row.id,
            url: row.url,
            format: row.format,
            interval_hours: row.interval_hours,
            enabled: row.enabled,
            category: row.category,
            action: row.action,
        })
        .collect())
}

fn export_clients(store: &Store) -> Result<Vec<BackupClient>> {
    let quotas = store.quotas()?;
    Ok(store
        .clients()?
        .into_iter()
        .map(|client| BackupClient {
            name: client.name,
            ip: client.ip.to_string(),
            enabled: client.enabled,
            list_ids: client.list_ids,
            quotas: quotas
                .iter()
                .filter(|quota| quota.client_id == client.id)
                .map(|quota| BackupQuota {
                    category: quota.category.clone(),
                    minutes: quota.minutes,
                    days_mask: quota.days_mask,
                })
                .collect(),
            service_ids: if client.services_override {
                client.service_ids
            } else {
                Vec::new()
            },
            services_override: client.services_override,
        })
        .collect())
}

fn export_services(store: &Store) -> Result<Vec<BackupService>> {
    Ok(store
        .service_blocks()?
        .into_iter()
        .map(|row| BackupService {
            id: row.service_id,
            schedule: row.schedule.map(|schedule| BackupSchedule {
                days_mask: schedule.days_mask,
                start_minute: schedule.start_minute,
                end_minute: schedule.end_minute,
            }),
        })
        .collect())
}

fn export_rules(store: &Store) -> Result<Vec<BackupRule>> {
    Ok(store
        .rules()?
        .into_iter()
        .map(|row| BackupRule {
            text: row.text,
            enabled: row.enabled,
            created_unix: Some(row.created_unix),
        })
        .collect())
}

fn export_blocking(store: &Store) -> Result<BackupBlocking> {
    let settings = store.blocking_settings()?;
    Ok(BackupBlocking {
        mode: settings.mode.as_str().to_string(),
        ipv4: settings.ipv4.map(|ip| ip.to_string()),
        ipv6: settings.ipv6.map(|ip| ip.to_string()),
    })
}

fn export_rewrites(store: &Store) -> Result<Vec<BackupRewrite>> {
    Ok(store
        .rewrites()?
        .into_iter()
        .map(|row| BackupRewrite {
            domain: row.domain,
            answer: row.answer,
            kind: row.kind,
        })
        .collect())
}

fn export_dns(store: &Store) -> Result<DnsSettingsView> {
    match store.dns_settings()? {
        Some(text) => Ok(crate::backend::dns::from_core(&DnsSettings::from_db_json(
            &text,
        )?)),
        None => Ok(DnsSettingsView::default()),
    }
}

fn export_dhcp(store: &Store) -> Result<BackupDhcp> {
    let settings = DhcpSettings::from_row(&store.dhcp_settings_row()?)?;
    let static_leases = store
        .dhcp_static_leases()?
        .into_iter()
        .map(|row| BackupStaticLease {
            mac: row.mac,
            ip: row.ip.to_string(),
            hostname: row.hostname,
        })
        .collect();
    Ok(BackupDhcp {
        settings: BackupDhcpSettings {
            enabled: settings.enabled,
            listen: settings.listen.to_string(),
            range_start: settings
                .range_start
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            range_end: settings
                .range_end
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            subnet_mask: settings.subnet_mask.to_string(),
            gateway: settings
                .gateway
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            lease_time_secs: settings.lease_time_secs,
            dns_servers: settings
                .dns_servers
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
        },
        static_leases,
    })
}

fn export_query_log(store: &Store, default_retention_days: u32) -> Result<BackupQueryLog> {
    let settings = store.querylog_settings(default_retention_days)?;
    Ok(BackupQueryLog {
        retention_days: settings.retention_days,
        anonymize_clients: settings.anonymize_clients,
    })
}

fn export_devices(store: &Store) -> Result<Vec<BackupDevice>> {
    let mut metas: Vec<_> = store.device_metas()?.into_iter().collect();
    metas.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(metas
        .into_iter()
        .map(|(key, meta)| BackupDevice {
            key,
            label: meta.label,
            device_type: meta.device_type,
        })
        .collect())
}
