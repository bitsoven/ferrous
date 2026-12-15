//! Fake backend backup export/restore for API handler tests.

mod apply;
mod validate;
mod validate_system;

use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    ApiError, BACKUP_FORMAT, BACKUP_VERSION, BackupBlocking, BackupClient, BackupData,
    BackupDevice, BackupDhcp, BackupDhcpSettings, BackupDocument, BackupGuardian, BackupList,
    BackupQueryLog, BackupQuota, BackupRewrite, BackupRule, BackupSafety, BackupSchedule,
    BackupService, BackupStaticLease, RestoreSummary,
};

use super::FakeBackend;
use super::state::FakeState;

pub(super) fn export(backend: &FakeBackend) -> BackupDocument {
    let state = backend.lock();
    BackupDocument {
        format: BACKUP_FORMAT.to_string(),
        version: BACKUP_VERSION,
        created_unix: unix_now(),
        data: BackupData {
            lists: export_lists(&state),
            clients: export_clients(&state),
            guardian: BackupGuardian {
                alert_categories: state.guardian.alert_categories.clone(),
            },
            services: export_services(&state),
            rules: export_rules(&state),
            blocking: export_blocking(&state),
            rewrites: export_rewrites(&state),
            safety: BackupSafety {
                safe_search_enabled: state.safe_search_enabled,
            },
            dns: state.dns.clone(),
            dhcp: export_dhcp(&state),
            query_log: BackupQueryLog {
                retention_days: state.querylog_settings.retention_days,
                anonymize_clients: state.querylog_settings.anonymize_clients,
            },
            devices: export_devices(&state),
        },
    }
}

fn export_lists(state: &FakeState) -> Vec<BackupList> {
    state
        .lists
        .iter()
        .map(|list| BackupList {
            id: list.id,
            url: list.url.clone(),
            format: list.format.clone(),
            interval_hours: list.interval_hours,
            enabled: list.enabled,
            category: list.category.clone(),
            action: list.action.clone(),
        })
        .collect()
}

fn export_clients(state: &FakeState) -> Vec<BackupClient> {
    state
        .clients
        .iter()
        .map(|client| BackupClient {
            name: client.name.clone(),
            ip: client.ip.clone(),
            enabled: client.enabled,
            list_ids: client.list_ids.clone(),
            quotas: client
                .quotas
                .iter()
                .map(|quota| BackupQuota {
                    category: quota.category.clone(),
                    minutes: quota.minutes,
                    days_mask: quota.days_mask,
                })
                .collect(),
            service_ids: client.service_ids.clone(),
            services_override: client.services_override,
        })
        .collect()
}

fn export_services(state: &FakeState) -> Vec<BackupService> {
    state
        .services
        .iter()
        .filter(|service| service.enabled)
        .map(|service| BackupService {
            id: service.id.clone(),
            schedule: service.schedule.map(|schedule| BackupSchedule {
                days_mask: schedule.days_mask,
                start_minute: schedule.start_minute,
                end_minute: schedule.end_minute,
            }),
        })
        .collect()
}

fn export_rules(state: &FakeState) -> Vec<BackupRule> {
    state
        .rules
        .iter()
        .map(|rule| BackupRule {
            text: rule.text.clone(),
            enabled: rule.enabled,
            created_unix: Some(rule.created_unix),
        })
        .collect()
}

fn export_blocking(state: &FakeState) -> BackupBlocking {
    BackupBlocking {
        mode: state.blocking.mode.clone(),
        ipv4: state.blocking.ipv4.clone(),
        ipv6: state.blocking.ipv6.clone(),
    }
}

fn export_rewrites(state: &FakeState) -> Vec<BackupRewrite> {
    state
        .rewrites
        .iter()
        .map(|rewrite| BackupRewrite {
            domain: rewrite.domain.clone(),
            answer: rewrite.answer.clone(),
            kind: rewrite.kind.clone(),
        })
        .collect()
}

fn export_dhcp(state: &FakeState) -> BackupDhcp {
    BackupDhcp {
        settings: BackupDhcpSettings {
            enabled: state.dhcp.enabled,
            listen: state.dhcp.listen.clone(),
            range_start: state.dhcp.range_start.clone(),
            range_end: state.dhcp.range_end.clone(),
            subnet_mask: state.dhcp.subnet_mask.clone(),
            gateway: state.dhcp.gateway.clone(),
            lease_time_secs: state.dhcp.lease_time_secs,
            dns_servers: state.dhcp.dns_servers.clone(),
        },
        static_leases: state
            .dhcp_static_leases
            .iter()
            .map(|lease| BackupStaticLease {
                mac: lease.mac.clone(),
                ip: lease.ip.clone(),
                hostname: lease.hostname.clone(),
            })
            .collect(),
    }
}

fn export_devices(state: &FakeState) -> Vec<BackupDevice> {
    state
        .devices
        .iter()
        .filter(|device| device.label.is_some() || device.type_source == "user")
        .map(|device| BackupDevice {
            key: device.key.clone(),
            label: device.label.clone(),
            device_type: (device.type_source == "user").then(|| device.device_type.clone()),
        })
        .collect()
}

pub(super) fn restore(
    backend: &FakeBackend,
    document: BackupDocument,
) -> Result<RestoreSummary, ApiError> {
    document.validate_envelope()?;
    let mut state = backend.lock();
    let prepared = validate::prepare(&mut state, document.data)?;
    let counts = apply::apply(&mut state, prepared);
    Ok(RestoreSummary {
        restored: counts,
        restart_required: false,
    })
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}
