//! Applies a fully validated fake-backup restore to the in-memory state.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::{DhcpStaticLeaseView, QueryLogSettings, RestoreCounts, RewriteView};

use super::super::alloc_id;
use super::super::state::FakeState;
use super::validate::Prepared;

pub(super) fn apply(state: &mut FakeState, prepared: Prepared) -> RestoreCounts {
    let Prepared {
        lists,
        list_map,
        mut clients,
        quotas,
        assignments,
        alert_categories,
        services,
        rules,
        rewrites,
        blocking,
        safety,
        dns,
        dhcp,
        static_leases,
        querylog,
        devices,
    } = prepared;

    for client in &mut clients {
        client.list_ids = client
            .list_ids
            .iter()
            .filter_map(|id| list_map.get(id).copied())
            .collect();
    }
    state.lists = lists;
    state.clients = clients;
    state.time_requests.clear();
    state.guardian.alert_categories = alert_categories.clone();
    state.guardian.household_paused = false;
    state.guardian.household_paused_until_unix = None;
    state.services = services;
    state.rules = rules;
    state.rewrites = build_rewrites(state, rewrites);
    state.blocking = blocking;
    state.safe_search_enabled = safety;
    state.dns = dns;
    apply_dhcp(state, dhcp, static_leases);
    state.querylog_settings = QueryLogSettings {
        retention_days: querylog.retention_days,
        anonymize_clients: querylog.anonymize_clients,
    };
    for device in &devices {
        if let Some(existing) = state.devices.iter_mut().find(|item| item.key == device.key) {
            if let Some(label) = &device.label {
                existing.label = Some(label.clone());
            }
            if let Some(kind) = &device.device_type {
                existing.device_type = kind.clone();
                existing.type_source = "user".into();
            }
        }
    }
    RestoreCounts {
        lists: state.lists.len(),
        clients: state.clients.len(),
        quotas,
        list_assignments: assignments,
        services: state
            .services
            .iter()
            .filter(|service| service.enabled)
            .count(),
        rules: state.rules.len(),
        rewrites: state.rewrites.len(),
        static_leases: state.dhcp_static_leases.len(),
        devices: devices.len(),
        alert_categories: alert_categories.len(),
    }
}

fn build_rewrites(
    state: &mut FakeState,
    rewrites: Vec<(String, String, String)>,
) -> Vec<RewriteView> {
    rewrites
        .into_iter()
        .map(|(domain, kind, answer)| {
            let id = alloc_id(state);
            RewriteView {
                id,
                domain,
                answer,
                kind,
                created_unix: unix_now(),
            }
        })
        .collect()
}

fn apply_dhcp(
    state: &mut FakeState,
    dhcp: crate::BackupDhcpSettings,
    static_leases: Vec<crate::BackupStaticLease>,
) {
    state.dhcp.enabled = dhcp.enabled;
    state.dhcp.running = dhcp.enabled;
    state.dhcp.listen = dhcp.listen;
    state.dhcp.range_start = dhcp.range_start;
    state.dhcp.range_end = dhcp.range_end;
    state.dhcp.subnet_mask = dhcp.subnet_mask;
    state.dhcp.gateway = dhcp.gateway;
    state.dhcp.lease_time_secs = dhcp.lease_time_secs;
    state.dhcp.dns_servers = dhcp.dns_servers;
    state.dhcp_static_leases = static_leases
        .into_iter()
        .map(|lease| {
            let id = alloc_id(state);
            DhcpStaticLeaseView {
                id,
                mac: lease.mac,
                ip: lease.ip,
                hostname: lease.hostname,
            }
        })
        .collect();
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}
