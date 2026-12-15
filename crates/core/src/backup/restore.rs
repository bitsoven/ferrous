//! Backup validation entry and transactional restore writer.

use std::collections::HashMap;

use ferrous_api::{BACKUP_FORMAT, BACKUP_VERSION, BackupDocument, RestoreCounts, RestoreSummary};
use rusqlite::{Transaction, params};

use super::config_error;
use super::types::*;
use super::validate;
use super::validate_system;
use crate::error::Result;
use crate::state::{Store, conflict_or, sql_error};

/// Validates the whole document, then replaces all managed configuration in
/// one transaction. Runtime resync is done by the caller after the commit.
pub(crate) fn restore(store: &Store, document: BackupDocument) -> Result<RestoreSummary> {
    let validated = validate_document(document)?;
    let counts = write_backup(store, &validated)?;
    Ok(RestoreSummary {
        restored: counts,
        restart_required: false,
    })
}

fn validate_document(document: BackupDocument) -> Result<Validated> {
    if document.format != BACKUP_FORMAT {
        return Err(config_error(format!(
            "unsupported backup format `{}`: expected `{BACKUP_FORMAT}`",
            document.format
        )));
    }
    if document.version != BACKUP_VERSION {
        return Err(config_error(format!(
            "unsupported backup version {}: expected {BACKUP_VERSION}",
            document.version
        )));
    }
    let data = document.data;
    let lists = validate::validate_lists(data.lists)?;
    let list_ids = lists.iter().map(|list| list.id).collect();
    let clients = validate::validate_clients(data.clients, &list_ids)?;
    let alert_categories = validate::validate_guardian(&data.guardian)?;
    let services = validate::validate_services(data.services)?;
    let rules = validate::validate_rules(data.rules)?;
    let system = validate_system::validate_system(validate_system::SystemSections {
        blocking: data.blocking,
        rewrites: data.rewrites,
        safe_search_enabled: data.safety.safe_search_enabled,
        dns: data.dns,
        dhcp: data.dhcp,
        query_log: data.query_log,
        devices: data.devices,
    })?;
    Ok(Validated {
        lists,
        clients,
        alert_categories,
        services,
        rules,
        blocking: system.blocking,
        rewrites: system.rewrites,
        safe_search_enabled: system.safe_search_enabled,
        dns_json: system.dns_json,
        dhcp: system.dhcp,
        static_leases: system.static_leases,
        query_log: system.query_log,
        devices: system.devices,
    })
}

/// Replaces every managed table/settings row in one transaction. On any error
/// the transaction is dropped and rolled back, leaving all data unchanged.
fn write_backup(store: &Store, valid: &Validated) -> Result<RestoreCounts> {
    let conn = store.conn();
    let tx = conn.unchecked_transaction().map_err(sql_error)?;
    clear_managed(&tx)?;

    let mut counts = RestoreCounts::default();
    let list_map = insert_lists(&tx, &valid.lists, &mut counts)?;
    insert_clients(&tx, &valid.clients, &list_map, &mut counts)?;
    insert_services(&tx, &valid.services, &mut counts)?;
    insert_rules(&tx, &valid.rules, &mut counts)?;
    insert_rewrites(&tx, &valid.rewrites, &mut counts)?;
    insert_primary_settings(&tx, valid)?;
    insert_dhcp(&tx, valid, &mut counts)?;
    insert_misc_settings(&tx, valid, &mut counts)?;
    insert_devices(&tx, &valid.devices, &mut counts)?;

    tx.commit().map_err(sql_error)?;
    Ok(counts)
}

fn clear_managed(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "DELETE FROM client_lists;
         DELETE FROM client_services;
         DELETE FROM quotas;
         DELETE FROM time_requests;
         DELETE FROM grants;
         DELETE FROM clients;
         DELETE FROM lists;
         DELETE FROM service_blocks;
         DELETE FROM filter_rules;
         DELETE FROM rewrites;
         DELETE FROM dhcp_static_leases;
         DELETE FROM dhcp_leases;
         DELETE FROM dhcp_declined;
         DELETE FROM device_meta;
         DELETE FROM settings
           WHERE key IN ('household_paused', 'household_paused_until', 'alert_categories');",
    )
    .map_err(sql_error)
}

/// Lists get fresh ids on restore; the old-to-new map resolves client links.
fn insert_lists(
    tx: &Transaction<'_>,
    lists: &[ValidList],
    counts: &mut RestoreCounts,
) -> Result<HashMap<i64, i64>> {
    let mut list_map = HashMap::with_capacity(lists.len());
    for list in lists {
        let interval = i64::try_from(list.interval_hours)
            .map_err(|_| config_error("list intervalHours is too large"))?;
        tx.execute(
            "INSERT INTO lists \
             (url, format, interval_hours, enabled, blocked_rules, allowed_rules, skipped, bad_regex, last_error, updated_unix, category, action) \
             VALUES (?1, ?2, ?3, ?4, 0, 0, 0, 0, NULL, NULL, ?5, ?6)",
            params![
                list.url,
                list.format,
                interval,
                i64::from(list.enabled),
                list.category,
                list.action
            ],
        )
        .map_err(|err| conflict_or(err, format!("list already exists: {}", list.url)))?;
        list_map.insert(list.id, tx.last_insert_rowid());
        counts.lists += 1;
    }
    Ok(list_map)
}

fn insert_clients(
    tx: &Transaction<'_>,
    clients: &[ValidClient],
    list_map: &HashMap<i64, i64>,
    counts: &mut RestoreCounts,
) -> Result<()> {
    for client in clients {
        tx.execute(
            "INSERT INTO clients (name, ip, enabled, paused, paused_until, services_override) \
             VALUES (?1, ?2, ?3, 0, NULL, ?4)",
            params![
                client.name,
                client.ip.to_string(),
                i64::from(client.enabled),
                i64::from(client.services_override)
            ],
        )
        .map_err(|err| conflict_or(err, format!("client already exists for {}", client.ip)))?;
        let client_id = tx.last_insert_rowid();
        counts.clients += 1;
        insert_client_links(tx, client_id, client, list_map, counts)?;
    }
    Ok(())
}

fn insert_client_links(
    tx: &Transaction<'_>,
    client_id: i64,
    client: &ValidClient,
    list_map: &HashMap<i64, i64>,
    counts: &mut RestoreCounts,
) -> Result<()> {
    for old_id in &client.list_ids {
        let list_id = list_map.get(old_id).copied().ok_or_else(|| {
            config_error(format!(
                "client `{}` references unknown list {old_id}",
                client.name
            ))
        })?;
        tx.execute(
            "INSERT INTO client_lists (client_id, list_id) VALUES (?1, ?2)",
            params![client_id, list_id],
        )
        .map_err(sql_error)?;
        counts.list_assignments += 1;
    }
    for quota in &client.quotas {
        tx.execute(
            "INSERT INTO quotas (client_id, category, minutes, days_mask) VALUES (?1, ?2, ?3, ?4)",
            params![
                client_id,
                quota.category,
                i64::from(quota.minutes),
                i64::from(quota.days_mask)
            ],
        )
        .map_err(|err| conflict_or(err, "quota already exists".to_string()))?;
        counts.quotas += 1;
    }
    if client.services_override {
        for service_id in &client.service_ids {
            tx.execute(
                "INSERT INTO client_services (client_id, service_id) VALUES (?1, ?2)",
                params![client_id, service_id],
            )
            .map_err(sql_error)?;
        }
    }
    Ok(())
}

fn insert_services(
    tx: &Transaction<'_>,
    services: &[crate::state::ServiceBlockRow],
    counts: &mut RestoreCounts,
) -> Result<()> {
    for service in services {
        let schedule = service
            .schedule
            .unwrap_or(crate::services::schedule::ALWAYS_ON);
        tx.execute(
            "INSERT INTO service_blocks (service_id, days_mask, start_minute, end_minute) \
             VALUES (?1, ?2, ?3, ?4)",
            params![
                service.service_id,
                i64::from(schedule.days_mask),
                i64::from(schedule.start_minute),
                i64::from(schedule.end_minute)
            ],
        )
        .map_err(sql_error)?;
        counts.services += 1;
    }
    Ok(())
}

fn insert_rules(
    tx: &Transaction<'_>,
    rules: &[ValidRule],
    counts: &mut RestoreCounts,
) -> Result<()> {
    for rule in rules {
        tx.execute(
            "INSERT INTO filter_rules (text, enabled, created_unix) VALUES (?1, ?2, ?3)",
            params![rule.text, i64::from(rule.enabled), rule.created_unix],
        )
        .map_err(|err| conflict_or(err, format!("rule already exists: {}", rule.text)))?;
        counts.rules += 1;
    }
    Ok(())
}

fn insert_rewrites(
    tx: &Transaction<'_>,
    rewrites: &[ValidRewrite],
    counts: &mut RestoreCounts,
) -> Result<()> {
    let created = crate::state::unix_now();
    for rewrite in rewrites {
        tx.execute(
            "INSERT INTO rewrites (domain, kind, answer, created_unix) VALUES (?1, ?2, ?3, ?4)",
            params![rewrite.domain, rewrite.kind, rewrite.answer, created],
        )
        .map_err(|err| conflict_or(err, "rewrite already exists".to_string()))?;
        counts.rewrites += 1;
    }
    Ok(())
}

fn insert_primary_settings(tx: &Transaction<'_>, valid: &Validated) -> Result<()> {
    tx.execute(
        "INSERT INTO blocking_settings (id, mode, ipv4, ipv6) VALUES (1, ?1, ?2, ?3) \
         ON CONFLICT(id) DO UPDATE SET mode = excluded.mode, ipv4 = excluded.ipv4, ipv6 = excluded.ipv6",
        params![
            valid.blocking.mode.as_str(),
            valid.blocking.ipv4.map(|ip| ip.to_string()),
            valid.blocking.ipv6.map(|ip| ip.to_string())
        ],
    )
    .map_err(sql_error)?;
    tx.execute(
        "INSERT INTO safety_settings (id, safe_search_enabled) VALUES (1, ?1) \
         ON CONFLICT(id) DO UPDATE SET safe_search_enabled = excluded.safe_search_enabled",
        params![i64::from(valid.safe_search_enabled)],
    )
    .map_err(sql_error)?;
    tx.execute(
        "INSERT INTO dns_settings (id, value) VALUES (1, ?1) \
         ON CONFLICT(id) DO UPDATE SET value = excluded.value",
        params![valid.dns_json],
    )
    .map_err(sql_error)?;
    Ok(())
}

fn insert_dhcp(tx: &Transaction<'_>, valid: &Validated, counts: &mut RestoreCounts) -> Result<()> {
    let row = valid.dhcp.to_row();
    tx.execute(
        "INSERT INTO dhcp_settings \
         (id, enabled, listen, range_start, range_end, subnet_mask, gateway, lease_time_secs, dns_servers) \
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, listen = excluded.listen, \
         range_start = excluded.range_start, range_end = excluded.range_end, \
         subnet_mask = excluded.subnet_mask, gateway = excluded.gateway, \
         lease_time_secs = excluded.lease_time_secs, dns_servers = excluded.dns_servers",
        params![
            i64::from(row.enabled),
            row.listen,
            row.range_start,
            row.range_end,
            row.subnet_mask,
            row.gateway,
            i64::from(row.lease_time_secs),
            row.dns_servers
        ],
    )
    .map_err(sql_error)?;
    for lease in &valid.static_leases {
        let ip_text = lease.ip.to_string();
        tx.execute(
            "INSERT INTO dhcp_static_leases (mac, ip, hostname) VALUES (?1, ?2, ?3)",
            params![lease.mac, ip_text, lease.hostname],
        )
        .map_err(|err| {
            conflict_or(
                err,
                format!("static lease already exists for {} or {ip_text}", lease.mac),
            )
        })?;
        tx.execute(
            "DELETE FROM dhcp_leases WHERE mac = ?1 OR ip = ?2",
            params![lease.mac, ip_text],
        )
        .map_err(sql_error)?;
        counts.static_leases += 1;
    }
    Ok(())
}

fn insert_misc_settings(
    tx: &Transaction<'_>,
    valid: &Validated,
    counts: &mut RestoreCounts,
) -> Result<()> {
    tx.execute(
        "INSERT INTO querylog_settings (id, retention_days, anonymize_clients) VALUES (1, ?1, ?2) \
         ON CONFLICT(id) DO UPDATE SET retention_days = excluded.retention_days, \
         anonymize_clients = excluded.anonymize_clients",
        params![
            i64::from(valid.query_log.retention_days),
            i64::from(valid.query_log.anonymize_clients)
        ],
    )
    .map_err(sql_error)?;
    tx.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![
            crate::guardian_store::ALERT_CATEGORIES,
            valid.alert_categories.join(",")
        ],
    )
    .map_err(sql_error)?;
    counts.alert_categories = valid.alert_categories.len();
    Ok(())
}

fn insert_devices(
    tx: &Transaction<'_>,
    devices: &[ValidDevice],
    counts: &mut RestoreCounts,
) -> Result<()> {
    for device in devices {
        tx.execute(
            "INSERT INTO device_meta (device_key, label, device_type) VALUES (?1, ?2, ?3)",
            params![device.key, device.label, device.device_type],
        )
        .map_err(sql_error)?;
        counts.devices += 1;
    }
    Ok(())
}
