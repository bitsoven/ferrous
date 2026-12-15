//! DeviceRecord -> DeviceView mapping, including vendor lookup, auto type
//! heuristics and user overrides.

use std::collections::HashMap;

use ferrous_api::DeviceView;

use super::oui;
use super::types::{DeviceRecord, classify, is_valid_device_type};
use crate::state::DeviceMeta;

pub fn views(
    records: &HashMap<String, DeviceRecord>,
    overrides: &HashMap<String, DeviceMeta>,
) -> Vec<DeviceView> {
    let mut keys: Vec<&String> = records.keys().collect();
    keys.sort();
    keys.into_iter()
        .filter_map(|key| {
            records
                .get(key)
                .map(|record| view(record, overrides.get(key)))
        })
        .collect()
}

pub fn view(record: &DeviceRecord, meta: Option<&DeviceMeta>) -> DeviceView {
    let vendor = record
        .mac
        .as_deref()
        .and_then(oui::lookup)
        .map(str::to_string);
    let override_type = meta
        .and_then(|meta| meta.device_type.as_deref())
        .filter(|value| is_valid_device_type(value));
    let (device_type, type_source) = match override_type {
        Some(value) => (value.to_string(), "user"),
        None => (
            classify(
                record.hostname.as_deref(),
                vendor.as_deref(),
                record.wireguard_peer_name.as_deref(),
            )
            .to_string(),
            "auto",
        ),
    };
    DeviceView {
        key: record.key.clone(),
        label: meta.and_then(|meta| meta.label.clone()),
        hostname: record.hostname.clone(),
        ip: record.ip.map(|ip| ip.to_string()),
        mac: record.mac.clone(),
        vendor,
        device_type,
        type_source: type_source.to_string(),
        online: record.online,
        connection: record.connection.clone(),
        interface: record.interface.clone(),
        sources: record.sources.iter().cloned().collect(),
        first_seen_unix: Some(record.first_seen_unix),
        last_seen_unix: record.last_seen_unix,
        queries_24h: record.queries_24h,
        lease_expires_unix: record.lease_expires_unix,
        client_id: record.client_id,
        client_name: record.client_name.clone(),
        wireguard_peer_name: record.wireguard_peer_name.clone(),
    }
}
