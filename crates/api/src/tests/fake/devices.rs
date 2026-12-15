use crate::{ApiError, DEVICE_TYPES, DevicePatch, DeviceView};

use super::FakeBackend;

const MAX_LABEL_CHARS: usize = 80;

pub(super) fn seed() -> Vec<DeviceView> {
    vec![DeviceView {
        key: "mac:aa:bb:cc:dd:ee:ff".into(),
        label: None,
        hostname: Some("phone".into()),
        ip: Some("192.168.1.50".into()),
        mac: Some("aa:bb:cc:dd:ee:ff".into()),
        vendor: Some("Apple, Inc.".into()),
        device_type: "phone".into(),
        type_source: "auto".into(),
        online: true,
        connection: "lan".into(),
        interface: Some("eth0".into()),
        sources: vec!["dhcp".into(), "dns".into()],
        first_seen_unix: Some(1_700_000_000),
        last_seen_unix: Some(1_700_000_100),
        queries_24h: 42,
        lease_expires_unix: Some(1_700_100_000),
        client_id: Some(1),
        client_name: Some("laptop".into()),
        wireguard_peer_name: None,
    }]
}

pub(super) fn get(backend: &FakeBackend) -> Result<Vec<DeviceView>, ApiError> {
    Ok(backend.lock().devices.clone())
}

pub(super) fn patch(
    backend: &FakeBackend,
    key: String,
    patch: DevicePatch,
) -> Result<DeviceView, ApiError> {
    let label = match patch.label {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.chars().count() > MAX_LABEL_CHARS {
                return Err(ApiError::Invalid(format!(
                    "label must be at most {MAX_LABEL_CHARS} characters"
                )));
            }
            Some((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
    };
    let kind = match patch.device_type {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Some(None)
            } else if DEVICE_TYPES.contains(&trimmed) {
                Some(Some(trimmed.to_string()))
            } else {
                return Err(ApiError::Invalid(format!(
                    "unknown device type `{trimmed}`"
                )));
            }
        }
    };

    let mut state = backend.lock();
    let device = state
        .devices
        .iter_mut()
        .find(|device| device.key == key)
        .ok_or(ApiError::NotFound)?;
    if let Some(label) = label {
        device.label = label;
    }
    if let Some(kind) = kind {
        match kind {
            Some(kind) => {
                device.device_type = kind;
                device.type_source = "user".into();
            }
            None => {
                device.device_type = "other".into();
                device.type_source = "auto".into();
            }
        }
    }
    Ok(device.clone())
}
