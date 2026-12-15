//! Device inventory API: list the passive snapshot and persist user overrides.

use ferrous_api::{ApiError, DEVICE_TYPES, DevicePatch, DeviceView};

use super::{ApiBackend, api};

const MAX_LABEL_CHARS: usize = 80;

impl ApiBackend {
    pub(super) async fn devices_api(&self) -> Result<Vec<DeviceView>, ApiError> {
        self.devices.list().await.map_err(api)
    }

    pub(super) async fn patch_device_api(
        &self,
        key: String,
        patch: DevicePatch,
    ) -> Result<DeviceView, ApiError> {
        let label = parse_label(patch.label)?;
        let device_type = parse_device_type(patch.device_type)?;
        if !self.devices.contains(&key).await.map_err(api)? {
            return Err(ApiError::NotFound);
        }
        let existing = self
            .store
            .device_meta(&key)
            .map_err(api)?
            .unwrap_or_default();
        let next_label = label.unwrap_or(existing.label);
        let next_type = device_type.unwrap_or(existing.device_type);
        self.store
            .set_device_meta(&key, next_label.as_deref(), next_type.as_deref())
            .map_err(api)?;
        self.devices
            .view(&key)
            .await
            .map_err(api)?
            .ok_or(ApiError::NotFound)
    }
}

/// `None` = omitted (unchanged), `Some(None)` = clear, `Some(Some)` = set.
fn parse_label(raw: Option<String>) -> Result<Option<Option<String>>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.chars().count() > MAX_LABEL_CHARS {
        return Err(ApiError::Invalid(format!(
            "label must be at most {MAX_LABEL_CHARS} characters"
        )));
    }
    Ok(Some((!trimmed.is_empty()).then(|| trimmed.to_string())))
}

fn parse_device_type(raw: Option<String>) -> Result<Option<Option<String>>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Some(None));
    }
    if !DEVICE_TYPES.contains(&trimmed) {
        return Err(ApiError::Invalid(format!(
            "deviceType `{trimmed}` is not one of {}",
            DEVICE_TYPES.join(", ")
        )));
    }
    Ok(Some(Some(trimmed.to_string())))
}
