//! Device discovery API methods (stub scaffold; owned by the devices workstream).

use ferrous_api::{ApiError, DevicePatch, DeviceView};

use super::ApiBackend;

impl ApiBackend {
    pub(super) async fn devices_api(&self) -> Result<Vec<DeviceView>, ApiError> {
        Ok(Vec::new())
    }

    pub(super) async fn patch_device_api(
        &self,
        _key: String,
        _patch: DevicePatch,
    ) -> Result<DeviceView, ApiError> {
        Err(ApiError::NotFound)
    }
}
