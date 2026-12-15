//! Blocked-services API methods (stub scaffold; owned by the services workstream).

use ferrous_api::{ApiError, ClientServicesUpdate, ClientView, ServiceView, ServicesUpdate};

use super::ApiBackend;

impl ApiBackend {
    pub(super) async fn services_api(&self) -> Result<Vec<ServiceView>, ApiError> {
        Ok(Vec::new())
    }

    pub(super) async fn set_services_api(
        &self,
        _update: ServicesUpdate,
    ) -> Result<Vec<ServiceView>, ApiError> {
        Ok(Vec::new())
    }

    pub(super) async fn set_client_services_api(
        &self,
        _client_id: i64,
        _update: ClientServicesUpdate,
    ) -> Result<ClientView, ApiError> {
        Err(ApiError::Unavailable("not implemented".into()))
    }
}
