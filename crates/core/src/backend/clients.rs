//! Client API methods.

use std::net::IpAddr;

use ferrous_api::{ApiError, ClientPatch, ClientView, NewClient};

use super::ApiBackend;
use super::views::{api, client_view};
use crate::guardian::unix_now;
use crate::lists;

impl ApiBackend {
    pub(super) async fn clients_api(&self) -> Result<Vec<ClientView>, ApiError> {
        let quotas = self.store.quotas().map_err(api)?;
        let now = unix_now();
        Ok(self
            .store
            .clients()
            .map_err(api)?
            .iter()
            .map(|client| client_view(client, &quotas, now))
            .collect())
    }

    pub(super) async fn add_client_api(&self, new: NewClient) -> Result<ClientView, ApiError> {
        let name = new.name.trim();
        if name.is_empty() {
            return Err(ApiError::Invalid("name must not be empty".into()));
        }
        let ip: IpAddr = new
            .ip
            .trim()
            .parse()
            .map_err(|_| ApiError::Invalid(format!("invalid IP address `{}`", new.ip)))?;

        let row = self
            .store
            .insert_client(name, ip, &new.list_ids)
            .map_err(api)?;
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;
        crate::services::sync_filter(&self.store, &self.filter).map_err(api)?;
        self.guardian.reload().map_err(api)?;
        Ok(client_view(&row, &[], unix_now()))
    }

    pub(super) async fn patch_client_api(
        &self,
        id: i64,
        patch: ClientPatch,
    ) -> Result<ClientView, ApiError> {
        let row = self
            .store
            .client(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;

        if let Some(name) = &patch.name {
            let name = name.trim();
            if name.is_empty() {
                return Err(ApiError::Invalid("name must not be empty".into()));
            }
            self.store.set_client_name(id, name).map_err(api)?;
        }
        if let Some(enabled) = patch.enabled
            && enabled != row.enabled
        {
            self.store.set_client_enabled(id, enabled).map_err(api)?;
        }
        if let Some(paused) = patch.paused {
            self.store.set_client_paused(id, paused).map_err(api)?;
        }
        if let Some(list_ids) = &patch.list_ids {
            self.store.set_client_lists(id, list_ids).map_err(api)?;
        }
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;
        crate::services::sync_filter(&self.store, &self.filter).map_err(api)?;
        self.guardian.reload().map_err(api)?;

        let updated = self
            .store
            .client(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;
        let quotas = self.store.quotas().map_err(api)?;
        Ok(client_view(&updated, &quotas, unix_now()))
    }

    pub(super) async fn delete_client_api(&self, id: i64) -> Result<(), ApiError> {
        self.store.delete_client(id).map_err(api)?;
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;
        crate::services::sync_filter(&self.store, &self.filter).map_err(api)?;
        self.guardian.reload().map_err(api)?;
        Ok(())
    }
}
