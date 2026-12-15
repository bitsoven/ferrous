//! Blocked-services API methods: catalog, global schedules, per-client overrides.

use std::collections::{HashMap, HashSet};

use ferrous_api::{
    ApiError, ClientServicesUpdate, ClientView, ServiceSchedule, ServiceView, ServicesUpdate,
};

use super::ApiBackend;
use super::views::{api, client_view};
use crate::guardian::unix_now;
use crate::services::{self as catalog, normalize, validate_schedule};
use crate::state::ServiceBlockRow;

impl ApiBackend {
    pub(super) async fn services_api(&self) -> Result<Vec<ServiceView>, ApiError> {
        let rows = self.store.service_blocks().map_err(api)?;
        Ok(service_views(&rows))
    }

    pub(super) async fn set_services_api(
        &self,
        update: ServicesUpdate,
    ) -> Result<Vec<ServiceView>, ApiError> {
        let rows = validate_global_update(update)?;
        self.store.replace_service_blocks(&rows).map_err(api)?;
        catalog::sync_filter(&self.store, &self.filter).map_err(api)?;
        self.services_api().await
    }

    pub(super) async fn set_client_services_api(
        &self,
        client_id: i64,
        update: ClientServicesUpdate,
    ) -> Result<ClientView, ApiError> {
        if self.store.client(client_id).map_err(api)?.is_none() {
            return Err(ApiError::NotFound);
        }
        let ids = validate_client_ids(&update.service_ids)?;
        self.store
            .set_client_services(client_id, update.services_override, &ids)
            .map_err(api)?;
        catalog::sync_filter(&self.store, &self.filter).map_err(api)?;

        let updated = self
            .store
            .client(client_id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;
        let quotas = self.store.quotas().map_err(api)?;
        Ok(client_view(&updated, &quotas, unix_now()))
    }
}

fn validate_global_update(update: ServicesUpdate) -> Result<Vec<ServiceBlockRow>, ApiError> {
    let mut seen = HashSet::new();
    let mut rows = Vec::with_capacity(update.enabled.len());
    for entry in update.enabled {
        let Some(service) = catalog::find(&entry.id) else {
            return Err(ApiError::Invalid(format!("unknown service `{}`", entry.id)));
        };
        if !seen.insert(service.id.clone()) {
            return Err(ApiError::Invalid(format!(
                "duplicate service `{}`",
                entry.id
            )));
        }
        if let Some(schedule) = &entry.schedule {
            validate_schedule(schedule).map_err(api)?;
        }
        rows.push(ServiceBlockRow {
            service_id: service.id.clone(),
            schedule: normalize(entry.schedule),
        });
    }
    Ok(rows)
}

fn validate_client_ids(service_ids: &[String]) -> Result<Vec<String>, ApiError> {
    let mut seen = HashSet::new();
    let mut ids = Vec::with_capacity(service_ids.len());
    for id in service_ids {
        let Some(service) = catalog::find(id) else {
            return Err(ApiError::Invalid(format!("unknown service `{id}`")));
        };
        if seen.insert(service.id.as_str()) {
            ids.push(service.id.clone());
        }
    }
    Ok(ids)
}

fn service_views(rows: &[ServiceBlockRow]) -> Vec<ServiceView> {
    let enabled: HashMap<&str, Option<ServiceSchedule>> = rows
        .iter()
        .map(|row| (row.service_id.as_str(), normalize(row.schedule)))
        .collect();
    catalog::catalog()
        .iter()
        .map(|service| {
            let schedule = enabled.get(service.id.as_str()).copied();
            ServiceView {
                id: service.id.clone(),
                name: service.name.clone(),
                category: service.category.clone(),
                domain_count: service.domain_count,
                enabled: schedule.is_some(),
                schedule: schedule.flatten(),
            }
        })
        .collect()
}
