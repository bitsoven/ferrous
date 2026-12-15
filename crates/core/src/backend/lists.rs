//! Blocklist subscription API methods.

use ferrous_api::{ApiError, ListPatch, ListView, NewList};

use super::ApiBackend;
use super::views::{api, list_view};
use crate::lists;

const DEFAULT_INTERVAL_HOURS: u64 = 24;
const DEFAULT_LIST_CATEGORY: &str = "ads";
const DEFAULT_LIST_ACTION: &str = "block";

impl ApiBackend {
    pub(super) async fn lists_api(&self) -> Result<Vec<ListView>, ApiError> {
        Ok(self
            .store
            .lists()
            .map_err(api)?
            .iter()
            .map(list_view)
            .collect())
    }

    pub(super) async fn add_list_api(&self, new: NewList) -> Result<ListView, ApiError> {
        let url = new.url.trim();
        if url.is_empty() {
            return Err(ApiError::Invalid("url must not be empty".into()));
        }
        crate::source::validate_list_location(url, false).map_err(ApiError::Invalid)?;
        let format = new.format.unwrap_or_else(|| "auto".to_string());
        ferrous_blocklist::Format::parse_name(&format)
            .map_err(|err| ApiError::Invalid(err.to_string()))?;
        let interval = new.interval_hours.unwrap_or(DEFAULT_INTERVAL_HOURS);
        if interval == 0 {
            return Err(ApiError::Invalid("intervalHours must be at least 1".into()));
        }
        let category = new.category.unwrap_or_else(|| DEFAULT_LIST_CATEGORY.into());
        let action = new.action.unwrap_or_else(|| DEFAULT_LIST_ACTION.into());

        let row = self
            .store
            .insert_list(url, &format, interval, &category, &action)
            .map_err(api)?;
        // A failed first fetch is recorded on the row, not turned into a create
        // failure: the subscription exists and the UI shows the error.
        let _ = lists::install_list(&self.http, &self.store, &self.filter, row.id).await;
        self.fresh_list(row.id).await
    }

    pub(super) async fn patch_list_api(
        &self,
        id: i64,
        patch: ListPatch,
    ) -> Result<ListView, ApiError> {
        let row = self
            .store
            .list(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;

        if let Some(interval) = patch.interval_hours {
            if interval == 0 {
                return Err(ApiError::Invalid("intervalHours must be at least 1".into()));
            }
            self.store.set_list_interval(id, interval).map_err(api)?;
        }
        let mut metadata_changed = false;
        if let Some(category) = &patch.category {
            self.store.set_list_category(id, category).map_err(api)?;
            metadata_changed = true;
        }
        if let Some(action) = &patch.action {
            self.store.set_list_action(id, action).map_err(api)?;
            metadata_changed = true;
        }
        if metadata_changed {
            lists::update_metadata(&self.store, &self.filter, id).map_err(api)?;
        }
        if let Some(enabled) = patch.enabled
            && enabled != row.enabled
        {
            self.store.set_list_enabled(id, enabled).map_err(api)?;
            if enabled {
                let _ = lists::install_list(&self.http, &self.store, &self.filter, id).await;
            } else {
                lists::uninstall_list(&self.store, &self.filter, id);
            }
        }
        self.fresh_list(id).await
    }

    pub(super) async fn delete_list_api(&self, id: i64) -> Result<(), ApiError> {
        self.store.delete_list(id).map_err(api)?;
        lists::uninstall_list(&self.store, &self.filter, id);
        // Deleting the list cascades client assignments.
        lists::sync_clients(&self.store, &self.filter).map_err(api)?;
        Ok(())
    }

    pub(super) async fn refresh_list_api(&self, id: i64) -> Result<ListView, ApiError> {
        lists::refresh_list(&self.http, &self.store, &self.filter, id)
            .await
            .map_err(api)?;
        self.fresh_list(id).await
    }
}
