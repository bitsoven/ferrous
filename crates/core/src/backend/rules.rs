//! Custom rules, curated presets and blocking-mode API methods.

use ferrous_api::{
    ApiError, BlockingUpdate, BlockingView, NewRule, PresetView, RulePatch, RuleView,
};

use super::{ApiBackend, api};
use crate::blocking::BlockingSettings;
use crate::presets;
use crate::rules;
use crate::state::RuleRow;

impl ApiBackend {
    pub(super) async fn rules_api(&self) -> Result<Vec<RuleView>, ApiError> {
        Ok(self
            .store
            .rules()
            .map_err(api)?
            .iter()
            .map(rule_view)
            .collect())
    }

    pub(super) async fn add_rule_api(&self, new: NewRule) -> Result<RuleView, ApiError> {
        let text = new.text.trim();
        rules::validate_rule(text).map_err(ApiError::Invalid)?;
        let row = self
            .store
            .insert_rule(text, new.enabled.unwrap_or(true))
            .map_err(api)?;
        rules::sync_filter(&self.store, &self.filter).map_err(api)?;
        Ok(rule_view(&row))
    }

    pub(super) async fn patch_rule_api(
        &self,
        id: i64,
        patch: RulePatch,
    ) -> Result<RuleView, ApiError> {
        let text = match &patch.text {
            Some(text) => {
                let text = text.trim();
                rules::validate_rule(text).map_err(ApiError::Invalid)?;
                Some(text)
            }
            None => None,
        };
        let row = self
            .store
            .update_rule(id, text, patch.enabled)
            .map_err(api)?;
        rules::sync_filter(&self.store, &self.filter).map_err(api)?;
        Ok(rule_view(&row))
    }

    pub(super) async fn delete_rule_api(&self, id: i64) -> Result<(), ApiError> {
        self.store.delete_rule(id).map_err(api)?;
        rules::sync_filter(&self.store, &self.filter).map_err(api)?;
        Ok(())
    }

    pub(super) async fn presets_api(&self) -> Result<Vec<PresetView>, ApiError> {
        Ok(presets::catalog()
            .iter()
            .map(|preset| PresetView {
                id: preset.id.clone(),
                name: preset.name.clone(),
                description: preset.description.clone(),
                category: preset.category.clone(),
                url: preset.url.clone(),
                format: preset.format.clone(),
            })
            .collect())
    }

    pub(super) async fn blocking_api(&self) -> Result<BlockingView, ApiError> {
        Ok(blocking_view(&self.filter.blocking()))
    }

    pub(super) async fn set_blocking_api(
        &self,
        update: BlockingUpdate,
    ) -> Result<BlockingView, ApiError> {
        let settings = BlockingSettings::from_parts(
            &update.mode,
            update.ipv4.as_deref(),
            update.ipv6.as_deref(),
        )
        .map_err(ApiError::Invalid)?;
        self.store.set_blocking_settings(&settings).map_err(api)?;
        self.filter.with_mut(|state| state.blocking = settings);
        Ok(blocking_view(&settings))
    }
}

fn rule_view(row: &RuleRow) -> RuleView {
    RuleView {
        id: row.id,
        text: row.text.clone(),
        enabled: row.enabled,
        created_unix: row.created_unix,
        kind: if row.text.trim_start().starts_with("@@") {
            "allow".to_string()
        } else {
            "block".to_string()
        },
    }
}

fn blocking_view(settings: &BlockingSettings) -> BlockingView {
    BlockingView {
        mode: settings.mode.as_str().to_string(),
        ipv4: settings.ipv4.map(|ip| ip.to_string()),
        ipv6: settings.ipv6.map(|ip| ip.to_string()),
    }
}
