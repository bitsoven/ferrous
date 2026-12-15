//! Rewrites and Safe Search API methods.

use ferrous_api::{ApiError, NewRewrite, RewritePatch, RewriteView, SafetyUpdate, SafetyView};

use super::ApiBackend;
use super::views::api;
use crate::safety::rewrites::normalize_new;
use crate::state::RewriteRow;

impl ApiBackend {
    pub(super) async fn rewrites_api(&self) -> Result<Vec<RewriteView>, ApiError> {
        let rows = self.store.rewrites().map_err(api)?;
        Ok(rows.iter().map(rewrite_view).collect())
    }

    pub(super) async fn add_rewrite_api(&self, new: NewRewrite) -> Result<RewriteView, ApiError> {
        let (domain, kind, answer) = normalize_new(&new.domain, &new.answer, new.kind.as_deref())
            .map_err(ApiError::Invalid)?;
        let row = self
            .store
            .insert_rewrite(&domain, kind.as_str(), &answer)
            .map_err(api)?;
        self.store.safety().reload(&self.store).map_err(api)?;
        Ok(rewrite_view(&row))
    }

    pub(super) async fn patch_rewrite_api(
        &self,
        id: i64,
        patch: RewritePatch,
    ) -> Result<RewriteView, ApiError> {
        let existing = self
            .store
            .rewrite(id)
            .map_err(api)?
            .ok_or(ApiError::NotFound)?;
        let domain = patch.domain.as_deref().unwrap_or(&existing.domain);
        let answer = patch.answer.as_deref().unwrap_or(&existing.answer);
        let kind = match (&patch.kind, &patch.answer) {
            (Some(kind), _) => Some(kind.as_str()),
            (None, Some(_)) => None,
            (None, None) => Some(existing.kind.as_str()),
        };
        let (domain, kind, answer) =
            normalize_new(domain, answer, kind).map_err(ApiError::Invalid)?;
        let row = self
            .store
            .update_rewrite(id, &domain, kind.as_str(), &answer)
            .map_err(api)?;
        self.store.safety().reload(&self.store).map_err(api)?;
        Ok(rewrite_view(&row))
    }

    pub(super) async fn delete_rewrite_api(&self, id: i64) -> Result<(), ApiError> {
        self.store.delete_rewrite(id).map_err(api)?;
        self.store.safety().reload(&self.store).map_err(api)?;
        Ok(())
    }

    pub(super) async fn safety_api(&self) -> Result<SafetyView, ApiError> {
        let enabled = self.store.safe_search_enabled().map_err(api)?;
        Ok(SafetyView {
            safe_search_enabled: enabled,
        })
    }

    pub(super) async fn set_safety_api(
        &self,
        update: SafetyUpdate,
    ) -> Result<SafetyView, ApiError> {
        self.store
            .set_safe_search_enabled(update.safe_search_enabled)
            .map_err(api)?;
        self.store.safety().reload(&self.store).map_err(api)?;
        self.safety_api().await
    }
}

fn rewrite_view(row: &RewriteRow) -> RewriteView {
    RewriteView {
        id: row.id,
        domain: row.domain.clone(),
        answer: row.answer.clone(),
        kind: row.kind.clone(),
        created_unix: row.created_unix,
    }
}
