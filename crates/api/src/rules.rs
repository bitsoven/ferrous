//! `/api/rules`, `/api/presets` and `/api/blocking` handlers.

use axum::{
    Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
};

use crate::{
    ApiError,
    dto::{BlockingUpdate, BlockingView, NewRule, PresetView, RulePatch, RuleView},
    handlers::invalid,
    server::AppState,
};

pub(crate) async fn get_rules(
    State(state): State<AppState>,
) -> Result<Json<Vec<RuleView>>, ApiError> {
    Ok(Json(state.backend.rules().await?))
}

pub(crate) async fn add_rule(
    State(state): State<AppState>,
    payload: Result<Json<NewRule>, JsonRejection>,
) -> Result<Json<RuleView>, ApiError> {
    let Json(new) = payload.map_err(invalid)?;
    Ok(Json(state.backend.add_rule(new).await?))
}

pub(crate) async fn patch_rule(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<RulePatch>, JsonRejection>,
) -> Result<Json<RuleView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    let Json(patch) = payload.map_err(invalid)?;
    Ok(Json(state.backend.patch_rule(id, patch).await?))
}

pub(crate) async fn delete_rule(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    state.backend.delete_rule(id).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub(crate) async fn get_presets(
    State(state): State<AppState>,
) -> Result<Json<Vec<PresetView>>, ApiError> {
    Ok(Json(state.backend.presets().await?))
}

pub(crate) async fn get_blocking(
    State(state): State<AppState>,
) -> Result<Json<BlockingView>, ApiError> {
    Ok(Json(state.backend.blocking().await?))
}

pub(crate) async fn put_blocking(
    State(state): State<AppState>,
    payload: Result<Json<BlockingUpdate>, JsonRejection>,
) -> Result<Json<BlockingView>, ApiError> {
    let Json(update) = payload.map_err(invalid)?;
    Ok(Json(state.backend.set_blocking(update).await?))
}
