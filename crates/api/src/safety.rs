//! Handlers for DNS rewrites and the global Safe Search switch.

use axum::{
    Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
};

use crate::{
    ApiError,
    dto::{NewRewrite, RewritePatch, RewriteView, SafetyUpdate, SafetyView},
    handlers::invalid,
    server::AppState,
};

pub(crate) async fn get_rewrites(
    State(state): State<AppState>,
) -> Result<Json<Vec<RewriteView>>, ApiError> {
    Ok(Json(state.backend.rewrites().await?))
}

pub(crate) async fn add_rewrite(
    State(state): State<AppState>,
    payload: Result<Json<NewRewrite>, JsonRejection>,
) -> Result<Json<RewriteView>, ApiError> {
    let Json(new) = payload.map_err(invalid)?;
    Ok(Json(state.backend.add_rewrite(new).await?))
}

pub(crate) async fn patch_rewrite(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<RewritePatch>, JsonRejection>,
) -> Result<Json<RewriteView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    let Json(patch) = payload.map_err(invalid)?;
    Ok(Json(state.backend.patch_rewrite(id, patch).await?))
}

pub(crate) async fn delete_rewrite(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    state.backend.delete_rewrite(id).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub(crate) async fn get_safety(
    State(state): State<AppState>,
) -> Result<Json<SafetyView>, ApiError> {
    Ok(Json(state.backend.safety().await?))
}

pub(crate) async fn put_safety(
    State(state): State<AppState>,
    payload: Result<Json<SafetyUpdate>, JsonRejection>,
) -> Result<Json<SafetyView>, ApiError> {
    let Json(update) = payload.map_err(invalid)?;
    Ok(Json(state.backend.set_safety(update).await?))
}
