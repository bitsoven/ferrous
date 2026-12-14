use axum::{
    Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
};

use crate::{
    ApiError,
    dto::{
        NewWireguardPeer, WireguardPeerCreated, WireguardPeerPatch, WireguardPeerView,
        WireguardSettingsUpdate, WireguardView,
    },
    handlers::invalid,
    server::AppState,
};

pub(crate) async fn get_wireguard(
    State(state): State<AppState>,
) -> Result<Json<WireguardView>, ApiError> {
    Ok(Json(state.backend.wireguard().await?))
}

pub(crate) async fn update_settings(
    State(state): State<AppState>,
    payload: Result<Json<WireguardSettingsUpdate>, JsonRejection>,
) -> Result<Json<WireguardView>, ApiError> {
    let Json(update) = payload.map_err(invalid)?;
    Ok(Json(state.backend.update_wireguard_settings(update).await?))
}

pub(crate) async fn add_peer(
    State(state): State<AppState>,
    payload: Result<Json<NewWireguardPeer>, JsonRejection>,
) -> Result<Json<WireguardPeerCreated>, ApiError> {
    let Json(new) = payload.map_err(invalid)?;
    Ok(Json(state.backend.add_wireguard_peer(new).await?))
}

pub(crate) async fn patch_peer(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<WireguardPeerPatch>, JsonRejection>,
) -> Result<Json<WireguardPeerView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    let Json(patch) = payload.map_err(invalid)?;
    Ok(Json(state.backend.patch_wireguard_peer(id, patch).await?))
}

pub(crate) async fn delete_peer(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    state.backend.delete_wireguard_peer(id).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}
