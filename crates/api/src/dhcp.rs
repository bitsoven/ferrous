use axum::{
    Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
};

use crate::{
    ApiError,
    dto::{DhcpLeaseView, DhcpSettingsInput, DhcpStaticLeaseInput, DhcpStaticLeaseView, DhcpView},
    handlers::invalid,
    server::AppState,
};

pub(crate) async fn get_dhcp(State(state): State<AppState>) -> Result<Json<DhcpView>, ApiError> {
    Ok(Json(state.backend.dhcp().await?))
}

pub(crate) async fn put_dhcp(
    State(state): State<AppState>,
    payload: Result<Json<DhcpSettingsInput>, JsonRejection>,
) -> Result<Json<DhcpView>, ApiError> {
    let Json(input) = payload.map_err(invalid)?;
    Ok(Json(state.backend.update_dhcp_settings(input).await?))
}

pub(crate) async fn get_leases(
    State(state): State<AppState>,
) -> Result<Json<Vec<DhcpLeaseView>>, ApiError> {
    Ok(Json(state.backend.dhcp_leases().await?))
}

pub(crate) async fn get_static_leases(
    State(state): State<AppState>,
) -> Result<Json<Vec<DhcpStaticLeaseView>>, ApiError> {
    Ok(Json(state.backend.dhcp_static_leases().await?))
}

pub(crate) async fn add_static_lease(
    State(state): State<AppState>,
    payload: Result<Json<DhcpStaticLeaseInput>, JsonRejection>,
) -> Result<Json<DhcpStaticLeaseView>, ApiError> {
    let Json(input) = payload.map_err(invalid)?;
    Ok(Json(state.backend.add_dhcp_static_lease(input).await?))
}

pub(crate) async fn patch_static_lease(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<DhcpStaticLeaseInput>, JsonRejection>,
) -> Result<Json<DhcpStaticLeaseView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    let Json(input) = payload.map_err(invalid)?;
    Ok(Json(
        state.backend.patch_dhcp_static_lease(id, input).await?,
    ))
}

pub(crate) async fn delete_static_lease(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    state.backend.delete_dhcp_static_lease(id).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}
