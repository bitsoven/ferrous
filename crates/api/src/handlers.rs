use std::fmt::Display;

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
};

use crate::{
    ApiError,
    dto::{
        ClientPatch, ClientServicesUpdate, ClientView, DevicePatch, DeviceRiskQuery,
        DeviceRiskView, DeviceView, ListPatch, ListView, NewClient, NewList, QueryLogPage,
        QueryLogQuery, QueryLogSettings, ServiceView, ServicesUpdate, StatsQuery, StatsView,
        StatusView, UpdateView,
    },
    server::AppState,
    validation::{normalize_search, validate_query_log_settings},
};

const DEFAULT_LIMIT: usize = 100;
const MIN_LIMIT: usize = 1;
const MAX_LIMIT: usize = 1000;
const DEFAULT_DAYS: u32 = 7;
const MIN_DAYS: u32 = 1;
const MAX_DAYS: u32 = 365;

pub(crate) fn invalid(rejection: impl Display) -> ApiError {
    ApiError::Invalid(rejection.to_string())
}

pub(crate) async fn get_status(
    State(state): State<AppState>,
) -> Result<Json<StatusView>, ApiError> {
    Ok(Json(state.backend.status().await?))
}

pub(crate) async fn get_update(
    State(state): State<AppState>,
) -> Result<Json<UpdateView>, ApiError> {
    Ok(Json(state.backend.check_update().await?))
}

pub(crate) async fn get_devices(
    State(state): State<AppState>,
) -> Result<Json<Vec<DeviceView>>, ApiError> {
    Ok(Json(state.backend.devices().await?))
}

pub(crate) async fn patch_device(
    State(state): State<AppState>,
    Path(key): Path<String>,
    payload: Result<Json<DevicePatch>, JsonRejection>,
) -> Result<Json<DeviceView>, ApiError> {
    let Json(patch) = payload.map_err(invalid)?;
    Ok(Json(state.backend.patch_device(key, patch).await?))
}

pub(crate) async fn get_device_risk(
    State(state): State<AppState>,
    Path(key): Path<String>,
    query: Result<Query<DeviceRiskQuery>, QueryRejection>,
) -> Result<Json<DeviceRiskView>, ApiError> {
    let Query(query) = query.map_err(invalid)?;
    let days = query.days.unwrap_or(DEFAULT_DAYS).clamp(MIN_DAYS, MAX_DAYS);
    Ok(Json(
        state
            .backend
            .device_risk(key, DeviceRiskQuery { days: Some(days) })
            .await?,
    ))
}

pub(crate) async fn get_services(
    State(state): State<AppState>,
) -> Result<Json<Vec<ServiceView>>, ApiError> {
    Ok(Json(state.backend.services().await?))
}

pub(crate) async fn put_services(
    State(state): State<AppState>,
    payload: Result<Json<ServicesUpdate>, JsonRejection>,
) -> Result<Json<Vec<ServiceView>>, ApiError> {
    let Json(update) = payload.map_err(invalid)?;
    Ok(Json(state.backend.set_services(update).await?))
}

pub(crate) async fn put_client_services(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<ClientServicesUpdate>, JsonRejection>,
) -> Result<Json<ClientView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    let Json(update) = payload.map_err(invalid)?;
    Ok(Json(state.backend.set_client_services(id, update).await?))
}

pub(crate) async fn get_lists(
    State(state): State<AppState>,
) -> Result<Json<Vec<ListView>>, ApiError> {
    Ok(Json(state.backend.lists().await?))
}

pub(crate) async fn add_list(
    State(state): State<AppState>,
    payload: Result<Json<NewList>, JsonRejection>,
) -> Result<Json<ListView>, ApiError> {
    let Json(new) = payload.map_err(invalid)?;
    Ok(Json(state.backend.add_list(new).await?))
}

pub(crate) async fn patch_list(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<ListPatch>, JsonRejection>,
) -> Result<Json<ListView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    let Json(patch) = payload.map_err(invalid)?;
    Ok(Json(state.backend.patch_list(id, patch).await?))
}

pub(crate) async fn delete_list(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    state.backend.delete_list(id).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub(crate) async fn refresh_list(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<ListView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    Ok(Json(state.backend.refresh_list(id).await?))
}

pub(crate) async fn get_clients(
    State(state): State<AppState>,
) -> Result<Json<Vec<ClientView>>, ApiError> {
    Ok(Json(state.backend.clients().await?))
}

pub(crate) async fn add_client(
    State(state): State<AppState>,
    payload: Result<Json<NewClient>, JsonRejection>,
) -> Result<Json<ClientView>, ApiError> {
    let Json(new) = payload.map_err(invalid)?;
    Ok(Json(state.backend.add_client(new).await?))
}

pub(crate) async fn patch_client(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<ClientPatch>, JsonRejection>,
) -> Result<Json<ClientView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    let Json(patch) = payload.map_err(invalid)?;
    Ok(Json(state.backend.patch_client(id, patch).await?))
}

pub(crate) async fn delete_client(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    state.backend.delete_client(id).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub(crate) async fn get_querylog(
    State(state): State<AppState>,
    query: Result<Query<QueryLogQuery>, QueryRejection>,
) -> Result<Json<QueryLogPage>, ApiError> {
    let Query(query) = query.map_err(invalid)?;
    let query = QueryLogQuery {
        limit: Some(
            query
                .limit
                .unwrap_or(DEFAULT_LIMIT)
                .clamp(MIN_LIMIT, MAX_LIMIT),
        ),
        offset: Some(query.offset.unwrap_or_default()),
        blocked: query.blocked,
        client: query.client,
        q: normalize_search(query.q)?,
    };
    Ok(Json(state.backend.query_log(query).await?))
}

pub(crate) async fn get_querylog_settings(
    State(state): State<AppState>,
) -> Result<Json<QueryLogSettings>, ApiError> {
    Ok(Json(state.backend.query_log_settings().await?))
}

pub(crate) async fn put_querylog_settings(
    State(state): State<AppState>,
    payload: Result<Json<QueryLogSettings>, JsonRejection>,
) -> Result<Json<QueryLogSettings>, ApiError> {
    let Json(settings) = payload.map_err(invalid)?;
    validate_query_log_settings(&settings)?;
    Ok(Json(state.backend.set_query_log_settings(settings).await?))
}

pub(crate) async fn get_stats(
    State(state): State<AppState>,
    query: Result<Query<StatsQuery>, QueryRejection>,
) -> Result<Json<StatsView>, ApiError> {
    let Query(query) = query.map_err(invalid)?;
    let days = query.days.unwrap_or(DEFAULT_DAYS).clamp(MIN_DAYS, MAX_DAYS);
    Ok(Json(
        state.backend.stats(StatsQuery { days: Some(days) }).await?,
    ))
}
