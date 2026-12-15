use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{
        ConnectInfo, Path, Query, State,
        rejection::{ExtensionRejection, JsonRejection, PathRejection, QueryRejection},
    },
};

use crate::{
    ApiError,
    dto::{
        ClientView, GuardianPatch, GuardianView, NewQuota, NewTimeRequest, PauseRequest,
        QuotaPatch, QuotaView, TimeRequestQuery, TimeRequestView,
    },
    handlers::invalid,
    server::AppState,
    validation::validate_pause_minutes,
};

const QUOTA_MINUTES: RangeInclusive<u32> = 1..=1440;
const QUOTA_DAYS_MASK: RangeInclusive<u8> = 1..=127;
const REQUEST_MINUTES: RangeInclusive<u32> = 1..=240;
const MAX_TIME_REQUEST_LIMIT: usize = 200;
const REQUEST_WINDOW: Duration = Duration::from_secs(600);
const MAX_REQUESTS_PER_WINDOW: usize = 3;
const MAX_TRACKED_REQUEST_CLIENTS: usize = 1024;

/// Per-client-IP sliding-window limit for the unauthenticated time-request POST.
#[derive(Default)]
pub(crate) struct TimeRequestLimiter {
    attempts: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl TimeRequestLimiter {
    fn reserve(&self, ip: IpAddr, now: Instant) -> Result<Instant, u64> {
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !attempts.contains_key(&ip) && attempts.len() >= MAX_TRACKED_REQUEST_CLIENTS {
            attempts.retain(|_, queue| {
                queue
                    .back()
                    .is_some_and(|seen| now.saturating_duration_since(*seen) < REQUEST_WINDOW)
            });
            while attempts.len() >= MAX_TRACKED_REQUEST_CLIENTS {
                let Some(oldest) = attempts.keys().next().copied() else {
                    break;
                };
                attempts.remove(&oldest);
            }
        }
        let queue = attempts.entry(ip).or_default();
        while queue
            .front()
            .is_some_and(|seen| now.saturating_duration_since(*seen) >= REQUEST_WINDOW)
        {
            queue.pop_front();
        }
        if queue.len() >= MAX_REQUESTS_PER_WINDOW {
            let oldest = queue.front().copied().unwrap_or(now);
            let remaining = REQUEST_WINDOW.saturating_sub(now.saturating_duration_since(oldest));
            let secs = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
            return Err(secs.max(1));
        }
        queue.push_back(now);
        Ok(now)
    }

    fn release(&self, ip: IpAddr, reserved: Instant) {
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(queue) = attempts.get_mut(&ip) else {
            return;
        };
        if let Some(position) = queue.iter().position(|seen| *seen == reserved) {
            queue.remove(position);
        }
        if queue.is_empty() {
            attempts.remove(&ip);
        }
    }
}

fn validate_category(category: &str) -> Result<(), ApiError> {
    if category.trim().is_empty() {
        return Err(ApiError::Invalid("category must not be empty".into()));
    }
    Ok(())
}

fn validate_quota(minutes: u32, days_mask: u8) -> Result<(), ApiError> {
    if !QUOTA_MINUTES.contains(&minutes) {
        return Err(ApiError::Invalid(
            "minutes must be between 1 and 1440".into(),
        ));
    }
    if !QUOTA_DAYS_MASK.contains(&days_mask) {
        return Err(ApiError::Invalid(
            "daysMask must be between 1 and 127".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn get_guardian(
    State(state): State<AppState>,
) -> Result<Json<GuardianView>, ApiError> {
    Ok(Json(state.backend.guardian().await?))
}

pub(crate) async fn patch_guardian(
    State(state): State<AppState>,
    payload: Result<Json<GuardianPatch>, JsonRejection>,
) -> Result<Json<GuardianView>, ApiError> {
    let Json(patch) = payload.map_err(invalid)?;
    Ok(Json(state.backend.set_guardian(patch).await?))
}

pub(crate) async fn pause_guardian(
    State(state): State<AppState>,
    payload: Result<Json<PauseRequest>, JsonRejection>,
) -> Result<Json<GuardianView>, ApiError> {
    let Json(pause) = payload.map_err(invalid)?;
    validate_pause_minutes(pause.minutes)?;
    Ok(Json(state.backend.pause_guardian(pause).await?))
}

pub(crate) async fn resume_guardian(
    State(state): State<AppState>,
) -> Result<Json<GuardianView>, ApiError> {
    Ok(Json(state.backend.resume_guardian().await?))
}

pub(crate) async fn pause_client(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<PauseRequest>, JsonRejection>,
) -> Result<Json<ClientView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    let Json(pause) = payload.map_err(invalid)?;
    validate_pause_minutes(pause.minutes)?;
    Ok(Json(state.backend.pause_client(id, pause).await?))
}

pub(crate) async fn resume_client(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<ClientView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    Ok(Json(state.backend.resume_client(id).await?))
}

pub(crate) async fn add_quota(
    State(state): State<AppState>,
    client_id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<NewQuota>, JsonRejection>,
) -> Result<Json<QuotaView>, ApiError> {
    let Path(client_id) = client_id.map_err(invalid)?;
    let Json(new) = payload.map_err(invalid)?;
    validate_category(&new.category)?;
    validate_quota(new.minutes, new.days_mask)?;
    Ok(Json(state.backend.add_quota(client_id, new).await?))
}

pub(crate) async fn patch_quota(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
    payload: Result<Json<QuotaPatch>, JsonRejection>,
) -> Result<Json<QuotaView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    let Json(patch) = payload.map_err(invalid)?;
    if let Some(minutes) = patch.minutes
        && !QUOTA_MINUTES.contains(&minutes)
    {
        return Err(ApiError::Invalid(
            "minutes must be between 1 and 1440".into(),
        ));
    }
    if let Some(days_mask) = patch.days_mask
        && !QUOTA_DAYS_MASK.contains(&days_mask)
    {
        return Err(ApiError::Invalid(
            "daysMask must be between 1 and 127".into(),
        ));
    }
    Ok(Json(state.backend.patch_quota(id, patch).await?))
}

pub(crate) async fn delete_quota(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    state.backend.delete_quota(id).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub(crate) async fn get_time_requests(
    State(state): State<AppState>,
    query: Result<Query<TimeRequestQuery>, QueryRejection>,
) -> Result<Json<Vec<TimeRequestView>>, ApiError> {
    let Query(mut query) = query.map_err(invalid)?;
    query.limit = query
        .limit
        .map(|limit| limit.clamp(1, MAX_TIME_REQUEST_LIMIT));
    Ok(Json(state.backend.time_requests(query).await?))
}

pub(crate) async fn approve_time_request(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<TimeRequestView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    Ok(Json(state.backend.decide_time_request(id, true).await?))
}

pub(crate) async fn deny_time_request(
    State(state): State<AppState>,
    id: Result<Path<i64>, PathRejection>,
) -> Result<Json<TimeRequestView>, ApiError> {
    let Path(id) = id.map_err(invalid)?;
    Ok(Json(state.backend.decide_time_request(id, false).await?))
}

pub(crate) async fn create_time_request(
    State(state): State<AppState>,
    peer: Result<ConnectInfo<SocketAddr>, ExtensionRejection>,
    payload: Result<Json<NewTimeRequest>, JsonRejection>,
) -> Result<Json<TimeRequestView>, ApiError> {
    let ConnectInfo(peer) =
        peer.map_err(|_| ApiError::Unavailable("peer address unavailable".into()))?;
    let Json(new) = payload.map_err(invalid)?;
    validate_category(&new.category)?;
    if !REQUEST_MINUTES.contains(&new.minutes) {
        return Err(ApiError::Invalid(
            "minutes must be between 1 and 240".into(),
        ));
    }
    let reserved = state
        .time_requests
        .reserve(peer.ip(), Instant::now())
        .map_err(|retry_after| ApiError::TooManyRequests { retry_after })?;
    let view = match state
        .backend
        .create_time_request(peer.ip().to_string(), new)
        .await
    {
        Ok(view) => view,
        Err(err) => {
            state.time_requests.release(peer.ip(), reserved);
            return Err(err);
        }
    };
    Ok(Json(view))
}
