use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    ApiError, ClientView, GuardianPatch, GuardianView, NewQuota, PauseRequest, QuotaPatch,
    QuotaView, TimeRequestQuery, TimeRequestView, validate_pause_minutes,
};

use super::{FakeBackend, alloc_id};

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

pub(super) fn get(backend: &FakeBackend) -> Result<GuardianView, ApiError> {
    Ok(backend.lock().guardian.clone())
}

pub(super) fn set(backend: &FakeBackend, patch: GuardianPatch) -> Result<GuardianView, ApiError> {
    let mut state = backend.lock();
    state.guardian.household_paused = patch.household_paused;
    state.guardian.household_paused_until_unix = None;
    Ok(state.guardian.clone())
}

pub(super) fn pause(backend: &FakeBackend, pause: PauseRequest) -> Result<GuardianView, ApiError> {
    validate_pause_minutes(pause.minutes)?;
    let mut state = backend.lock();
    state.guardian.household_paused = true;
    state.guardian.household_paused_until_unix = Some(unix_now() + i64::from(pause.minutes) * 60);
    Ok(state.guardian.clone())
}

pub(super) fn resume(backend: &FakeBackend) -> Result<GuardianView, ApiError> {
    let mut state = backend.lock();
    state.guardian.household_paused = false;
    state.guardian.household_paused_until_unix = None;
    Ok(state.guardian.clone())
}

pub(super) fn pause_client(
    backend: &FakeBackend,
    id: i64,
    pause: PauseRequest,
) -> Result<ClientView, ApiError> {
    validate_pause_minutes(pause.minutes)?;
    let mut state = backend.lock();
    let until = unix_now() + i64::from(pause.minutes) * 60;
    let client = state
        .clients
        .iter_mut()
        .find(|client| client.id == id)
        .ok_or(ApiError::NotFound)?;
    client.paused = true;
    client.paused_until_unix = Some(until);
    Ok(client.clone())
}

pub(super) fn resume_client(backend: &FakeBackend, id: i64) -> Result<ClientView, ApiError> {
    let mut state = backend.lock();
    let client = state
        .clients
        .iter_mut()
        .find(|client| client.id == id)
        .ok_or(ApiError::NotFound)?;
    client.paused = false;
    client.paused_until_unix = None;
    Ok(client.clone())
}

pub(super) fn add_quota(
    backend: &FakeBackend,
    client_id: i64,
    new: NewQuota,
) -> Result<QuotaView, ApiError> {
    let mut state = backend.lock();
    let id = alloc_id(&mut state);
    let quota = QuotaView {
        id,
        category: new.category,
        minutes: new.minutes,
        days_mask: new.days_mask,
    };
    let client = state
        .clients
        .iter_mut()
        .find(|client| client.id == client_id)
        .ok_or(ApiError::NotFound)?;
    client.quotas.push(quota.clone());
    Ok(quota)
}

pub(super) fn patch_quota(
    backend: &FakeBackend,
    id: i64,
    patch: QuotaPatch,
) -> Result<QuotaView, ApiError> {
    let mut state = backend.lock();
    for client in &mut state.clients {
        if let Some(quota) = client.quotas.iter_mut().find(|quota| quota.id == id) {
            if let Some(minutes) = patch.minutes {
                quota.minutes = minutes;
            }
            if let Some(days_mask) = patch.days_mask {
                quota.days_mask = days_mask;
            }
            return Ok(quota.clone());
        }
    }
    Err(ApiError::NotFound)
}

pub(super) fn delete_quota(backend: &FakeBackend, id: i64) -> Result<(), ApiError> {
    let mut state = backend.lock();
    for client in &mut state.clients {
        let before = client.quotas.len();
        client.quotas.retain(|quota| quota.id != id);
        if client.quotas.len() != before {
            return Ok(());
        }
    }
    Err(ApiError::NotFound)
}

pub(super) fn time_requests(
    backend: &FakeBackend,
    query: TimeRequestQuery,
) -> Result<Vec<TimeRequestView>, ApiError> {
    let mut state = backend.lock();
    state.last_time_request_query = Some(query.clone());
    let wanted = query.status.as_deref().unwrap_or("pending");
    let limit = query.limit.unwrap_or(usize::MAX);
    Ok(state
        .time_requests
        .iter()
        .filter(|request| wanted == "all" || request.status == wanted)
        .take(limit)
        .cloned()
        .collect())
}

pub(super) fn decide_time_request(
    backend: &FakeBackend,
    id: i64,
    approve: bool,
) -> Result<TimeRequestView, ApiError> {
    let mut state = backend.lock();
    let request = state
        .time_requests
        .iter_mut()
        .find(|request| request.id == id)
        .ok_or(ApiError::NotFound)?;
    if request.status != "pending" {
        return Err(ApiError::Conflict(format!(
            "request {id} was already {}",
            request.status
        )));
    }
    request.status = if approve { "approved" } else { "denied" }.into();
    request.decided_unix = Some(1_700_100_000);
    Ok(request.clone())
}

pub(super) fn create_time_request(
    backend: &FakeBackend,
    client_ip: String,
    new: crate::NewTimeRequest,
) -> Result<TimeRequestView, ApiError> {
    let mut state = backend.lock();
    let id = alloc_id(&mut state);
    let (client_id, client_name) = state
        .clients
        .iter()
        .find(|client| client.ip == client_ip)
        .map(|client| (client.id, client.name.clone()))
        .unwrap_or((0, "unknown".into()));
    if state.time_requests.iter().any(|request| {
        request.status == "pending"
            && request.client_id == client_id
            && request.category == new.category
    }) {
        return Err(ApiError::Conflict(format!(
            "a pending time request for category `{}` already exists",
            new.category
        )));
    }
    let view = TimeRequestView {
        id,
        client_id,
        client_name,
        client_ip,
        category: new.category,
        minutes: new.minutes,
        status: "pending".into(),
        created_unix: 1_700_000_000,
        decided_unix: None,
    };
    state.time_requests.push(view.clone());
    Ok(view)
}
