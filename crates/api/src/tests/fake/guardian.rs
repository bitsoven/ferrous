use crate::{
    ApiError, GuardianPatch, GuardianView, NewQuota, QuotaPatch, QuotaView, TimeRequestQuery,
    TimeRequestView,
};

use super::{FakeBackend, alloc_id};

pub(super) fn get(backend: &FakeBackend) -> Result<GuardianView, ApiError> {
    Ok(backend.lock().guardian.clone())
}

pub(super) fn set(backend: &FakeBackend, patch: GuardianPatch) -> Result<GuardianView, ApiError> {
    let mut state = backend.lock();
    state.guardian.household_paused = patch.household_paused;
    Ok(state.guardian.clone())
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
    Ok(state
        .time_requests
        .iter()
        .filter(|request| wanted == "all" || request.status == wanted)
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
