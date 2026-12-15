use std::time::{SystemTime, UNIX_EPOCH};

use crate::{ApiError, SessionView, UserView};

use super::FakeBackend;

pub(crate) const USER_ID: i64 = 1;
pub(crate) const USERNAME: &str = "admin";
pub(crate) const SESSION_TOKEN: &str = "tok-123";

pub(crate) fn user() -> UserView {
    UserView {
        id: USER_ID,
        username: USERNAME.into(),
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

pub(super) fn login(
    backend: &FakeBackend,
    username: String,
    password: String,
) -> Result<SessionView, ApiError> {
    if username != USERNAME || password != backend.lock().password {
        return Err(ApiError::Unauthorized);
    }
    Ok(SessionView {
        user: user(),
        token: SESSION_TOKEN.into(),
        expires_unix: unix_now() + 3600,
    })
}

pub(super) fn session_user(
    backend: &FakeBackend,
    token: String,
) -> Result<Option<UserView>, ApiError> {
    let state = backend.lock();
    if state.session_active && token == SESSION_TOKEN {
        Ok(Some(user()))
    } else {
        Ok(None)
    }
}

pub(super) fn logout(backend: &FakeBackend, token: String) -> Result<(), ApiError> {
    let mut state = backend.lock();
    state.logout_calls.push(token.clone());
    if token == SESSION_TOKEN {
        state.session_active = false;
    }
    Ok(())
}

pub(super) fn change_password(
    backend: &FakeBackend,
    user_id: i64,
    current: String,
    new: String,
    keep_session_token: Option<String>,
) -> Result<(), ApiError> {
    let mut state = backend.lock();
    state
        .password_changes
        .push((user_id, current.clone(), new.clone()));
    if user_id != USER_ID || current != state.password {
        return Err(ApiError::Unauthorized);
    }
    state.password = new;
    state.last_password_change_token = keep_session_token.clone();
    if keep_session_token.as_deref() != Some(SESSION_TOKEN) {
        state.session_active = false;
    }
    Ok(())
}
