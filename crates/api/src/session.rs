use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Extension, Json,
    extract::{
        State,
        rejection::{ExtensionRejection, JsonRejection},
    },
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use cookie::{Cookie, SameSite, time::Duration};

use crate::{
    ApiError,
    auth::{SESSION_COOKIE, session_token},
    dto::{LoginRequest, PasswordChange, SessionResponse, UserView},
    handlers::invalid,
    server::AppState,
};

const MIN_PASSWORD_LEN: usize = 8;
const MAX_PASSWORD_LEN: usize = 128;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn session_cookie(token: &str, max_age: i64) -> String {
    Cookie::build((SESSION_COOKIE, token.to_owned()))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(Duration::seconds(max_age.max(0)))
        .build()
        .to_string()
}

fn cleared_cookie() -> String {
    Cookie::build((SESSION_COOKIE, String::new()))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(Duration::ZERO)
        .build()
        .to_string()
}

pub(crate) async fn login(
    State(state): State<AppState>,
    payload: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(request) = payload.map_err(invalid)?;
    let username = request.username;
    let session = match state
        .backend
        .login(username.clone(), request.password)
        .await
    {
        Ok(session) => session,
        Err(err) => {
            tracing::warn!(path = "/api/auth/login", username = %username, "login failed");
            return Err(err);
        }
    };
    let max_age = session.expires_unix - unix_now();
    let cookie = session_cookie(&session.token, max_age);
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({ "user": session.user })),
    )
        .into_response())
}

pub(crate) async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = session_token(&headers)
        && let Err(err) = state.backend.logout(token).await
    {
        tracing::warn!(path = "/api/auth/logout", "logout failed");
        return err.into_response();
    }
    (
        [(header::SET_COOKIE, cleared_cookie())],
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response()
}

pub(crate) async fn get_session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SessionResponse>, ApiError> {
    let user = match session_token(&headers) {
        Some(token) => state.backend.session_user(token).await.inspect_err(|_| {
            tracing::warn!(path = "/api/auth/session", "session lookup failed");
        })?,
        None => None,
    };
    Ok(Json(SessionResponse {
        authenticated: user.is_some(),
        auth_required: state.require_login,
        user,
    }))
}

pub(crate) async fn change_password(
    State(state): State<AppState>,
    user: Result<Extension<UserView>, ExtensionRejection>,
    payload: Result<Json<PasswordChange>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Extension(user) = user.map_err(|_| ApiError::Unauthorized)?;
    let Json(change) = payload.map_err(invalid)?;
    let len = change.new_password.chars().count();
    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&len) {
        return Err(ApiError::Invalid(format!(
            "new password must be between {MIN_PASSWORD_LEN} and {MAX_PASSWORD_LEN} characters"
        )));
    }
    if let Err(err) = state
        .backend
        .change_password(user.id, change.current_password, change.new_password)
        .await
    {
        tracing::warn!(path = "/api/auth/password", username = %user.username, "password change failed");
        return Err(err);
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}
