use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Extension, Json,
    extract::{
        ConnectInfo, State,
        rejection::{ExtensionRejection, JsonRejection},
    },
    http::{HeaderMap, Method, header},
    response::{IntoResponse, Response},
};
use cookie::{Cookie, SameSite, time::Duration as CookieDuration};

use crate::{
    ApiError,
    auth::{SESSION_COOKIE, cross_origin_rejected, session_token},
    dto::{LoginRequest, PasswordChange, SessionResponse, UserView},
    error::error_response,
    handlers::invalid,
    server::AppState,
};

const MIN_PASSWORD_LEN: usize = 8;
const MAX_PASSWORD_LEN: usize = 128;
const MAX_USERNAME_LEN: usize = 64;

const MAX_LOGIN_FAILURES: usize = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(300);
const BASE_LOCKOUT: Duration = Duration::from_secs(30);
const MAX_LOCKOUT: Duration = Duration::from_secs(900);
const MAX_TRACKED_LOGINS: usize = 1024;

/// Per username+client failure throttling for the public login endpoint.
#[derive(Default)]
pub(crate) struct LoginThrottle {
    entries: Mutex<HashMap<(String, String), Attempts>>,
}

struct Attempts {
    failures: VecDeque<Instant>,
    blocked_until: Option<Instant>,
    lockouts: u32,
}

impl LoginThrottle {
    fn check(&self, key: &(String, String), now: Instant) -> Result<(), u64> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = entries.get_mut(key) else {
            return Ok(());
        };
        let Some(until) = entry.blocked_until else {
            return Ok(());
        };
        if until <= now {
            entry.blocked_until = None;
            return Ok(());
        }
        Err(seconds_ceil(until.saturating_duration_since(now)))
    }

    fn record_failure(&self, key: (String, String), now: Instant) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        prune_entries(&mut entries, key.clone(), now);
        let entry = entries.entry(key).or_insert_with(|| Attempts {
            failures: VecDeque::new(),
            blocked_until: None,
            lockouts: 0,
        });
        while entry
            .failures
            .front()
            .is_some_and(|failed| now.saturating_duration_since(*failed) >= FAILURE_WINDOW)
        {
            entry.failures.pop_front();
        }
        entry.failures.push_back(now);
        if entry.failures.len() >= MAX_LOGIN_FAILURES {
            entry.lockouts = entry.lockouts.saturating_add(1).min(5);
            let shift = entry.lockouts.saturating_sub(1).min(5);
            let delay = BASE_LOCKOUT.saturating_mul(1u32 << shift).min(MAX_LOCKOUT);
            entry.blocked_until = Some(now + delay);
            entry.failures.clear();
        }
    }

    fn record_success(&self, key: &(String, String)) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.remove(key);
    }
}

fn prune_entries(
    entries: &mut HashMap<(String, String), Attempts>,
    key: (String, String),
    now: Instant,
) {
    if entries.contains_key(&key) || entries.len() < MAX_TRACKED_LOGINS {
        return;
    }
    entries.retain(|_, entry| {
        entry.blocked_until.is_some_and(|until| until > now)
            || entry
                .failures
                .back()
                .is_some_and(|failed| now.saturating_duration_since(*failed) < FAILURE_WINDOW)
    });
    while entries.len() >= MAX_TRACKED_LOGINS {
        let Some(oldest) = entries.keys().next().cloned() else {
            break;
        };
        entries.remove(&oldest);
    }
}

fn seconds_ceil(duration: Duration) -> u64 {
    let secs = duration.as_secs();
    if duration.subsec_nanos() > 0 {
        secs.saturating_add(1)
    } else {
        secs
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn session_cookie(token: &str, max_age: i64, secure: bool) -> String {
    Cookie::build((SESSION_COOKIE, token.to_owned()))
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(CookieDuration::seconds(max_age.max(0)))
        .build()
        .to_string()
}

fn cleared_cookie(secure: bool) -> String {
    Cookie::build((SESSION_COOKIE, String::new()))
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(CookieDuration::ZERO)
        .build()
        .to_string()
}

fn validate_login_input(request: &LoginRequest) -> Result<(), ApiError> {
    if request.username.len() > MAX_USERNAME_LEN {
        return Err(ApiError::Invalid(format!(
            "username must be at most {MAX_USERNAME_LEN} characters"
        )));
    }
    if request.password.chars().count() > MAX_PASSWORD_LEN {
        return Err(ApiError::Invalid(format!(
            "password must be at most {MAX_PASSWORD_LEN} characters"
        )));
    }
    Ok(())
}

pub(crate) async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    payload: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    if cross_origin_rejected(&Method::POST, &headers) {
        return Ok(error_response(
            axum::http::StatusCode::FORBIDDEN,
            "cross-origin request rejected",
        ));
    }
    let Json(request) = payload.map_err(invalid)?;
    validate_login_input(&request)?;
    let client_ip = peer.map_or_else(
        || "unknown".to_owned(),
        |Extension(ConnectInfo(addr))| addr.ip().to_string(),
    );
    let key = (request.username.trim().to_owned(), client_ip);
    if let Err(retry_after) = state.login_throttle.check(&key, Instant::now()) {
        return Err(ApiError::TooManyRequests { retry_after });
    }
    let session = match state
        .backend
        .login(request.username, request.password)
        .await
    {
        Ok(session) => {
            state.login_throttle.record_success(&key);
            session
        }
        Err(err) => {
            if matches!(err, ApiError::Unauthorized) {
                state.login_throttle.record_failure(key, Instant::now());
            }
            tracing::warn!(path = "/api/auth/login", "login failed");
            return Err(err);
        }
    };
    let max_age = session.expires_unix - unix_now();
    let cookie = session_cookie(&session.token, max_age, state.cookie_secure);
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({ "user": session.user })),
    )
        .into_response())
}

pub(crate) async fn logout(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if let Some(token) = session_token(&headers) {
        if cross_origin_rejected(&method, &headers) {
            tracing::warn!(path = "/api/auth/logout", "rejected cross-origin logout");
            return error_response(
                axum::http::StatusCode::FORBIDDEN,
                "cross-origin request rejected",
            );
        }
        if let Err(err) = state.backend.logout(token).await {
            tracing::warn!(path = "/api/auth/logout", "logout failed");
            return err.into_response();
        }
    }
    (
        [(header::SET_COOKIE, cleared_cookie(state.cookie_secure))],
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
        auth_required: state.auth_required().await?,
        user,
    }))
}

pub(crate) async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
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
    if change.current_password.chars().count() > MAX_PASSWORD_LEN {
        return Err(ApiError::Invalid(format!(
            "current password must be at most {MAX_PASSWORD_LEN} characters"
        )));
    }
    let keep_session_token = session_token(&headers);
    if let Err(err) = state
        .backend
        .change_password(
            user.id,
            change.current_password,
            change.new_password,
            keep_session_token,
        )
        .await
    {
        tracing::warn!(path = "/api/auth/password", "password change failed");
        return Err(err);
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}
