//! Username/password authentication for the admin API (Phase 3 hardening).

use std::time::{SystemTime, UNIX_EPOCH};

use ferrous_api::{ApiError, SessionView, UserView};

use super::{ApiBackend, api};
use crate::auth::{hash_password, hash_token, new_session, validate_password, verify_password};

/// Session lifetime. Long enough for a household admin panel, short enough that
/// a stolen cookie expires.
const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;
const MIN_PASSWORD_CHARS: usize = 8;
const MAX_PASSWORD_CHARS: usize = 128;

impl ApiBackend {
    pub(super) async fn login_api(
        &self,
        username: String,
        password: String,
    ) -> Result<SessionView, ApiError> {
        let username = username.trim().to_string();
        // Same error for unknown user and wrong password.
        let Some((user, stored)) = self.store.user_by_name(&username).map_err(api)? else {
            return Err(ApiError::Unauthorized);
        };
        let verified = tokio::task::spawn_blocking(move || verify_password(&stored, &password))
            .await
            .map_err(|err| ApiError::Unavailable(err.to_string()))?;
        if !verified {
            return Err(ApiError::Unauthorized);
        }

        let (token, token_hash) = new_session();
        let expires_unix = unix_now() + SESSION_TTL_SECS;
        self.store
            .create_session(user.id, &token_hash, expires_unix)
            .map_err(api)?;

        Ok(SessionView {
            user: user_view(user.id, user.username),
            token,
            expires_unix,
        })
    }

    pub(super) async fn session_user_api(
        &self,
        token: String,
    ) -> Result<Option<UserView>, ApiError> {
        let token_hash = hash_token(&token);
        Ok(self
            .store
            .session_user(&token_hash, unix_now())
            .map_err(api)?
            .map(|user| user_view(user.id, user.username)))
    }

    pub(super) async fn logout_api(&self, token: String) -> Result<(), ApiError> {
        self.store.delete_session(&hash_token(&token)).map_err(api)
    }

    pub(super) async fn change_password_api(
        &self,
        user_id: i64,
        current: String,
        new: String,
    ) -> Result<(), ApiError> {
        let length = new.chars().count();
        if !(MIN_PASSWORD_CHARS..=MAX_PASSWORD_CHARS).contains(&length) {
            return Err(ApiError::Invalid(format!(
                "new password must be {MIN_PASSWORD_CHARS}..={MAX_PASSWORD_CHARS} characters"
            )));
        }
        validate_password(&new).map_err(ApiError::Invalid)?;

        let Some((user, stored)) = self.store.user_by_id(user_id).map_err(api)? else {
            return Err(ApiError::Unauthorized);
        };
        let new_hash = tokio::task::spawn_blocking(move || {
            verify_password(&stored, &current).then(|| hash_password(&new))
        })
        .await
        .map_err(|err| ApiError::Unavailable(err.to_string()))?
        .ok_or(ApiError::Unauthorized)?
        .map_err(ApiError::Unavailable)?;

        self.store
            .set_user_password(user.id, &new_hash)
            .map_err(api)?;
        // Other sessions keep working until they expire; the current one is
        // intentionally not cut off mid-use.
        Ok(())
    }
}

fn user_view(id: i64, username: String) -> UserView {
    UserView { id, username }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}
