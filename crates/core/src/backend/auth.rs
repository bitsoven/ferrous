//! Username/password authentication for the admin API (Phase 3 hardening).

use std::time::{SystemTime, UNIX_EPOCH};

use ferrous_api::{ApiError, SessionView, UserView};

use super::{ApiBackend, api};
use crate::auth::{
    MAX_PASSWORD_CHARS, hash_password, hash_token, new_session, run_argon2, validate_password,
    validate_username, verify_password,
};

/// Session lifetime. Long enough for a household admin panel, short enough that
/// a stolen cookie expires.
const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;

/// Valid Argon2id PHC hash verified when the user does not exist so unknown-user
/// and wrong-password logins spend the same time hashing.
const DUMMY_PASSWORD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$TaaQX4UO07iGA2QCQ8WD3A$eU4Buh+Rvw04MAQTlaOZwYDVK7Kr6OhaZqiVphwoUGU";

impl ApiBackend {
    pub(super) fn auth_required_api(&self) -> Result<bool, ApiError> {
        let users = self.store.user_count().map_err(api)?;
        Ok(users > 0)
    }

    pub(super) async fn login_api(
        &self,
        username: String,
        password: String,
    ) -> Result<SessionView, ApiError> {
        let username = username.trim().to_string();
        if validate_username(&username).is_err() || password.chars().count() > MAX_PASSWORD_CHARS {
            return Err(ApiError::Unauthorized);
        }
        // Same error for unknown user and wrong password; unknown users still
        // verify a dummy hash to keep timing similar.
        let (user, stored) = match self.store.user_by_name(&username).map_err(api)? {
            Some((user, stored)) => (Some(user), stored),
            None => (None, DUMMY_PASSWORD_HASH.to_owned()),
        };
        let verified = run_argon2(move || verify_password(&stored, &password))
            .await
            .map_err(ApiError::Unavailable)?;
        let Some(user) = user else {
            return Err(ApiError::Unauthorized);
        };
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
        keep_session_token: Option<String>,
    ) -> Result<(), ApiError> {
        if current.chars().count() > MAX_PASSWORD_CHARS {
            return Err(ApiError::Unauthorized);
        }
        validate_password(&new).map_err(ApiError::Invalid)?;

        let Some((user, stored)) = self.store.user_by_id(user_id).map_err(api)? else {
            return Err(ApiError::Unauthorized);
        };
        let new_hash =
            run_argon2(move || verify_password(&stored, &current).then(|| hash_password(&new)))
                .await
                .map_err(ApiError::Unavailable)?
                .ok_or(ApiError::Unauthorized)?
                .map_err(ApiError::Unavailable)?;

        self.store
            .set_user_password(user.id, &new_hash)
            .map_err(api)?;
        match keep_session_token {
            Some(token) => self
                .store
                .delete_user_sessions_except(user.id, &hash_token(&token))
                .map_err(api)?,
            None => self.store.delete_user_sessions(user.id).map_err(api)?,
        }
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
