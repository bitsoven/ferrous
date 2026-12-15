//! Admin users and sessions persistence. Kept beside `state.rs` so both files
//! stay small.

use rusqlite::{Connection, OptionalExtension, params};

use crate::auth::{UserRow, validate_username};
use crate::error::{Error, Result};
use crate::state::{Store, conflict_or, sql_error, unix_now};

const AUTH_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_unix INTEGER NOT NULL,
  expires_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);";

pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(AUTH_SCHEMA)
}

impl Store {
    /// All users, ordered by id (CLI `users list`).
    pub fn users(&self) -> Result<Vec<UserRow>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare("SELECT id, username FROM users ORDER BY id")
            .map_err(sql_error)?;
        let rows = statement
            .query_map([], user_row)
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        Ok(rows)
    }

    pub fn create_user(&self, username: &str, password_hash: &str) -> Result<UserRow> {
        validate_username(username).map_err(Error::Config)?;
        let conn = self.conn();
        conn.execute(
            "INSERT INTO users (username, password_hash, created_unix) VALUES (?1, ?2, ?3)",
            params![username, password_hash, unix_now()],
        )
        .map_err(|err| conflict_or(err, format!("user already exists: {username}")))?;
        let id = conn.last_insert_rowid();
        conn.query_row(
            "SELECT id, username FROM users WHERE id = ?1",
            params![id],
            user_row,
        )
        .map_err(sql_error)
    }

    /// Returns the row and its stored PHC hash (needed to verify a login).
    pub fn user_by_name(&self, username: &str) -> Result<Option<(UserRow, String)>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, username, password_hash FROM users WHERE username = ?1",
            params![username],
            user_with_hash_row,
        )
        .optional()
        .map_err(sql_error)
    }

    /// One user plus its stored PHC hash, for verifying a password change.
    pub fn user_by_id(&self, id: i64) -> Result<Option<(UserRow, String)>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, username, password_hash FROM users WHERE id = ?1",
            params![id],
            user_with_hash_row,
        )
        .optional()
        .map_err(sql_error)
    }

    pub fn user_count(&self) -> Result<usize> {
        let conn = self.conn();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))
            .map_err(sql_error)?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    pub fn set_user_password(&self, id: i64, password_hash: &str) -> Result<()> {
        self.execute(
            "UPDATE users SET password_hash = ?2 WHERE id = ?1",
            params![id, password_hash],
        )
    }

    pub fn create_session(&self, user_id: i64, token_hash: &str, expires_unix: i64) -> Result<()> {
        if self.user_by_id(user_id)?.is_none() {
            return Err(Error::NotFound);
        }
        let conn = self.conn();
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_unix, expires_unix) VALUES (?1, ?2, ?3, ?4)",
            params![token_hash, user_id, unix_now(), expires_unix],
        )
        .map_err(|err| conflict_or(err, "session already exists".to_owned()))?;
        Ok(())
    }

    /// Valid session -> Some(user); an expired session is deleted and yields None.
    pub fn session_user(&self, token_hash: &str, now: i64) -> Result<Option<UserRow>> {
        let conn = self.conn();
        let found = conn
            .query_row(
                "SELECT u.id, u.username, s.expires_unix FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?1",
                params![token_hash],
                |row| Ok((user_row(row)?, row.get::<_, i64>(2)?)),
            )
            .optional()
            .map_err(sql_error)?;
        let Some((user, expires_unix)) = found else {
            return Ok(None);
        };
        if expires_unix > now {
            return Ok(Some(user));
        }
        conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            params![token_hash],
        )
        .map_err(sql_error)?;
        Ok(None)
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        self.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            params![token_hash],
        )
    }

    pub fn delete_user_sessions(&self, user_id: i64) -> Result<()> {
        self.delete_user_sessions_except(user_id, "")
    }

    /// Revokes every session for `user_id` except the session with the given
    /// token hash (used to keep the caller's current session alive).
    pub fn delete_user_sessions_except(&self, user_id: i64, keep_token_hash: &str) -> Result<()> {
        if self.user_by_id(user_id)?.is_none() {
            return Err(Error::NotFound);
        }
        let conn = self.conn();
        conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND token_hash <> ?2",
            params![user_id, keep_token_hash],
        )
        .map_err(sql_error)?;
        Ok(())
    }
}

fn user_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<UserRow> {
    Ok(UserRow {
        id: row.get(0)?,
        username: row.get(1)?,
    })
}

fn user_with_hash_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(UserRow, String)> {
    Ok((user_row(row)?, row.get(2)?))
}

#[cfg(test)]
mod tests;
