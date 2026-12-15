//! Persistent admin state (Phase 3): blocklist subscriptions and clients.
//!
//! SQLite is the source of truth once the database exists; TOML list settings
//! only seed an empty database. The API mutates this store, and the filtering
//! layer is rebuilt from it.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, ErrorCode};

mod blocking;
mod clients;
mod devices;
mod dhcp;
mod dns;
mod encryption;
mod lists;
mod rewrites;
mod rules;
mod safety;
mod services;

pub use devices::DeviceMeta;
pub use dhcp::{DhcpLeaseRow, DhcpSettingsRow, DhcpStaticLeaseRow};
pub use lists::{ListRow, SeedList};
pub use rewrites::RewriteRow;
pub use rules::RuleRow;
pub use services::ServiceBlockRow;

use crate::error::{Error, Result};

const SCHEMA: &str = "\
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS lists (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    url             TEXT NOT NULL UNIQUE,
    format          TEXT NOT NULL DEFAULT 'auto',
    interval_hours  INTEGER NOT NULL DEFAULT 24,
    enabled         INTEGER NOT NULL DEFAULT 1,
    blocked_rules   INTEGER NOT NULL DEFAULT 0,
    allowed_rules   INTEGER NOT NULL DEFAULT 0,
    skipped         INTEGER NOT NULL DEFAULT 0,
    bad_regex       INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    updated_unix    INTEGER,
    category        TEXT NOT NULL DEFAULT 'ads',
    action          TEXT NOT NULL DEFAULT 'block'
);
CREATE TABLE IF NOT EXISTS clients (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT NOT NULL,
    ip       TEXT NOT NULL UNIQUE,
    enabled  INTEGER NOT NULL DEFAULT 1,
    paused   INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS client_lists (
    client_id  INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    list_id    INTEGER NOT NULL REFERENCES lists(id) ON DELETE CASCADE,
    PRIMARY KEY (client_id, list_id)
);
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRow {
    pub id: i64,
    pub name: String,
    pub ip: IpAddr,
    pub enabled: bool,
    pub paused: bool,
    pub paused_until: Option<i64>,
    pub list_ids: Vec<i64>,
    pub services_override: bool,
    pub service_ids: Vec<String>,
}

pub struct Store {
    pub(crate) conn: Mutex<Connection>,
    /// Directory for compiled-list snapshots, when the store is file-backed.
    cache_dir: Option<PathBuf>,
    /// Directory holding `state_db`, when the store is file-backed.
    state_dir: Option<PathBuf>,
    /// Ephemeral managed TLS directory for in-memory stores, created on demand.
    tls_temp: Mutex<Option<PathBuf>>,
    /// In-memory snapshot of rewrites and the Safe Search switch.
    pub(crate) safety: std::sync::Arc<crate::safety::Runtime>,
}

impl Store {
    /// Opens the state database, or an in-memory one when `path` is `None`.
    pub fn open(path: Option<&Path>) -> Result<Self> {
        let conn = match path {
            Some(path) => {
                prepare_sqlite_file(path)
                    .map_err(|err| Error::State(format!("state database permissions: {err}")))?;
                Connection::open(path).map_err(sql_error)?
            }
            None => Connection::open_in_memory().map_err(sql_error)?,
        };
        conn.execute_batch(&format!("PRAGMA journal_mode=WAL;{SCHEMA}"))
            .map_err(sql_error)?;
        crate::guardian_store::migrate(&conn).map_err(sql_error)?;
        dns::migrate(&conn).map_err(sql_error)?;
        crate::querylog_settings::migrate(&conn).map_err(sql_error)?;
        services::migrate(&conn).map_err(sql_error)?;
        rules::migrate(&conn).map_err(sql_error)?;
        blocking::migrate(&conn).map_err(sql_error)?;
        crate::auth_store::migrate(&conn).map_err(sql_error)?;
        crate::wg_store::migrate(&conn).map_err(sql_error)?;
        devices::migrate(&conn).map_err(sql_error)?;
        rewrites::migrate(&conn).map_err(sql_error)?;
        safety::migrate(&conn).map_err(sql_error)?;
        dhcp::migrate(&conn).map_err(sql_error)?;
        encryption::migrate(&conn).map_err(sql_error)?;
        if let Some(path) = path {
            secure_sqlite_files(path)
                .map_err(|err| Error::State(format!("state database permissions: {err}")))?;
        }
        // `<state_db>.cache/` keeps snapshots next to the database they belong to.
        let cache_dir = path.map(|path| {
            let mut name = path.as_os_str().to_os_string();
            name.push(".cache");
            PathBuf::from(name)
        });
        let state_dir = path.map(|path| match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        });
        let store = Self {
            conn: Mutex::new(conn),
            cache_dir,
            state_dir,
            tls_temp: Mutex::new(None),
            safety: std::sync::Arc::new(crate::safety::Runtime::default()),
        };
        store.safety.reload(&store)?;
        Ok(store)
    }

    pub(crate) fn cache_dir(&self) -> Option<&Path> {
        self.cache_dir.as_deref()
    }

    /// Managed TLS directory: `<state_db parent>/tls`, or an ephemeral temp
    /// directory for in-memory stores (tests without `state_db`).
    pub(crate) fn tls_dir(&self) -> Result<PathBuf> {
        if let Some(dir) = &self.state_dir {
            return Ok(dir.join("tls"));
        }
        let mut temp = self
            .tls_temp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(dir) = temp.as_ref() {
            return Ok(dir.clone());
        }
        let mut random = [0u8; 8];
        getrandom::fill(&mut random)
            .map_err(|err| Error::State(format!("tls temp directory: {err}")))?;
        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("ferrous-tls-{}-{suffix}", std::process::id()));
        *temp = Some(dir.clone());
        Ok(dir)
    }

    pub(crate) fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Shared hot-path snapshot of rewrites and Safe Search.
    pub(crate) fn safety(&self) -> std::sync::Arc<crate::safety::Runtime> {
        std::sync::Arc::clone(&self.safety)
    }

    pub(crate) fn execute(&self, sql: &str, params: impl rusqlite::Params) -> Result<()> {
        let conn = self.conn();
        let changed = conn.execute(sql, params).map_err(sql_error)?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }
}

/// Lowercases and validates a list category (`ads`, `social`, `adult`, ...).
pub(crate) fn validate_category(raw: &str) -> Result<String> {
    let category = raw.trim().to_ascii_lowercase();
    let valid = !category.is_empty()
        && category.len() <= 32
        && category
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if valid {
        Ok(category)
    } else {
        Err(Error::Config(format!(
            "invalid category `{raw}`: use 1-32 characters of a-z, 0-9, - or _"
        )))
    }
}

/// `block` lists block matches; `track` lists only classify traffic for quotas.
pub(crate) fn validate_action(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "block" => Ok("block".to_string()),
        "track" => Ok("track".to_string()),
        other => Err(Error::Config(format!(
            "invalid action `{other}`: expected block or track"
        ))),
    }
}

/// Creates the SQLite database file with mode `0600` (or tightens an existing
/// file) before opening it. No-op on non-Unix platforms.
#[cfg(unix)]
pub(crate) fn prepare_sqlite_file(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
pub(crate) fn prepare_sqlite_file(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Tightens the SQLite database and its WAL/SHM sidecars to `0600` when
/// present. No-op on non-Unix platforms.
#[cfg(unix)]
pub(crate) fn secure_sqlite_files(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fn chmod(path: &Path) -> std::io::Result<()> {
        match std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }
    chmod(path)?;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        chmod(Path::new(&sidecar))?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn secure_sqlite_files(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

pub(crate) fn sql_error(err: rusqlite::Error) -> Error {
    Error::State(err.to_string())
}

pub(crate) fn conflict_or(err: rusqlite::Error, message: String) -> Error {
    match &err {
        rusqlite::Error::SqliteFailure(code, _) if code.code == ErrorCode::ConstraintViolation => {
            Error::Conflict(message)
        }
        _ => Error::State(err.to_string()),
    }
}

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

#[cfg(test)]
mod tests;
