//! Persistent admin state (Phase 3): blocklist subscriptions and clients.
//!
//! SQLite is the source of truth once the database exists; TOML list settings
//! only seed an empty database. The API mutates this store, and the filtering
//! layer is rebuilt from it.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};

mod blocking;
mod clients;
mod devices;
mod dhcp;
mod dns;
mod encryption;
mod rewrites;
mod rules;
mod safety;
mod services;

pub use devices::DeviceMeta;
pub use dhcp::{DhcpLeaseRow, DhcpSettingsRow, DhcpStaticLeaseRow};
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

const LIST_COLUMNS: &str = "id, url, format, interval_hours, enabled, blocked_rules, allowed_rules, skipped, bad_regex, last_error, updated_unix, category, action";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRow {
    pub id: i64,
    pub url: String,
    pub format: String,
    pub interval_hours: u64,
    pub enabled: bool,
    pub blocked_rules: usize,
    pub allowed_rules: usize,
    pub skipped: usize,
    pub bad_regex: usize,
    pub last_error: Option<String>,
    pub updated_unix: Option<i64>,
    pub category: String,
    pub action: String,
}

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

/// A subscription derived from config, used to seed an empty database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedList {
    pub url: String,
    pub format: String,
    pub interval_hours: u64,
    pub category: String,
    pub action: String,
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
            Some(path) => Connection::open(path).map_err(sql_error)?,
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

    // ------------------------------------------------------------- lists ----

    pub fn lists(&self) -> Result<Vec<ListRow>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare(&format!("SELECT {LIST_COLUMNS} FROM lists ORDER BY id"))
            .map_err(sql_error)?;
        let rows = statement
            .query_map([], list_row)
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        Ok(rows)
    }

    pub fn enabled_lists(&self) -> Result<Vec<ListRow>> {
        Ok(self
            .lists()?
            .into_iter()
            .filter(|list| list.enabled)
            .collect())
    }

    pub fn list(&self, id: i64) -> Result<Option<ListRow>> {
        let conn = self.conn();
        conn.query_row(
            &format!("SELECT {LIST_COLUMNS} FROM lists WHERE id = ?1"),
            params![id],
            list_row,
        )
        .optional()
        .map_err(sql_error)
    }

    pub fn insert_list(
        &self,
        url: &str,
        format: &str,
        interval_hours: u64,
        category: &str,
        action: &str,
    ) -> Result<ListRow> {
        let interval = i64::try_from(interval_hours)
            .map_err(|_| Error::Config("interval_hours too large".into()))?;
        let category = validate_category(category)?;
        let action = validate_action(action)?;
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO lists (url, format, interval_hours, category, action) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![url, format, interval, category, action],
            )
            .map_err(|err| conflict_or(err, format!("list already exists: {url}")))?;
        }
        let conn = self.conn();
        let id = conn.last_insert_rowid();
        conn.query_row(
            &format!("SELECT {LIST_COLUMNS} FROM lists WHERE id = ?1"),
            params![id],
            list_row,
        )
        .map_err(sql_error)
    }

    pub fn set_list_category(&self, id: i64, category: &str) -> Result<()> {
        let category = validate_category(category)?;
        self.execute(
            "UPDATE lists SET category = ?2 WHERE id = ?1",
            params![id, category],
        )
    }

    pub fn set_list_action(&self, id: i64, action: &str) -> Result<()> {
        let action = validate_action(action)?;
        self.execute(
            "UPDATE lists SET action = ?2 WHERE id = ?1",
            params![id, action],
        )
    }

    pub fn set_list_enabled(&self, id: i64, enabled: bool) -> Result<()> {
        self.execute(
            "UPDATE lists SET enabled = ?2 WHERE id = ?1",
            params![id, enabled],
        )
    }

    pub fn set_list_interval(&self, id: i64, interval_hours: u64) -> Result<()> {
        let interval = i64::try_from(interval_hours)
            .map_err(|_| Error::Config("interval_hours too large".into()))?;
        self.execute(
            "UPDATE lists SET interval_hours = ?2 WHERE id = ?1",
            params![id, interval],
        )
    }

    pub fn delete_list(&self, id: i64) -> Result<()> {
        self.execute("DELETE FROM lists WHERE id = ?1", params![id])
    }

    /// Records the outcome of one load/refresh attempt.
    pub(crate) fn record_list_load(
        &self,
        id: i64,
        report: &crate::source::LoadOutcome,
    ) -> Result<()> {
        self.execute(
            "UPDATE lists SET blocked_rules = ?2, allowed_rules = ?3, skipped = ?4, bad_regex = ?5, last_error = ?6, updated_unix = ?7 WHERE id = ?1",
            params![
                id,
                report.blocked as i64,
                report.allowed as i64,
                report.skipped as i64,
                report.bad_regex as i64,
                report.error.clone(),
                unix_now()
            ],
        )
    }

    /// Inserts every seed whose URL is not already present. Returns how many
    /// were added, so startup can tell the operator what happened.
    pub fn seed_lists(&self, seeds: &[SeedList]) -> Result<usize> {
        let existing = self.lists()?;
        if !existing.is_empty() {
            return Ok(0);
        }
        let mut added = 0;
        for seed in seeds {
            self.insert_list(
                &seed.url,
                &seed.format,
                seed.interval_hours,
                &seed.category,
                &seed.action,
            )?;
            added += 1;
        }
        Ok(added)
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

fn list_row(row: &Row<'_>) -> rusqlite::Result<ListRow> {
    Ok(ListRow {
        id: row.get(0)?,
        url: row.get(1)?,
        format: row.get(2)?,
        interval_hours: row.get::<_, i64>(3)?.max(1) as u64,
        enabled: row.get::<_, i64>(4)? != 0,
        blocked_rules: row.get::<_, i64>(5)? as usize,
        allowed_rules: row.get::<_, i64>(6)? as usize,
        skipped: row.get::<_, i64>(7)? as usize,
        bad_regex: row.get::<_, i64>(8)? as usize,
        last_error: row.get(9)?,
        updated_unix: row.get(10)?,
        category: row.get(11)?,
        action: row.get(12)?,
    })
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
