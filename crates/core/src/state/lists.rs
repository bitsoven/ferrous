//! Blocklist subscription rows and list CRUD on `Store`.

use rusqlite::{OptionalExtension, Row, params};

use super::{Store, conflict_or, sql_error, unix_now, validate_action, validate_category};
use crate::error::{Error, Result};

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

/// A subscription derived from config, used to seed an empty database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedList {
    pub url: String,
    pub format: String,
    pub interval_hours: u64,
    pub category: String,
    pub action: String,
}

impl Store {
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
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        tx.execute(
            "INSERT INTO lists (url, format, interval_hours, category, action) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![url, format, interval, category, action],
        )
        .map_err(|err| conflict_or(err, format!("list already exists: {url}")))?;
        let id = tx.last_insert_rowid();
        let row = tx
            .query_row(
                &format!("SELECT {LIST_COLUMNS} FROM lists WHERE id = ?1"),
                params![id],
                list_row,
            )
            .map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        Ok(row)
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
