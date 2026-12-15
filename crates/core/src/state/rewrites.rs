//! Custom DNS rewrite persistence (`A`, `AAAA`, `CNAME`; optional wildcard).

use rusqlite::{Connection, OptionalExtension, params};

use super::{Store, conflict_or, sql_error, unix_now};
use crate::error::{Error, Result};

const REWRITES_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS rewrites (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    domain        TEXT NOT NULL,
    kind          TEXT NOT NULL,
    answer        TEXT NOT NULL,
    created_unix  INTEGER NOT NULL,
    UNIQUE (domain, kind)
);";

const COLUMNS: &str = "id, domain, kind, answer, created_unix";

pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(REWRITES_SCHEMA)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteRow {
    pub id: i64,
    pub domain: String,
    pub kind: String,
    pub answer: String,
    pub created_unix: i64,
}

fn rewrite_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RewriteRow> {
    Ok(RewriteRow {
        id: row.get(0)?,
        domain: row.get(1)?,
        kind: row.get(2)?,
        answer: row.get(3)?,
        created_unix: row.get(4)?,
    })
}

impl Store {
    pub fn rewrites(&self) -> Result<Vec<RewriteRow>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare(&format!("SELECT {COLUMNS} FROM rewrites ORDER BY id"))
            .map_err(sql_error)?;
        statement
            .query_map([], rewrite_row)
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)
    }

    pub fn rewrite(&self, id: i64) -> Result<Option<RewriteRow>> {
        let conn = self.conn();
        conn.query_row(
            &format!("SELECT {COLUMNS} FROM rewrites WHERE id = ?1"),
            params![id],
            rewrite_row,
        )
        .optional()
        .map_err(sql_error)
    }

    pub fn insert_rewrite(&self, domain: &str, kind: &str, answer: &str) -> Result<RewriteRow> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        tx.execute(
            "INSERT INTO rewrites (domain, kind, answer, created_unix) VALUES (?1, ?2, ?3, ?4)",
            params![domain, kind, answer, unix_now()],
        )
        .map_err(|err| conflict_or(err, format!("rewrite already exists for {domain} ({kind})")))?;
        let id = tx.last_insert_rowid();
        let row = tx
            .query_row(
                &format!("SELECT {COLUMNS} FROM rewrites WHERE id = ?1"),
                params![id],
                rewrite_row,
            )
            .map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        Ok(row)
    }

    pub fn update_rewrite(
        &self,
        id: i64,
        domain: &str,
        kind: &str,
        answer: &str,
    ) -> Result<RewriteRow> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        let changed = tx
            .execute(
                "UPDATE rewrites SET domain = ?2, kind = ?3, answer = ?4 WHERE id = ?1",
                params![id, domain, kind, answer],
            )
            .map_err(|err| {
                conflict_or(err, format!("rewrite already exists for {domain} ({kind})"))
            })?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        let row = tx
            .query_row(
                &format!("SELECT {COLUMNS} FROM rewrites WHERE id = ?1"),
                params![id],
                rewrite_row,
            )
            .map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        Ok(row)
    }

    pub fn delete_rewrite(&self, id: i64) -> Result<()> {
        self.execute("DELETE FROM rewrites WHERE id = ?1", params![id])
    }
}
