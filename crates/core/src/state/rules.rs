//! Custom filtering rules: persistence and CRUD.
//!
//! Rule syntax is validated in [`crate::rules`]; this module only stores the
//! text the API accepted, so the engine can be rebuilt after any mutation.

use rusqlite::{Connection, OptionalExtension, Row, params};

use super::{Store, conflict_or, sql_error, unix_now};
use crate::error::{Error, Result};

const RULES_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS filter_rules (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    text          TEXT NOT NULL UNIQUE,
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_unix  INTEGER NOT NULL
);";

pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(RULES_SCHEMA)
}

/// One user rule as persisted; `text` is the raw rule the parser validates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRow {
    pub id: i64,
    pub text: String,
    pub enabled: bool,
    pub created_unix: i64,
}

impl Store {
    /// Every custom rule, oldest first.
    pub fn rules(&self) -> Result<Vec<RuleRow>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare("SELECT id, text, enabled, created_unix FROM filter_rules ORDER BY id")
            .map_err(sql_error)?;
        statement
            .query_map([], rule_row)
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)
    }

    pub fn rule(&self, id: i64) -> Result<Option<RuleRow>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, text, enabled, created_unix FROM filter_rules WHERE id = ?1",
            params![id],
            rule_row,
        )
        .optional()
        .map_err(sql_error)
    }

    /// Inserts a rule. Exact duplicate text is a conflict, enabled or not.
    pub fn insert_rule(&self, text: &str, enabled: bool) -> Result<RuleRow> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        tx.execute(
            "INSERT INTO filter_rules (text, enabled, created_unix) VALUES (?1, ?2, ?3)",
            params![text, enabled, unix_now()],
        )
        .map_err(|err| conflict_or(err, format!("rule already exists: {text}")))?;
        let id = tx.last_insert_rowid();
        let row = tx
            .query_row(
                "SELECT id, text, enabled, created_unix FROM filter_rules WHERE id = ?1",
                params![id],
                rule_row,
            )
            .map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        Ok(row)
    }

    /// Applies a partial update and returns the stored row.
    pub fn update_rule(
        &self,
        id: i64,
        text: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<RuleRow> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        if let Some(text) = text {
            tx.execute(
                "UPDATE filter_rules SET text = ?2 WHERE id = ?1",
                params![id, text],
            )
            .map_err(|err| conflict_or(err, format!("rule already exists: {text}")))?;
        }
        if let Some(enabled) = enabled {
            tx.execute(
                "UPDATE filter_rules SET enabled = ?2 WHERE id = ?1",
                params![id, enabled],
            )
            .map_err(sql_error)?;
        }
        let row = tx
            .query_row(
                "SELECT id, text, enabled, created_unix FROM filter_rules WHERE id = ?1",
                params![id],
                rule_row,
            )
            .optional()
            .map_err(sql_error)?
            .ok_or(Error::NotFound)?;
        tx.commit().map_err(sql_error)?;
        Ok(row)
    }

    pub fn delete_rule(&self, id: i64) -> Result<()> {
        self.execute("DELETE FROM filter_rules WHERE id = ?1", params![id])
    }
}

fn rule_row(row: &Row<'_>) -> rusqlite::Result<RuleRow> {
    Ok(RuleRow {
        id: row.get(0)?,
        text: row.get(1)?,
        enabled: row.get::<_, i64>(2)? != 0,
        created_unix: row.get(3)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_crud_and_duplicates() {
        let store = Store::open(None).expect("store");
        let first = store.insert_rule("||ads.example^", true).expect("insert");
        let second = store.insert_rule("@@||ok.example^", false).expect("insert");
        assert_eq!(store.rules().expect("rules").len(), 2);
        assert!(!second.enabled);

        let duplicate = store.insert_rule("||ads.example^", false);
        assert!(matches!(duplicate, Err(Error::Conflict(_))));

        let updated = store
            .update_rule(first.id, Some("||tracker.example^"), Some(false))
            .expect("update");
        assert_eq!(updated.text, "||tracker.example^");
        assert!(!updated.enabled);
        assert_eq!(updated.created_unix, first.created_unix);

        let conflict = store.update_rule(second.id, Some("||tracker.example^"), None);
        assert!(matches!(conflict, Err(Error::Conflict(_))));

        store.delete_rule(first.id).expect("delete");
        assert!(matches!(store.delete_rule(first.id), Err(Error::NotFound)));
        assert!(matches!(store.rule(first.id), Ok(None)));
        assert!(matches!(
            store.update_rule(999, Some("||x.example^"), None),
            Err(Error::NotFound)
        ));
    }
}
