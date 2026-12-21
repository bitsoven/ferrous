//! Incremental per-day stats rollups for the dashboard/statistics endpoint.
//!
//! The writer updates these tables in the same transaction as the query rows,
//! so `LogReader::stats` never scans the full retained query log.

use rusqlite::{Connection, OptionalExtension, params};

use super::Entry;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS stats_daily(
    day     TEXT PRIMARY KEY,
    total   INTEGER NOT NULL,
    blocked INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS stats_domains(
    day     TEXT NOT NULL,
    name    TEXT NOT NULL,
    total   INTEGER NOT NULL,
    blocked INTEGER NOT NULL,
    PRIMARY KEY (day, name)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stats_clients(
    day    TEXT NOT NULL,
    client TEXT NOT NULL,
    total  INTEGER NOT NULL,
    PRIMARY KEY (day, client)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stats_meta(
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);";

const VERSION: &str = "1";

/// Creates rollup tables and backfills them once for databases written by older releases.
pub(super) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SCHEMA)?;
    let version: Option<String> = conn
        .query_row(
            "SELECT value FROM stats_meta WHERE key = 'version'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if version.as_deref() == Some(VERSION) {
        return Ok(());
    }

    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(
        "DELETE FROM stats_daily;
         DELETE FROM stats_domains;
         DELETE FROM stats_clients;
         INSERT INTO stats_daily(day, total, blocked)
             SELECT date(ts, 'unixepoch', 'localtime'), COUNT(*), COALESCE(SUM(blocked), 0)
             FROM queries GROUP BY date(ts, 'unixepoch', 'localtime');
         INSERT INTO stats_domains(day, name, total, blocked)
             SELECT date(ts, 'unixepoch', 'localtime'), name, COUNT(*), COALESCE(SUM(blocked), 0)
             FROM queries GROUP BY date(ts, 'unixepoch', 'localtime'), name;
         INSERT INTO stats_clients(day, client, total)
             SELECT date(ts, 'unixepoch', 'localtime'), client, COUNT(*)
             FROM queries GROUP BY date(ts, 'unixepoch', 'localtime'), client;",
    )?;
    tx.execute(
        "INSERT INTO stats_meta(key, value) VALUES ('version', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [VERSION],
    )?;
    tx.commit()
}

pub(super) fn insert_batch(conn: &Connection, batch: &[Entry]) -> rusqlite::Result<()> {
    let mut daily = conn.prepare_cached(
        "INSERT INTO stats_daily(day, total, blocked)
         VALUES (date(?1, 'unixepoch', 'localtime'), 1, ?2)
         ON CONFLICT(day) DO UPDATE SET
             total = total + 1,
             blocked = blocked + excluded.blocked",
    )?;
    let mut domains = conn.prepare_cached(
        "INSERT INTO stats_domains(day, name, total, blocked)
         VALUES (date(?1, 'unixepoch', 'localtime'), ?2, 1, ?3)
         ON CONFLICT(day, name) DO UPDATE SET
             total = total + 1,
             blocked = blocked + excluded.blocked",
    )?;
    let mut clients = conn.prepare_cached(
        "INSERT INTO stats_clients(day, client, total)
         VALUES (date(?1, 'unixepoch', 'localtime'), ?2, 1)
         ON CONFLICT(day, client) DO UPDATE SET total = total + 1",
    )?;

    for entry in batch {
        let blocked = i64::from(entry.blocked);
        daily.execute(params![entry.ts_unix, blocked])?;
        domains.execute(params![entry.ts_unix, &entry.name, blocked])?;
        clients.execute(params![entry.ts_unix, &entry.client])?;
    }
    Ok(())
}

/// Drops rollup days at or before the retention cutoff day.
pub(super) fn prune(conn: &Connection, cutoff: i64) -> rusqlite::Result<()> {
    let cutoff_day = "date(?1, 'unixepoch', 'localtime')";
    conn.execute(
        &format!("DELETE FROM stats_daily WHERE day <= {cutoff_day}"),
        [cutoff],
    )?;
    conn.execute(
        &format!("DELETE FROM stats_domains WHERE day <= {cutoff_day}"),
        [cutoff],
    )?;
    conn.execute(
        &format!("DELETE FROM stats_clients WHERE day <= {cutoff_day}"),
        [cutoff],
    )?;
    Ok(())
}
