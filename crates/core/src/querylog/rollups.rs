//! Incremental per-day stats and device-risk rollups.
//!
//! The writer updates these tables in the same transaction as the query rows,
//! so dashboard stats and per-device risk reports never scan the full log.

use rusqlite::{Connection, OptionalExtension, params};

use super::Entry;
use crate::risk_category::{NON_RISK_CATEGORIES, is_risk_category};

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
CREATE TABLE IF NOT EXISTS device_daily(
    client  TEXT NOT NULL,
    day     TEXT NOT NULL,
    total   INTEGER NOT NULL,
    blocked INTEGER NOT NULL,
    risky   INTEGER NOT NULL,
    PRIMARY KEY (client, day)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_categories(
    client   TEXT NOT NULL,
    day      TEXT NOT NULL,
    category TEXT NOT NULL,
    total    INTEGER NOT NULL,
    blocked  INTEGER NOT NULL,
    last_ts  INTEGER NOT NULL,
    PRIMARY KEY (client, day, category)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device_domains(
    client    TEXT NOT NULL,
    day       TEXT NOT NULL,
    name      TEXT NOT NULL,
    category  TEXT NOT NULL,
    total     INTEGER NOT NULL,
    blocked   INTEGER NOT NULL,
    first_ts  INTEGER NOT NULL,
    last_ts   INTEGER NOT NULL,
    PRIMARY KEY (client, day, name, category)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stats_meta(
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);";

const VERSION: &str = "2";

const STATS_BACKFILL: &str = "DELETE FROM stats_daily;
     DELETE FROM stats_domains;
     DELETE FROM stats_clients;
     DELETE FROM device_daily;
     DELETE FROM device_categories;
     DELETE FROM device_domains;
     INSERT INTO stats_daily(day, total, blocked)
         SELECT date(ts, 'unixepoch', 'localtime'), COUNT(*), COALESCE(SUM(blocked), 0)
         FROM queries GROUP BY date(ts, 'unixepoch', 'localtime');
     INSERT INTO stats_domains(day, name, total, blocked)
         SELECT date(ts, 'unixepoch', 'localtime'), name, COUNT(*), COALESCE(SUM(blocked), 0)
         FROM queries GROUP BY date(ts, 'unixepoch', 'localtime'), name;
     INSERT INTO stats_clients(day, client, total)
         SELECT date(ts, 'unixepoch', 'localtime'), client, COUNT(*)
         FROM queries GROUP BY date(ts, 'unixepoch', 'localtime'), client;
     INSERT INTO device_daily(client, day, total, blocked, risky)
         SELECT client, date(ts, 'unixepoch', 'localtime'), COUNT(*),
                COALESCE(SUM(blocked), 0),
                COALESCE(SUM(CASE WHEN {RISK} THEN 1 ELSE 0 END), 0)
         FROM queries GROUP BY client, date(ts, 'unixepoch', 'localtime');
     INSERT INTO device_categories(client, day, category, total, blocked, last_ts)
         SELECT client, date(ts, 'unixepoch', 'localtime'), category,
                COUNT(*), COALESCE(SUM(blocked), 0), MAX(ts)
         FROM queries WHERE category IS NOT NULL AND category != ''
         GROUP BY client, date(ts, 'unixepoch', 'localtime'), category;
     INSERT INTO device_domains(client, day, name, category, total, blocked, first_ts, last_ts)
         SELECT client, date(ts, 'unixepoch', 'localtime'), name, COALESCE(category, ''),
                COUNT(*), COALESCE(SUM(blocked), 0), MIN(ts), MAX(ts)
         FROM queries
         GROUP BY client, date(ts, 'unixepoch', 'localtime'), name, COALESCE(category, '');";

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
    let risk = non_risk_sql();
    tx.execute_batch(&STATS_BACKFILL.replace("{RISK}", &risk))?;
    tx.execute(
        "INSERT INTO stats_meta(key, value) VALUES ('version', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [VERSION],
    )?;
    tx.commit()
}

fn non_risk_sql() -> String {
    let list = NON_RISK_CATEGORIES
        .iter()
        .map(|category| format!("'{category}'"))
        .collect::<Vec<_>>()
        .join(",");
    format!("category IS NOT NULL AND category != '' AND category NOT IN ({list})")
}

pub(super) fn insert_batch(conn: &Connection, batch: &[Entry]) -> rusqlite::Result<()> {
    insert_stats(conn, batch)?;
    insert_device(conn, batch)
}

fn insert_stats(conn: &Connection, batch: &[Entry]) -> rusqlite::Result<()> {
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

fn insert_device(conn: &Connection, batch: &[Entry]) -> rusqlite::Result<()> {
    let mut daily = conn.prepare_cached(
        "INSERT INTO device_daily(client, day, total, blocked, risky)
         VALUES (?1, date(?2, 'unixepoch', 'localtime'), 1, ?3, ?4)
         ON CONFLICT(client, day) DO UPDATE SET
             total = total + 1,
             blocked = blocked + excluded.blocked,
             risky = risky + excluded.risky",
    )?;
    let mut categories = conn.prepare_cached(
        "INSERT INTO device_categories(client, day, category, total, blocked, last_ts)
         VALUES (?1, date(?2, 'unixepoch', 'localtime'), ?3, 1, ?4, ?2)
         ON CONFLICT(client, day, category) DO UPDATE SET
             total = total + 1,
             blocked = blocked + excluded.blocked,
             last_ts = MAX(last_ts, excluded.last_ts)",
    )?;
    let mut domains = conn.prepare_cached(
        "INSERT INTO device_domains(client, day, name, category, total, blocked, first_ts, last_ts)
         VALUES (?1, date(?2, 'unixepoch', 'localtime'), ?3, ?4, 1, ?5, ?2, ?2)
         ON CONFLICT(client, day, name, category) DO UPDATE SET
             total = total + 1,
             blocked = blocked + excluded.blocked,
             first_ts = MIN(first_ts, excluded.first_ts),
             last_ts = MAX(last_ts, excluded.last_ts)",
    )?;
    for entry in batch {
        let blocked = i64::from(entry.blocked);
        let category = entry.category.as_deref().unwrap_or("");
        let risky = i64::from(is_risk_category(category));
        daily.execute(params![&entry.client, entry.ts_unix, blocked, risky])?;
        if !category.is_empty() {
            categories.execute(params![&entry.client, entry.ts_unix, category, blocked])?;
        }
        domains.execute(params![
            &entry.client,
            entry.ts_unix,
            &entry.name,
            category,
            blocked
        ])?;
    }
    Ok(())
}

/// Drops rollup days at or before the retention cutoff day.
pub(super) fn prune(conn: &Connection, cutoff: i64) -> rusqlite::Result<()> {
    for table in [
        "stats_daily",
        "stats_domains",
        "stats_clients",
        "device_daily",
        "device_categories",
        "device_domains",
    ] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE day <= date(?1, 'unixepoch', 'localtime')"),
            [cutoff],
        )?;
    }
    Ok(())
}
