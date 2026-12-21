//! Stats aggregation over the incremental per-day rollup tables.
//!
//! The query-log writer maintains `stats_daily`, `stats_domains` and
//! `stats_clients` per local day, so dashboard/statistics requests read a
//! compact aggregate instead of scanning the full retained query log.

use std::collections::HashMap;

use rusqlite::{Connection, params};

use super::{CountStat, DayStat, Stats};
use crate::Result;

const TOP_LIMIT: usize = 10;

/// Last `days` local calendar days ending on `until`'s local date (inclusive).
pub(super) fn stats_on(conn: &Connection, days: u32, until: i64) -> Result<Stats> {
    scan(conn, days.max(1), until).map_err(super::map_err)
}

fn scan(conn: &Connection, days: u32, until: i64) -> rusqlite::Result<Stats> {
    let end_date: String = conn.query_row(
        "SELECT date(?1, 'unixepoch', 'localtime')",
        [until],
        |row| row.get(0),
    )?;
    let start_date: String = conn.query_row(
        "SELECT date(?1, 'unixepoch', 'localtime', ?2)",
        params![until, format!("-{} days", days.saturating_sub(1))],
        |row| row.get(0),
    )?;

    let days = daily_on(conn, &start_date, &end_date)?;
    let domains = domains_on(conn, &start_date, &end_date)?;
    let clients = clients_on(conn, &start_date, &end_date)?;

    let top_blocked = top(domains
        .iter()
        .filter_map(|(key, _, blocked)| (*blocked > 0).then_some((key.as_str(), *blocked))));
    let top_queried = top(domains.iter().map(|(key, total, _)| (key.as_str(), *total)));
    let top_clients = top(clients.iter().map(|(key, count)| (key.as_str(), *count)));
    Ok(Stats {
        days,
        top_blocked,
        top_queried,
        top_clients,
    })
}

fn daily_on(conn: &Connection, start: &str, end: &str) -> rusqlite::Result<Vec<DayStat>> {
    let mut statement = conn.prepare(
        "SELECT day, total, blocked FROM stats_daily
         WHERE day >= ?1 AND day <= ?2 ORDER BY day",
    )?;
    let rows = statement.query_map(params![start, end], |row| {
        Ok(DayStat {
            date: row.get(0)?,
            total: row.get::<_, i64>(1)?.max(0) as u64,
            blocked: row.get::<_, i64>(2)?.max(0) as u64,
        })
    })?;
    rows.collect()
}

type DomainRow = (String, u64, u64);

fn domains_on(conn: &Connection, start: &str, end: &str) -> rusqlite::Result<Vec<DomainRow>> {
    let mut statement = conn.prepare(
        "SELECT name, SUM(total), COALESCE(SUM(blocked), 0)
         FROM stats_domains WHERE day >= ?1 AND day <= ?2 GROUP BY name",
    )?;
    let rows = statement.query_map(params![start, end], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?.max(0) as u64,
            row.get::<_, i64>(2)?.max(0) as u64,
        ))
    })?;
    rows.collect()
}

fn clients_on(conn: &Connection, start: &str, end: &str) -> rusqlite::Result<Vec<(String, u64)>> {
    let mut statement = conn.prepare(
        "SELECT client, SUM(total) FROM stats_clients
         WHERE day >= ?1 AND day <= ?2 GROUP BY client",
    )?;
    let rows = statement.query_map(params![start, end], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?.max(0) as u64,
        ))
    })?;
    let mut merged: HashMap<String, u64> = HashMap::new();
    for row in rows {
        let (client, count) = row?;
        *merged.entry(client).or_default() += count;
    }
    Ok(merged.into_iter().collect())
}

fn top<'a>(items: impl Iterator<Item = (&'a str, u64)>) -> Vec<CountStat> {
    let mut ranked: Vec<(&str, u64)> = items.collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    ranked.truncate(TOP_LIMIT);
    ranked
        .into_iter()
        .map(|(key, count)| CountStat {
            key: key.to_owned(),
            count,
        })
        .collect()
}
