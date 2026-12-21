//! Rollup-backed SQL queries for per-device risk reports.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::Value;
use rusqlite::{Connection, params_from_iter};

use super::{RiskCategoryRow, RiskDayRow, RiskDomainRow, RiskQueryRow, is_risk_category};
use crate::error::Result;

const TOP_RISK_DOMAINS: usize = 15;
const TOP_NEW_DOMAINS: usize = 15;
const RECENT_RISKY_LIMIT: usize = 20;

fn db<T>(result: rusqlite::Result<T>) -> Result<T> {
    result.map_err(super::super::map_err)
}

#[derive(Debug)]
struct DomainAccum {
    category: Option<String>,
    queries: u64,
    blocked: u64,
    first_seen: i64,
    last_seen: i64,
}

fn placeholders(count: usize) -> String {
    vec!["?"; count].join(",")
}

fn clients_clause(clients: &[String]) -> (String, Vec<Value>) {
    let args = clients
        .iter()
        .map(|client| Value::Text(client.clone()))
        .collect();
    (format!("client IN ({})", placeholders(clients.len())), args)
}

/// Local calendar-day window: last `days` days ending on `now`'s local date.
pub(super) fn window_dates(conn: &Connection, days: u32, now: i64) -> Result<(String, String)> {
    let end: String = db(conn.query_row(
        "SELECT date(?1, 'unixepoch', 'localtime')",
        [now],
        |row| row.get(0),
    ))?;
    let start: String = db(conn.query_row(
        "SELECT date(?1, 'unixepoch', 'localtime', ?2)",
        rusqlite::params![now, format!("-{} days", days.saturating_sub(1))],
        |row| row.get(0),
    ))?;
    Ok((start, end))
}

pub(super) fn start_epoch(conn: &Connection, start_date: &str) -> Result<i64> {
    db(conn.query_row(
        "SELECT CAST(strftime('%s', ?1 || ' 00:00:00', 'utc') AS INTEGER)",
        [start_date],
        |row| row.get(0),
    ))
}

pub(super) fn daily_on(
    conn: &Connection,
    clients: &[String],
    start: &str,
    end: &str,
) -> Result<Vec<RiskDayRow>> {
    let (clause, mut args) = clients_clause(clients);
    args.push(Value::Text(start.to_string()));
    args.push(Value::Text(end.to_string()));
    let sql = format!(
        "SELECT day, SUM(total), COALESCE(SUM(blocked), 0), COALESCE(SUM(risky), 0) \
         FROM device_daily WHERE {clause} AND day >= ? AND day <= ? \
         GROUP BY day ORDER BY day"
    );
    let mut statement = db(conn.prepare(&sql))?;
    let rows = db(statement.query_map(params_from_iter(args.iter()), |row| {
        Ok(RiskDayRow {
            date: row.get(0)?,
            total: row.get::<_, i64>(1)?.max(0) as u64,
            blocked: row.get::<_, i64>(2)?.max(0) as u64,
            risky: row.get::<_, i64>(3)?.max(0) as u64,
        })
    }))?;
    let mut daily = db(rows.collect::<rusqlite::Result<Vec<_>>>())?;
    daily.sort_by(|a, b| a.date.cmp(&b.date));
    Ok(daily)
}

pub(super) fn categories_on(
    conn: &Connection,
    clients: &[String],
    start: &str,
    end: &str,
) -> Result<(Vec<RiskCategoryRow>, u64, u64)> {
    let (clause, mut args) = clients_clause(clients);
    args.push(Value::Text(start.to_string()));
    args.push(Value::Text(end.to_string()));
    let sql = format!(
        "SELECT category, SUM(total), COALESCE(SUM(blocked), 0), COALESCE(MAX(last_ts), 0) \
         FROM device_categories WHERE {clause} AND day >= ? AND day <= ? \
         GROUP BY category"
    );
    let mut statement = db(conn.prepare(&sql))?;
    let rows = db(statement.query_map(params_from_iter(args.iter()), |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?.max(0) as u64,
            row.get::<_, i64>(2)?.max(0) as u64,
            row.get::<_, i64>(3)?,
        ))
    }))?;

    let mut categories = Vec::new();
    let (mut risky, mut risky_blocked) = (0, 0);
    for row in rows {
        let (category, queries, blocked, last_seen) = db(row)?;
        let is_risky = is_risk_category(&category);
        if is_risky {
            risky += queries;
            risky_blocked += blocked;
        }
        categories.push(RiskCategoryRow {
            category,
            queries,
            blocked,
            last_seen_unix: last_seen,
            risky: is_risky,
        });
    }
    categories.sort_by(|a, b| {
        b.risky
            .cmp(&a.risky)
            .then_with(|| b.queries.cmp(&a.queries))
            .then_with(|| a.category.cmp(&b.category))
    });
    Ok((categories, risky, risky_blocked))
}

pub(super) fn domains_on(
    conn: &Connection,
    clients: &[String],
    start: &str,
    end: &str,
) -> Result<(Vec<RiskDomainRow>, Vec<RiskDomainRow>)> {
    let mut domains = domain_rows_on(conn, clients, start, end)?;
    let older = seen_before_on(conn, clients, start)?;
    for row in &mut domains {
        row.new_in_period = !older.contains(&row.domain);
    }
    let mut risky: Vec<RiskDomainRow> = domains
        .iter()
        .filter(|row| row.category.as_deref().is_some_and(is_risk_category))
        .cloned()
        .collect();
    sort_domains(&mut risky);
    risky.truncate(TOP_RISK_DOMAINS);

    let mut new_domains = domains;
    new_domains.retain(|row| row.new_in_period);
    sort_domains(&mut new_domains);
    new_domains.truncate(TOP_NEW_DOMAINS);
    Ok((risky, new_domains))
}

fn sort_domains(rows: &mut [RiskDomainRow]) {
    rows.sort_by(|a, b| {
        b.queries
            .cmp(&a.queries)
            .then_with(|| a.domain.cmp(&b.domain))
    });
}

fn domain_rows_on(
    conn: &Connection,
    clients: &[String],
    start: &str,
    end: &str,
) -> Result<Vec<RiskDomainRow>> {
    let (clause, mut args) = clients_clause(clients);
    args.push(Value::Text(start.to_string()));
    args.push(Value::Text(end.to_string()));
    let sql = format!(
        "SELECT name, category, SUM(total), COALESCE(SUM(blocked), 0), \
                MIN(first_ts), MAX(last_ts) \
         FROM device_domains WHERE {clause} AND day >= ? AND day <= ? \
         GROUP BY name, category"
    );
    let mut statement = db(conn.prepare(&sql))?;
    let rows = db(statement.query_map(params_from_iter(args.iter()), |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?.max(0) as u64,
            row.get::<_, i64>(3)?.max(0) as u64,
            row.get::<_, i64>(4)?,
            row.get::<_, i64>(5)?,
        ))
    }))?;

    let mut merged: BTreeMap<String, DomainAccum> = BTreeMap::new();
    for row in rows {
        let (name, category, queries, blocked, first_seen, last_seen) = db(row)?;
        let category = (!category.is_empty()).then_some(category);
        let entry = merged.entry(name).or_insert(DomainAccum {
            category: None,
            queries: 0,
            blocked: 0,
            first_seen,
            last_seen,
        });
        merge_category(&mut entry.category, category);
        entry.queries += queries;
        entry.blocked += blocked;
        entry.first_seen = entry.first_seen.min(first_seen);
        entry.last_seen = entry.last_seen.max(last_seen);
    }
    Ok(merged
        .into_iter()
        .map(|(domain, accum)| RiskDomainRow {
            domain,
            category: accum.category,
            queries: accum.queries,
            blocked: accum.blocked,
            first_seen_unix: accum.first_seen,
            last_seen_unix: accum.last_seen,
            new_in_period: false,
        })
        .collect())
}

fn merge_category(current: &mut Option<String>, incoming: Option<String>) {
    let Some(incoming) = incoming.filter(|value| !value.is_empty()) else {
        return;
    };
    let replace = match current.as_deref() {
        None => true,
        Some(existing) if is_risk_category(existing) => {
            is_risk_category(&incoming) && incoming.as_str() < existing
        }
        Some(_) => is_risk_category(&incoming),
    };
    if replace {
        *current = Some(incoming);
    }
}

fn seen_before_on(conn: &Connection, clients: &[String], start: &str) -> Result<BTreeSet<String>> {
    let (clause, mut args) = clients_clause(clients);
    args.push(Value::Text(start.to_string()));
    let sql = format!("SELECT DISTINCT name FROM device_domains WHERE {clause} AND day < ?");
    let mut statement = db(conn.prepare(&sql))?;
    let rows =
        db(statement.query_map(params_from_iter(args.iter()), |row| row.get::<_, String>(0)))?;
    db(rows.collect::<rusqlite::Result<BTreeSet<_>>>())
}

pub(super) fn recent_risky_on(
    conn: &Connection,
    clients: &[String],
    categories: &[String],
    since: i64,
    now: i64,
) -> Result<Vec<RiskQueryRow>> {
    let mut combined: Vec<(i64, i64, RiskQueryRow)> = Vec::new();
    for category in categories {
        let (clause, mut args) = clients_clause(clients);
        args.push(Value::Text(category.clone()));
        args.push(Value::Integer(since));
        args.push(Value::Integer(now));
        let sql = format!(
            "SELECT id, ts, name, category, blocked, reason FROM queries \
             WHERE {clause} AND category = ? AND ts >= ? AND ts <= ? \
             ORDER BY ts DESC, id DESC LIMIT {RECENT_RISKY_LIMIT}"
        );
        let mut statement = db(conn.prepare(&sql))?;
        let rows = db(statement.query_map(params_from_iter(args.iter()), |row| {
            Ok((
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(0)?,
                RiskQueryRow {
                    ts: row.get(1)?,
                    domain: row.get(2)?,
                    category: row.get(3)?,
                    blocked: row.get::<_, i64>(4)? != 0,
                    reason: row.get(5)?,
                },
            ))
        }))?;
        for row in rows {
            combined.push(db(row)?);
        }
    }
    combined.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    Ok(combined
        .into_iter()
        .take(RECENT_RISKY_LIMIT)
        .map(|(_, _, row)| row)
        .collect())
}
