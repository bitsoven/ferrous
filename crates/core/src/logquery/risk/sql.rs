//! SQL queries behind the per-device risk report.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::Value;
use rusqlite::{Connection, params_from_iter};

use super::{
    NON_RISK_CATEGORIES, RiskCategoryRow, RiskDayRow, RiskDomainRow, RiskQueryRow, is_risk_category,
};
use crate::error::Result;

const TOP_RISK_DOMAINS: usize = 15;
const TOP_NEW_DOMAINS: usize = 15;
const RECENT_RISKY_LIMIT: usize = 20;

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

fn non_risk_clause(column: &str) -> String {
    format!(
        "{column} IS NOT NULL AND {column} != '' AND {column} NOT IN ({})",
        placeholders(NON_RISK_CATEGORIES.len())
    )
}

fn push_non_risk(args: &mut Vec<Value>) {
    args.extend(
        NON_RISK_CATEGORIES
            .iter()
            .map(|category| Value::Text((*category).to_string())),
    );
}

pub(super) fn categories_on(
    conn: &Connection,
    clients: &[String],
    since: i64,
    now: i64,
) -> Result<(Vec<RiskCategoryRow>, u64, u64, u64, u64)> {
    let (clause, mut args) = clients_clause(clients);
    args.push(Value::Integer(since));
    args.push(Value::Integer(now));
    let sql = format!(
        "SELECT COALESCE(category, ''), COUNT(*), COALESCE(SUM(blocked), 0), COALESCE(MAX(ts), 0) \
         FROM queries WHERE {clause} AND ts >= ? AND ts <= ? \
         GROUP BY COALESCE(category, '')"
    );
    let mut statement = conn.prepare(&sql).map_err(super::super::map_err)?;
    let mut rows = statement
        .query_map(params_from_iter(args.iter()), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?.max(0) as u64,
                row.get::<_, i64>(2)?.max(0) as u64,
                row.get::<_, i64>(3)?,
            ))
        })
        .map_err(super::super::map_err)?;

    let mut categories = Vec::new();
    let (mut total, mut blocked, mut risky, mut risky_blocked) = (0, 0, 0, 0);
    for row in rows.by_ref() {
        let (category, queries, blocked_count, last_seen) = row.map_err(super::super::map_err)?;
        total += queries;
        blocked += blocked_count;
        if category.is_empty() {
            continue;
        }
        let is_risky = is_risk_category(&category);
        if is_risky {
            risky += queries;
            risky_blocked += blocked_count;
        }
        categories.push(RiskCategoryRow {
            category,
            queries,
            blocked: blocked_count,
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
    Ok((categories, total, blocked, risky, risky_blocked))
}

pub(super) fn domains_on(
    conn: &Connection,
    clients: &[String],
    since: i64,
    now: i64,
) -> Result<(Vec<RiskDomainRow>, Vec<RiskDomainRow>)> {
    let mut domains = domain_rows_on(conn, clients, since, now)?;
    let older = seen_before_on(conn, clients, since)?;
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
    since: i64,
    now: i64,
) -> Result<Vec<RiskDomainRow>> {
    let (clause, mut args) = clients_clause(clients);
    args.push(Value::Integer(since));
    args.push(Value::Integer(now));
    let sql = format!(
        "SELECT name, category, COUNT(*), COALESCE(SUM(blocked), 0), MIN(ts), MAX(ts) \
         FROM queries WHERE {clause} AND ts >= ? AND ts <= ? \
         GROUP BY name, category"
    );
    let mut statement = conn.prepare(&sql).map_err(super::super::map_err)?;
    let mut rows = statement
        .query_map(params_from_iter(args.iter()), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, i64>(2)?.max(0) as u64,
                row.get::<_, i64>(3)?.max(0) as u64,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })
        .map_err(super::super::map_err)?;

    let mut merged: BTreeMap<String, DomainAccum> = BTreeMap::new();
    for row in rows.by_ref() {
        let (name, category, queries, blocked, first_seen, last_seen) =
            row.map_err(super::super::map_err)?;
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

fn seen_before_on(conn: &Connection, clients: &[String], since: i64) -> Result<BTreeSet<String>> {
    let (clause, mut args) = clients_clause(clients);
    args.push(Value::Integer(since));
    let sql = format!("SELECT DISTINCT name FROM queries WHERE {clause} AND ts < ?");
    let mut statement = conn.prepare(&sql).map_err(super::super::map_err)?;
    let rows = statement
        .query_map(params_from_iter(args.iter()), |row| row.get::<_, String>(0))
        .map_err(super::super::map_err)?;
    rows.collect::<rusqlite::Result<BTreeSet<_>>>()
        .map_err(super::super::map_err)
}

pub(super) fn recent_risky_on(
    conn: &Connection,
    clients: &[String],
    since: i64,
    now: i64,
) -> Result<Vec<RiskQueryRow>> {
    let (clause, mut args) = clients_clause(clients);
    args.push(Value::Integer(since));
    args.push(Value::Integer(now));
    push_non_risk(&mut args);
    let sql = format!(
        "SELECT ts, name, category, blocked, reason FROM queries \
         WHERE {clause} AND ts >= ? AND ts <= ? AND {} \
         ORDER BY ts DESC, id DESC LIMIT {RECENT_RISKY_LIMIT}",
        non_risk_clause("category")
    );
    let mut statement = conn.prepare(&sql).map_err(super::super::map_err)?;
    let rows = statement
        .query_map(params_from_iter(args.iter()), |row| {
            Ok(RiskQueryRow {
                ts: row.get(0)?,
                domain: row.get(1)?,
                category: row.get(2)?,
                blocked: row.get::<_, i64>(3)? != 0,
                reason: row.get(4)?,
            })
        })
        .map_err(super::super::map_err)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(super::super::map_err)
}

pub(super) fn daily_on(
    conn: &Connection,
    clients: &[String],
    since: i64,
    now: i64,
) -> Result<Vec<RiskDayRow>> {
    // SQL placeholders bind in textual order: the CASE in SELECT comes before
    // the WHERE clause, so non-risk categories are pushed first.
    let mut args = Vec::new();
    push_non_risk(&mut args);
    let (clause, client_args) = clients_clause(clients);
    args.extend(client_args);
    args.push(Value::Integer(since));
    args.push(Value::Integer(now));
    let sql = format!(
        "SELECT date(ts, 'unixepoch', 'localtime') AS day, COUNT(*), \
         COALESCE(SUM(blocked), 0), \
         COALESCE(SUM(CASE WHEN {} THEN 1 ELSE 0 END), 0) \
         FROM queries WHERE {clause} AND ts >= ? AND ts <= ? \
         GROUP BY day ORDER BY day",
        non_risk_clause("category")
    );
    let mut statement = conn.prepare(&sql).map_err(super::super::map_err)?;
    let rows = statement
        .query_map(params_from_iter(args.iter()), |row| {
            Ok(RiskDayRow {
                date: row.get(0)?,
                total: row.get::<_, i64>(1)?.max(0) as u64,
                blocked: row.get::<_, i64>(2)?.max(0) as u64,
                risky: row.get::<_, i64>(3)?.max(0) as u64,
            })
        })
        .map_err(super::super::map_err)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(super::super::map_err)
}
