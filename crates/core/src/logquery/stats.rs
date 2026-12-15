//! Single-pass aggregation for the dashboard stats endpoint.
//!
//! All four stats (daily totals, top blocked, top queried, top clients) come
//! from one sequential scan of the covering index over the requested window,
//! instead of four SQL scans with temporary GROUP BY B-trees. Local-day
//! boundaries are resolved once per request so `date(..., 'localtime')` is not
//! evaluated per row (it dominated the scan on slow single-core hosts).

use std::collections::HashMap;

use rusqlite::types::{Type, ValueRef};
use rusqlite::{Connection, Row, params};

use super::{CountStat, DayStat, Stats};
use crate::Result;

const TOP_LIMIT: usize = 10;

pub(super) fn stats_on(conn: &Connection, since: i64, until: i64) -> Result<Stats> {
    scan(conn, since, until).map_err(super::map_err)
}

fn scan(conn: &Connection, since: i64, until: i64) -> rusqlite::Result<Stats> {
    // Ordered (local date, epoch of local midnight) for every date in range.
    let bounds = day_bounds(conn, since, until)?;
    let mut daily = vec![(0u64, 0u64); bounds.len()];
    let mut domains: HashMap<String, (u64, u64)> = HashMap::new();
    let mut clients: HashMap<String, u64> = HashMap::new();

    let mut statement =
        conn.prepare("SELECT ts, blocked, name, client FROM queries WHERE ts >= ?1")?;
    let mut rows = statement.query(params![since])?;
    while let Some(row) = rows.next()? {
        let ts = row.get_ref(0)?.as_i64()?;
        let blocked = row.get_ref(1)?.as_i64()? != 0;
        let name = text(row, 2)?;
        let client = text(row, 3)?;

        let bucket = bucket_of(&bounds, ts);
        let day = &mut daily[bucket];
        day.0 += 1;
        day.1 += u64::from(blocked);
        match domains.get_mut(name) {
            Some((total, blocked_count)) => {
                *total += 1;
                *blocked_count += u64::from(blocked);
            }
            None => {
                domains.insert(name.to_owned(), (1, u64::from(blocked)));
            }
        }
        match clients.get_mut(client) {
            Some(count) => *count += 1,
            None => {
                clients.insert(client.to_owned(), 1);
            }
        }
    }

    let days = bounds
        .into_iter()
        .zip(daily)
        .filter(|(_, (total, _))| *total > 0)
        .map(|((date, _), (total, blocked))| DayStat {
            date,
            total,
            blocked,
        })
        .collect();
    let top_blocked = top(domains
        .iter()
        .filter_map(|(key, (_, blocked))| (*blocked > 0).then_some((key.as_str(), *blocked))));
    let top_queried = top(domains
        .iter()
        .map(|(key, (total, _))| (key.as_str(), *total)));
    let top_clients = top(clients.iter().map(|(key, count)| (key.as_str(), *count)));

    Ok(Stats {
        days,
        top_blocked,
        top_queried,
        top_clients,
    })
}

fn day_bounds(conn: &Connection, since: i64, until: i64) -> rusqlite::Result<Vec<(String, i64)>> {
    let mut statement = conn.prepare(
        "WITH RECURSIVE days(day) AS ( \
             SELECT date(?1, 'unixepoch', 'localtime') \
             UNION ALL \
             SELECT date(day, '+1 day') FROM days \
             WHERE day < date(?2, 'unixepoch', 'localtime') \
         ) \
         SELECT day, CAST(strftime('%s', day || ' 00:00:00', 'utc') AS INTEGER) \
         FROM days ORDER BY day",
    )?;
    let rows = statement.query_map(params![since, until], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    rows.collect()
}

/// Index of the local day containing `ts`; rows are in range `since..=until`,
/// and `partition_point` keeps this correct even if rows arrive out of order.
fn bucket_of(bounds: &[(String, i64)], ts: i64) -> usize {
    bounds
        .partition_point(|(_, start)| *start <= ts)
        .saturating_sub(1)
        .min(bounds.len().saturating_sub(1))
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

fn text<'a>(row: &'a Row<'_>, index: usize) -> rusqlite::Result<&'a str> {
    match row.get_ref(index)? {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(err))
        }),
        other => Err(rusqlite::Error::InvalidColumnType(
            index,
            format!("expected TEXT, got {:?}", other.data_type()),
            other.data_type(),
        )),
    }
}
