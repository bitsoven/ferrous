//! Read side of the query log, for the UI and Guardian (Phase 3/4).
//!
//! The connection is opened lazily and kept per reader: opening SQLite on every
//! quota check or API request costs about a millisecond and contends with the
//! writer's WAL lock. A poisoned/replaced database drops the handle and is
//! reopened on the next call. SQLite WAL allows this reader alongside the
//! writer; the Mutex only serializes our own calls.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags, params};

use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRow {
    pub ts: i64,
    pub client: String,
    pub name: String,
    pub qtype: u16,
    pub rcode: u16,
    pub blocked: bool,
    pub latency_us: u64,
    pub category: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DayStat {
    pub date: String,
    pub total: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountStat {
    pub key: String,
    pub count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub days: Vec<DayStat>,
    pub top_blocked: Vec<CountStat>,
    pub top_queried: Vec<CountStat>,
    pub top_clients: Vec<CountStat>,
}

/// One client IP's query count and latest query time since a cutoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientActivity {
    pub client: String,
    pub queries: u64,
    pub last_seen_unix: i64,
}

#[derive(Debug, Clone, Default)]
pub struct LogFilter {
    pub limit: usize,
    pub offset: usize,
    pub blocked_only: bool,
    pub client: Option<String>,
    /// Case-insensitive substring match on domain, client IP or reason.
    pub search: Option<String>,
}

/// Masks a client IP for display when anonymization is enabled: IPv4 keeps its
/// /24 (`192.168.1.42` -> `192.168.1.0`), IPv6 keeps its /64
/// (`2001:db8:1:2:3:4:5:6` -> `2001:db8:1:2::`). Unparsable values are replaced
/// with `unknown` so they never leak through unmasked.
pub fn mask_client(raw: &str) -> String {
    let mask_v4 = |ip: Ipv4Addr| {
        let [a, b, c, _] = ip.octets();
        Ipv4Addr::new(a, b, c, 0).to_string()
    };
    match raw.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => mask_v4(ip),
        Ok(IpAddr::V6(ip)) => match ip.to_ipv4_mapped() {
            Some(ip) => mask_v4(ip),
            None => {
                let [a, b, c, d, ..] = ip.segments();
                Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).to_string()
            }
        },
        Err(_) => "unknown".to_string(),
    }
}

pub struct LogReader {
    path: PathBuf,
    connection: Mutex<Option<Connection>>,
}

impl LogReader {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            connection: Mutex::new(None),
        }
    }

    pub fn page(&self, filter: &LogFilter) -> Result<(u64, Vec<LogRow>)> {
        self.with_connection(|conn| page_on(conn, filter))
    }

    /// Timestamps of non-blocked queries for one client and list category since
    /// `since`, ascending. Used by Guardian to derive active usage.
    pub fn category_timestamps(
        &self,
        client: &str,
        category: &str,
        since: i64,
    ) -> Result<Vec<i64>> {
        self.with_connection(|conn| {
            let mut statement = conn
                .prepare(
                    "SELECT ts FROM queries WHERE client = ?1 AND category = ?2 AND ts >= ?3 AND blocked = 0 ORDER BY ts",
                )
                .map_err(map_err)?;
            let rows = statement
                .query_map(params![client, category, since], |row| row.get::<_, i64>(0))
                .map_err(map_err)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    pub fn stats(&self, days: u32) -> Result<Stats> {
        self.with_connection(|conn| stats_on(conn, days))
    }

    /// Query counts and last query time per client IP since `since`.
    pub fn client_activity(&self, since: i64) -> Result<Vec<ClientActivity>> {
        self.with_connection(|conn| {
            let mut statement = conn
                .prepare(
                    "SELECT client, count(*), max(ts) FROM queries WHERE ts >= ?1 GROUP BY client",
                )
                .map_err(map_err)?;
            let rows = statement
                .query_map(params![since], |row| {
                    Ok(ClientActivity {
                        client: row.get(0)?,
                        queries: row.get::<_, i64>(1)?.max(0) as u64,
                        last_seen_unix: row.get::<_, Option<i64>>(2)?.unwrap_or(0),
                    })
                })
                .map_err(map_err)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    /// All-time totals in one scan instead of two separate `count(*)` runs.
    pub fn totals(&self) -> Result<(u64, u64)> {
        self.with_connection(|conn| {
            conn.query_row(
                "SELECT count(*), coalesce(sum(blocked), 0) FROM queries",
                [],
                |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
            )
            .map_err(map_err)
        })
    }

    fn with_connection<T>(&self, query: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut guard = self
            .connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_none() {
            *guard = Some(open(&self.path)?);
        }
        let conn = guard.as_ref().ok_or_else(|| Error::NotFound)?;
        match query(conn) {
            Ok(value) => Ok(value),
            Err(err) => {
                // A replaced/unreadable database should not poison the reader.
                *guard = None;
                Err(err)
            }
        }
    }
}

fn page_on(conn: &Connection, filter: &LogFilter) -> Result<(u64, Vec<LogRow>)> {
    let (clause, args) = where_clause(filter);
    let total: u64 = conn
        .query_row(
            &format!("SELECT count(*) FROM queries{clause}"),
            rusqlite::params_from_iter(args.iter()),
            |row| row.get::<_, i64>(0),
        )
        .map(|count| count as u64)
        .map_err(map_err)?;

    let mut statement = conn
        .prepare(&format!(
            "SELECT ts, client, name, qtype, rcode, blocked, latency_us, category, reason FROM queries{clause} ORDER BY id DESC LIMIT ? OFFSET ?"
        ))
        .map_err(map_err)?;
    let mut values: Vec<&dyn rusqlite::ToSql> = args
        .iter()
        .map(|value| value as &dyn rusqlite::ToSql)
        .collect();
    let limit = i64::try_from(filter.limit).unwrap_or(i64::MAX);
    let offset = i64::try_from(filter.offset).unwrap_or(i64::MAX);
    values.push(&limit);
    values.push(&offset);

    let rows = statement
        .query_map(values.as_slice(), |row| {
            Ok(LogRow {
                ts: row.get(0)?,
                client: row.get(1)?,
                name: row.get(2)?,
                qtype: row.get(3)?,
                rcode: row.get(4)?,
                blocked: row.get::<_, i64>(5)? != 0,
                latency_us: row.get::<_, i64>(6)?.max(0) as u64,
                category: row.get(7)?,
                reason: row.get(8)?,
            })
        })
        .map_err(map_err)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(map_err)?;
    Ok((total, rows))
}

fn stats_on(conn: &Connection, days: u32) -> Result<Stats> {
    let since = now() - (i64::from(days) * 86_400);

    let mut statement = conn
        .prepare(
            "SELECT date(ts, 'unixepoch', 'localtime') AS day, count(*), sum(blocked) \
             FROM queries WHERE ts >= ?1 GROUP BY day ORDER BY day",
        )
        .map_err(map_err)?;
    let daily = statement
        .query_map(params![since], |row| {
            Ok(DayStat {
                date: row.get(0)?,
                total: row.get::<_, i64>(1)? as u64,
                blocked: row.get::<_, i64>(2).unwrap_or(0) as u64,
            })
        })
        .map_err(map_err)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(map_err)?;

    let top_blocked = top(conn, "name", "WHERE blocked = 1 AND ts >= ?1", since)?;
    let top_queried = top(conn, "name", "WHERE ts >= ?1", since)?;
    let top_clients = top(conn, "client", "WHERE ts >= ?1", since)?;

    Ok(Stats {
        days: daily,
        top_blocked,
        top_queried,
        top_clients,
    })
}

fn top(conn: &Connection, column: &str, clause: &str, since: i64) -> Result<Vec<CountStat>> {
    let mut statement = conn
        .prepare(&format!(
            "SELECT {column} AS key, count(*) AS c FROM queries {clause} GROUP BY key ORDER BY c DESC LIMIT 10"
        ))
        .map_err(map_err)?;
    let rows = statement
        .query_map(params![since], |row| {
            Ok(CountStat {
                key: row.get(0)?,
                count: row.get::<_, i64>(1)? as u64,
            })
        })
        .map_err(map_err)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(map_err)?;
    Ok(rows)
}

fn where_clause(filter: &LogFilter) -> (String, Vec<String>) {
    let mut conditions = Vec::new();
    let mut args = Vec::new();
    if filter.blocked_only {
        conditions.push("blocked = 1".to_string());
    }
    if let Some(client) = &filter.client {
        conditions.push(format!("client = ?{}", args.len() + 1));
        args.push(client.clone());
    }
    if let Some(search) = &filter.search {
        let param = args.len() + 1;
        conditions.push(format!(
            "(name LIKE ?{param} ESCAPE '\\' OR client LIKE ?{param} ESCAPE '\\' OR COALESCE(reason, '') LIKE ?{param} ESCAPE '\\')"
        ));
        args.push(format!("%{}%", escape_like(search)));
    }
    let clause = if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    };
    (clause, args)
}

/// Escapes LIKE wildcards so user search text matches literally with `ESCAPE '\'`.
fn escape_like(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

fn open(path: &Path) -> Result<Connection> {
    if !path.is_file() {
        return Err(Error::NotFound);
    }
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(map_err)
}

fn map_err(err: rusqlite::Error) -> Error {
    Error::QueryLog(err.to_string())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

#[cfg(test)]
mod tests;
