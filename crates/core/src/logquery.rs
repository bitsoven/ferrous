//! Read side of the query log, for the API (Phase 3).
//!
//! Opens the log database read-only on every request; SQLite WAL allows this to
//! run alongside the writer without blocking it.

use std::path::{Path, PathBuf};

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
    pub top_clients: Vec<CountStat>,
}

#[derive(Debug, Clone, Default)]
pub struct LogFilter {
    pub limit: usize,
    pub offset: usize,
    pub blocked_only: bool,
    pub client: Option<String>,
}

pub struct LogReader {
    path: PathBuf,
}

impl LogReader {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn page(&self, filter: &LogFilter) -> Result<(u64, Vec<LogRow>)> {
        let conn = open(&self.path)?;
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

    /// Timestamps of non-blocked queries for one client and list category since
    /// `since`, ascending. Used by Guardian to derive active usage.
    pub fn category_timestamps(
        &self,
        client: &str,
        category: &str,
        since: i64,
    ) -> Result<Vec<i64>> {
        let conn = open(&self.path)?;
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
    }

    pub fn stats(&self, days: u32) -> Result<Stats> {
        let conn = open(&self.path)?;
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

        let top_blocked = self.top(&conn, "name", "WHERE blocked = 1 AND ts >= ?1", since)?;
        let top_clients = self.top(&conn, "client", "WHERE ts >= ?1", since)?;

        Ok(Stats {
            days: daily,
            top_blocked,
            top_clients,
        })
    }

    fn top(
        &self,
        conn: &Connection,
        column: &str,
        clause: &str,
        since: i64,
    ) -> Result<Vec<CountStat>> {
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
    let clause = if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    };
    (clause, args)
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
mod tests {
    use super::*;
    use crate::querylog::{Entry, QueryLog};

    fn temp_db(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("ferrous-logreader-{tag}-{}.db", std::process::id()))
    }

    fn entry(ts: i64, name: &str, blocked: bool, client: &str) -> Entry {
        Entry {
            ts_unix: ts,
            client: client.to_string(),
            name: name.to_string(),
            qtype: 1,
            rcode: 0,
            blocked,
            latency_us: 42,
            category: None,
            reason: None,
        }
    }

    #[tokio::test]
    async fn pages_and_filters_by_blocked_and_client() {
        let path = temp_db("page");
        let log = QueryLog::start(&path, 7).expect("start");
        let now = now();
        log.log(entry(now - 4, "ads.example", true, "192.0.2.1"));
        log.log(entry(now - 3, "clean.example", false, "192.0.2.1"));
        log.log(entry(now - 2, "tracker.example", true, "192.0.2.2"));
        log.shutdown();

        let reader = LogReader::new(&path);
        let (total, rows) = reader
            .page(&LogFilter {
                limit: 10,
                ..LogFilter::default()
            })
            .expect("page");
        assert_eq!(total, 3);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name, "tracker.example", "newest first");
        assert!(rows[0].blocked);
        assert_eq!(rows[0].latency_us, 42);

        let (blocked_total, blocked_rows) = reader
            .page(&LogFilter {
                limit: 10,
                blocked_only: true,
                ..LogFilter::default()
            })
            .expect("blocked page");
        assert_eq!(blocked_total, 2);
        assert_eq!(blocked_rows.len(), 2);

        let (client_total, _) = reader
            .page(&LogFilter {
                limit: 10,
                client: Some("192.0.2.1".to_string()),
                ..LogFilter::default()
            })
            .expect("client page");
        assert_eq!(client_total, 2);

        let (_, empty) = reader
            .page(&LogFilter {
                limit: 10,
                offset: 10,
                ..LogFilter::default()
            })
            .expect("offset page");
        assert!(empty.is_empty());

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn stats_aggregate_days_and_tops() {
        let path = temp_db("stats");
        let log = QueryLog::start(&path, 7).expect("start");
        let now = now();
        log.log(entry(now - 100, "ads.example", true, "192.0.2.1"));
        log.log(entry(now - 90, "ads.example", true, "192.0.2.2"));
        log.log(entry(now - 80, "clean.example", false, "192.0.2.1"));
        log.shutdown();

        let stats = LogReader::new(&path).stats(7).expect("stats");
        let total: u64 = stats.days.iter().map(|day| day.total).sum();
        let blocked: u64 = stats.days.iter().map(|day| day.blocked).sum();
        assert_eq!(total, 3);
        assert_eq!(blocked, 2);
        assert_eq!(stats.top_blocked[0].key, "ads.example");
        assert_eq!(stats.top_blocked[0].count, 2);
        assert_eq!(stats.top_clients[0].count, 2);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_database_is_not_found() {
        let reader = LogReader::new("/nonexistent/ferrous/queries.db");
        assert!(matches!(
            reader.page(&LogFilter::default()),
            Err(Error::NotFound)
        ));
    }
}
