//! Bounded-retention SQLite query log.
//!
//! Entries are handed to a background thread through a bounded channel and
//! written in batched transactions. Retention is enforced at startup and then
//! hourly; no unbounded growth or row cap is allowed by policy.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};
use tokio::sync::mpsc::{self, Receiver, Sender, error::TrySendError};

const QUEUE_CAPACITY: usize = 8192;
const BATCH_LIMIT: usize = 256;
const RETENTION_INTERVAL: Duration = Duration::from_secs(3600);
const MAX_RETENTION_DAYS: u32 = 365;
const SECONDS_PER_DAY: i64 = 86_400;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS queries(
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    client TEXT NOT NULL,
    name TEXT NOT NULL,
    qtype INTEGER NOT NULL,
    rcode INTEGER NOT NULL,
    blocked INTEGER NOT NULL,
    latency_us INTEGER NOT NULL,
    category TEXT,
    reason TEXT
);
CREATE INDEX IF NOT EXISTS queries_ts ON queries(ts);";

/// Columns added after the first release; existing databases are altered in
/// place so no query history is lost on upgrade.
const ADDED_COLUMNS: &[(&str, &str)] = &[("category", "TEXT"), ("reason", "TEXT")];

/// Usage lookup for Guardian quotas: client + category over the current day.
const USAGE_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS queries_client_category ON queries(client, category, ts)";

#[derive(Debug, thiserror::Error)]
pub enum QueryLogError {
    #[error("query log I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("query log sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("query log: {0}")]
    Invalid(String),
}

/// One answered query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ts_unix: i64,
    pub client: String, // IP text
    pub name: String,   // lowercase query name, no trailing dot
    pub qtype: u16,
    pub rcode: u16,
    pub blocked: bool,
    pub latency_us: u64,
    /// Matched list category, when a list matched (Phase 4).
    pub category: Option<String>,
    /// Why it was blocked: paused, household_paused, list:<cat>, quota:<cat>.
    pub reason: Option<String>,
}

#[derive(Debug)]
pub struct QueryLog {
    tx: Sender<Entry>,
    dropped: Arc<AtomicU64>,
    writer: JoinHandle<()>,
}

impl QueryLog {
    /// Opens/creates the DB, applies retention immediately, and spawns a
    /// background writer thread. `retention_days` must be 1..=365; 0 or larger
    /// is Invalid (bounded retention is mandatory, privacy policy).
    pub fn start(path: impl AsRef<Path>, retention_days: u32) -> Result<QueryLog, QueryLogError> {
        if !(1..=MAX_RETENTION_DAYS).contains(&retention_days) {
            return Err(QueryLogError::Invalid(format!(
                "retention_days must be 1..={MAX_RETENTION_DAYS}, got {retention_days}"
            )));
        }

        let conn = Connection::open(path.as_ref())?;
        configure(&conn)?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        prune(&conn, retention_days)?;

        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        let writer = thread::Builder::new()
            .name("query-log-writer".into())
            .spawn(move || writer_loop(rx, conn, retention_days))?;

        Ok(QueryLog {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
            writer,
        })
    }

    /// Non-blocking; drops the entry and increments `dropped()` if the queue is
    /// full or the writer has stopped.
    pub fn log(&self, entry: Entry) {
        match self.tx.try_send(entry) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Entries dropped because the queue was full / writer gone.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Stops the writer and waits for the queue to drain. Call on shutdown.
    pub fn shutdown(self) {
        let QueryLog { tx, writer, .. } = self;
        drop(tx);
        if writer.join().is_err() {
            eprintln!("query log: writer thread panicked");
        }
    }
}

fn configure(conn: &Connection) -> Result<(), QueryLogError> {
    conn.query_row("PRAGMA journal_mode = WAL", [], |row| {
        row.get::<_, String>(0)
    })?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    Ok(())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

fn prune(conn: &Connection, retention_days: u32) -> rusqlite::Result<()> {
    let cutoff = now_unix() - i64::from(retention_days) * SECONDS_PER_DAY;
    conn.execute("DELETE FROM queries WHERE ts < ?1", [cutoff])?;
    // Best effort; a missing/unsupported incremental vacuum must not fail logging.
    let _ = conn.execute_batch("PRAGMA incremental_vacuum;");
    Ok(())
}

fn borrow_text(value: &Option<String>) -> Option<&str> {
    value.as_deref()
}

/// Adds columns missing from databases created by older releases.
fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    let mut statement = conn.prepare("PRAGMA table_info(queries)")?;
    let existing: Vec<String> = statement
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(statement);

    for (name, sql_type) in ADDED_COLUMNS {
        if !existing.iter().any(|column| column == name) {
            conn.execute_batch(&format!("ALTER TABLE queries ADD COLUMN {name} {sql_type}"))?;
        }
    }
    conn.execute_batch(USAGE_INDEX)
}

fn insert_batch(conn: &Connection, batch: &[Entry]) -> rusqlite::Result<()> {
    let db_tx = conn.unchecked_transaction()?;
    {
        let mut stmt = db_tx.prepare_cached(
            "INSERT INTO queries(ts, client, name, qtype, rcode, blocked, latency_us, category, reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        for entry in batch {
            stmt.execute(params![
                entry.ts_unix,
                entry.client,
                entry.name,
                entry.qtype,
                entry.rcode,
                entry.blocked,
                i64::try_from(entry.latency_us).unwrap_or(i64::MAX),
                borrow_text(&entry.category),
                borrow_text(&entry.reason),
            ])?;
        }
    }
    db_tx.commit()
}

fn writer_loop(mut rx: Receiver<Entry>, conn: Connection, retention_days: u32) {
    let mut last_prune = Instant::now();
    let mut batch = Vec::with_capacity(BATCH_LIMIT);

    loop {
        batch.clear();
        let Some(first) = rx.blocking_recv() else {
            break;
        };
        batch.push(first);
        // Drain the burst; a partial batch is flushed as soon as the queue is
        // momentarily empty, well inside the 500 ms idle bound.
        while batch.len() < BATCH_LIMIT {
            match rx.try_recv() {
                Ok(entry) => batch.push(entry),
                Err(_) => break,
            }
        }

        if let Err(err) = insert_batch(&conn, &batch) {
            eprintln!("query log: write failed: {err}");
        }

        if last_prune.elapsed() >= RETENTION_INTERVAL {
            if let Err(err) = prune(&conn, retention_days) {
                eprintln!("query log: retention failed: {err}");
            }
            last_prune = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn temp_db(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.subsec_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "ferrous_querylog_{}_{tag}_{seq}_{nanos}.db",
            std::process::id()
        ))
    }

    fn clean(path: &Path) {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = path.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(name);
        }
    }

    fn sample(name: &str) -> Entry {
        Entry {
            ts_unix: now_unix(),
            client: "192.0.2.53".into(),
            name: name.into(),
            qtype: 1,
            rcode: 0,
            blocked: false,
            latency_us: 1234,
            category: None,
            reason: None,
        }
    }

    fn read_all(path: &Path) -> Vec<Entry> {
        let conn = Connection::open(path).unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT ts, client, name, qtype, rcode, blocked, latency_us, category, reason
                 FROM queries ORDER BY id",
            )
            .unwrap();
        let rows = stmt
            .query_map([], |row| {
                Ok(Entry {
                    ts_unix: row.get(0)?,
                    client: row.get(1)?,
                    name: row.get(2)?,
                    qtype: row.get(3)?,
                    rcode: row.get(4)?,
                    blocked: row.get::<_, i64>(5)? != 0,
                    latency_us: u64::try_from(row.get::<_, i64>(6)?).unwrap_or(u64::MAX),
                    category: row.get(7)?,
                    reason: row.get(8)?,
                })
            })
            .unwrap();
        rows.collect::<Result<Vec<_>, _>>().unwrap()
    }

    #[test]
    fn persists_exact_entries() {
        let path = temp_db("persist");
        let mut blocked = sample("ads.example");
        blocked.qtype = 28;
        blocked.rcode = 3;
        blocked.blocked = true;
        blocked.latency_us = 77;

        let entries = vec![
            sample("example.com"),
            blocked,
            Entry {
                ts_unix: now_unix() - 60,
                client: "2001:db8::1".into(),
                name: "ipv6.example".into(),
                qtype: 1,
                rcode: 0,
                blocked: false,
                latency_us: 0,
                category: None,
                reason: None,
            },
        ];

        let log = QueryLog::start(&path, 7).unwrap();
        for entry in &entries {
            log.log(entry.clone());
        }
        assert_eq!(log.dropped(), 0);
        log.shutdown();

        assert_eq!(read_all(&path), entries);
        clean(&path);
    }

    #[test]
    fn retention_removes_old_rows() {
        let path = temp_db("retention");
        let old = Entry {
            ts_unix: now_unix() - 10 * SECONDS_PER_DAY,
            client: "10.0.0.9".into(),
            name: "old.example".into(),
            qtype: 1,
            rcode: 0,
            blocked: false,
            latency_us: 5,
            category: None,
            reason: None,
        };
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA).unwrap();
            conn.execute(
                "INSERT INTO queries(ts, client, name, qtype, rcode, blocked, latency_us)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    old.ts_unix,
                    old.client,
                    old.name,
                    old.qtype,
                    old.rcode,
                    old.blocked,
                    i64::try_from(old.latency_us).unwrap()
                ],
            )
            .unwrap();
        }

        let fresh = sample("fresh.example");
        let log = QueryLog::start(&path, 7).unwrap();
        log.log(fresh.clone());
        log.shutdown();

        assert_eq!(read_all(&path), vec![fresh]);
        clean(&path);
    }

    #[test]
    fn rejects_out_of_range_retention() {
        let path = temp_db("range");
        assert!(matches!(
            QueryLog::start(&path, 0),
            Err(QueryLogError::Invalid(_))
        ));
        assert!(matches!(
            QueryLog::start(&path, 366),
            Err(QueryLogError::Invalid(_))
        ));
        assert!(!path.exists());

        for days in [1, 365] {
            let log = QueryLog::start(&path, days).unwrap();
            log.shutdown();
            clean(&path);
        }
    }
}
