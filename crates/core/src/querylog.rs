//! Bounded-retention SQLite query log.
//!
//! Entries are handed to a background thread through a bounded channel and
//! written in batched transactions. Retention is enforced at startup and then
//! hourly; no unbounded growth or row cap is allowed by policy.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};

const QUEUE_CAPACITY: usize = 8192;
const BATCH_LIMIT: usize = 256;
const RETENTION_INTERVAL: Duration = Duration::from_secs(3600);
const IDLE_TICK: Duration = Duration::from_millis(500);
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

/// Dashboard stats scan every retained row in the window once; this covering
/// index keeps that scan off the table (no per-row table lookups).
const STATS_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS queries_stats_cover ON queries(ts, blocked, name, client)";

/// Per-device risk reports filter by client and time, then aggregate domains.
const DEVICE_RISK_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS queries_client_ts ON queries(client, ts)";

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

/// All-time query counts maintained by the writer and shared with readers.
#[derive(Debug, Default)]
pub struct LogTotals {
    queries: AtomicU64,
    blocked: AtomicU64,
}

impl LogTotals {
    fn new(queries: u64, blocked: u64) -> Arc<Self> {
        Arc::new(Self {
            queries: AtomicU64::new(queries),
            blocked: AtomicU64::new(blocked),
        })
    }

    /// `(queries, blocked)` snapshot.
    pub fn get(&self) -> (u64, u64) {
        (
            self.queries.load(Ordering::Relaxed),
            self.blocked.load(Ordering::Relaxed),
        )
    }

    fn add(&self, queries: u64, blocked: u64) {
        self.queries.fetch_add(queries, Ordering::Relaxed);
        self.blocked.fetch_add(blocked, Ordering::Relaxed);
    }

    fn remove(&self, queries: u64, blocked: u64) {
        let _ = self
            .queries
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(queries))
            });
        let _ = self
            .blocked
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(blocked))
            });
    }
}

#[derive(Debug)]
pub struct QueryLog {
    tx: SyncSender<Entry>,
    dropped: Arc<AtomicU64>,
    totals: Arc<LogTotals>,
    writer: JoinHandle<()>,
}

impl QueryLog {
    /// Opens/creates the DB, applies retention immediately, and spawns a
    /// background writer thread. `retention_days` must be 1..=365; 0 or larger
    /// is Invalid (bounded retention is mandatory, privacy policy).
    #[cfg(test)]
    pub fn start(path: impl AsRef<Path>, retention_days: u32) -> Result<QueryLog, QueryLogError> {
        Self::start_shared(path, Arc::new(AtomicU32::new(retention_days)))
    }

    /// Like `start`, but reads the retention window from a shared atomic on
    /// every prune so API changes take effect without a restart.
    pub fn start_shared(
        path: impl AsRef<Path>,
        retention: Arc<AtomicU32>,
    ) -> Result<QueryLog, QueryLogError> {
        let retention_days = retention.load(Ordering::Relaxed);
        if !(1..=MAX_RETENTION_DAYS).contains(&retention_days) {
            return Err(QueryLogError::Invalid(format!(
                "retention_days must be 1..={MAX_RETENTION_DAYS}, got {retention_days}"
            )));
        }

        let path = path.as_ref();
        crate::state::prepare_sqlite_file(path)?;
        let conn = Connection::open(path)?;
        configure(&conn)?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        prune(&conn, retention_days)?;
        let (queries, blocked) = count_totals(&conn)?;
        let totals = LogTotals::new(queries, blocked);
        crate::state::secure_sqlite_files(path)?;

        let (tx, rx) = mpsc::sync_channel(QUEUE_CAPACITY);
        let writer_totals = Arc::clone(&totals);
        let writer = thread::Builder::new()
            .name("query-log-writer".into())
            .spawn(move || writer_loop(rx, conn, retention, retention_days, writer_totals))?;

        Ok(QueryLog {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
            totals,
            writer,
        })
    }

    /// Shared all-time totals snapshot handle.
    pub fn totals(&self) -> Arc<LogTotals> {
        Arc::clone(&self.totals)
    }

    /// Non-blocking; drops the entry and increments `dropped()` if the queue is
    /// full or the writer has stopped.
    pub fn log(&self, entry: Entry) {
        match self.tx.try_send(entry) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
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

fn count_totals(conn: &Connection) -> rusqlite::Result<(u64, u64)> {
    conn.query_row(
        "SELECT count(*), coalesce(sum(blocked), 0) FROM queries",
        [],
        |row| {
            Ok((
                row.get::<_, i64>(0)?.max(0) as u64,
                row.get::<_, i64>(1)?.max(0) as u64,
            ))
        },
    )
}

fn prune(conn: &Connection, retention_days: u32) -> rusqlite::Result<(u64, u64)> {
    let cutoff = now_unix() - i64::from(retention_days) * SECONDS_PER_DAY;
    let removed = conn.query_row(
        "SELECT count(*), coalesce(sum(blocked), 0) FROM queries WHERE ts < ?1",
        [cutoff],
        |row| {
            Ok((
                row.get::<_, i64>(0)?.max(0) as u64,
                row.get::<_, i64>(1)?.max(0) as u64,
            ))
        },
    )?;
    let deleted = conn.execute("DELETE FROM queries WHERE ts < ?1", [cutoff])? as u64;
    rollups::prune(conn, cutoff)?;
    // Best effort; a missing/unsupported incremental vacuum must not fail logging.
    let _ = conn.execute_batch("PRAGMA incremental_vacuum;");
    Ok((deleted, removed.1))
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
    conn.execute_batch(USAGE_INDEX)?;
    conn.execute_batch(STATS_INDEX)?;
    conn.execute_batch(DEVICE_RISK_INDEX)?;
    rollups::migrate(conn)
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
    rollups::insert_batch(&db_tx, batch)?;
    db_tx.commit()
}

fn writer_loop(
    rx: Receiver<Entry>,
    conn: Connection,
    retention: Arc<AtomicU32>,
    initial_days: u32,
    totals: Arc<LogTotals>,
) {
    let mut last_prune = Instant::now();
    let mut last_days = initial_days;
    let mut batch = Vec::with_capacity(BATCH_LIMIT);

    loop {
        batch.clear();
        // Wake at least every IDLE_TICK even with no new queries so retention
        // changes and hourly pruning still apply on an idle server.
        match rx.recv_timeout(IDLE_TICK) {
            Ok(first) => {
                batch.push(first);
                // Drain the burst; a partial batch is flushed as soon as the
                // queue is momentarily empty, well inside the 500 ms idle bound.
                while batch.len() < BATCH_LIMIT {
                    match rx.try_recv() {
                        Ok(entry) => batch.push(entry),
                        Err(_) => break,
                    }
                }
                if let Err(err) = insert_batch(&conn, &batch) {
                    eprintln!("query log: write failed: {err}");
                } else {
                    let blocked = batch.iter().filter(|entry| entry.blocked).count() as u64;
                    totals.add(batch.len() as u64, blocked);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        let days = retention
            .load(Ordering::Relaxed)
            .clamp(1, MAX_RETENTION_DAYS);
        if days != last_days || last_prune.elapsed() >= RETENTION_INTERVAL {
            match prune(&conn, days) {
                Ok((removed, blocked)) => totals.remove(removed, blocked),
                Err(err) => eprintln!("query log: retention failed: {err}"),
            }
            last_prune = Instant::now();
            last_days = days;
        }
    }
}

mod rollups;

#[cfg(test)]
mod tests;
