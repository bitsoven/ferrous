//! Query-log reader tests.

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

#[tokio::test]
async fn totals_scan_counts_blocked_once() {
    let path = temp_db("totals");
    let log = QueryLog::start(&path, 7).expect("start");
    let now = now();
    log.log(entry(now - 30, "ads.example", true, "192.0.2.1"));
    log.log(entry(now - 20, "clean.example", false, "192.0.2.1"));
    log.log(entry(now - 10, "tracker.example", true, "192.0.2.2"));
    log.shutdown();

    let reader = LogReader::new(&path);
    assert_eq!(reader.totals().expect("totals"), (3, 2));

    let _ = std::fs::remove_file(&path);
}
