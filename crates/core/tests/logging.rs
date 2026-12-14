//! Phase 2 query log: answered queries land in SQLite with rcode, blocked flag,
//! qtype and client; retention bounds are tested in the module itself.

mod common;

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_proto::rr::RecordType;
use tokio::net::UdpSocket;

fn temp_db(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "ferrous-test-querylog-{tag}-{}.db",
        std::process::id()
    ))
}

fn temp_list(tag: &str, content: &str) -> String {
    let path = std::env::temp_dir().join(format!(
        "ferrous-test-loglist-{tag}-{}.txt",
        std::process::id()
    ));
    std::fs::write(&path, content).expect("write temp list");
    path.to_string_lossy().into_owned()
}

fn count_rows(db: &PathBuf) -> usize {
    let Ok(connection) = rusqlite::Connection::open(db) else {
        return 0;
    };
    connection
        .query_row("SELECT count(*) FROM queries", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_or(0, |count| count as usize)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_and_forwarded_queries_are_logged() {
    let db = temp_db("main");
    let list = temp_list("main", "ads.example.com\n");
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.query_log = Some(db.clone());
        config.query_log_retention_days = 7;
        config.lists.push(ferrous_core::config::ListSource {
            url: list,
            interval_hours: 1,
            format: "auto".to_string(),
            category: "ads".to_string(),
            action: "block".to_string(),
        });
    })
    .await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    let _ = common::ask(
        &client,
        &common::query_bytes(1, "clean.example.com.", RecordType::A),
        listen,
        1,
    )
    .await;
    let _ = common::ask(
        &client,
        &common::query_bytes(2, "ads.example.com.", RecordType::A),
        listen,
        2,
    )
    .await;

    // The writer flushes on idle; poll until both rows are visible.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while count_rows(&db) < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(count_rows(&db), 2, "both queries must be logged");

    let connection = rusqlite::Connection::open(&db).expect("open db");
    let rows: Vec<(i64, String, String, u16, u16, bool, i64)> = {
        let mut statement = connection
            .prepare(
                "SELECT ts, client, name, qtype, rcode, blocked, latency_us \
                 FROM queries ORDER BY id",
            )
            .expect("prepare");
        statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("rows")
    };

    assert_eq!(rows.len(), 2);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;

    for (ts, client_ip, _, qtype, rcode, _, latency) in &rows {
        assert!((now - ts).abs() < 60, "timestamp must be recent");
        assert_eq!(client_ip, "127.0.0.1");
        assert_eq!(*qtype, u16::from(RecordType::A));
        assert_eq!(*rcode, 0, "NOERROR");
        assert!(*latency < 10_000_000);
    }

    assert_eq!(rows[0].2, "clean.example.com");
    assert!(!rows[0].5, "forwarded query must not be marked blocked");
    assert_eq!(rows[1].2, "ads.example.com");
    assert!(rows[1].5, "blocked query must be marked blocked");

    let _ = std::fs::remove_file(&db);
}
