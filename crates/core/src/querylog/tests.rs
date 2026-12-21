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
fn changed_runtime_retention_prunes_on_next_batch() {
    let path = temp_db("runtime-retention");
    let old = Entry {
        ts_unix: now_unix() - 20 * SECONDS_PER_DAY,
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

    let retention = Arc::new(AtomicU32::new(30));
    let log = QueryLog::start_shared(&path, Arc::clone(&retention)).unwrap();
    log.log(sample("fresh.example"));
    retention.store(7, Ordering::Relaxed);
    log.log(sample("trigger.example"));
    log.shutdown();

    let names: Vec<String> = read_all(&path)
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(names, vec!["fresh.example", "trigger.example"]);
    clean(&path);
}

#[test]
fn changed_retention_prunes_without_new_queries() {
    let path = temp_db("idle-retention");
    let old = Entry {
        ts_unix: now_unix() - 20 * SECONDS_PER_DAY,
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

    let retention = Arc::new(AtomicU32::new(30));
    let log = QueryLog::start_shared(&path, Arc::clone(&retention)).unwrap();
    assert_eq!(read_all(&path).len(), 1);
    retention.store(7, Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        if read_all(&path).is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "idle writer never applied the lowered retention"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    log.shutdown();
    clean(&path);
}

#[cfg(unix)]
#[test]
fn querylog_db_and_sidecars_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let path = temp_db("perms");
    clean(&path);
    let mode_of = |path: &Path| {
        std::fs::metadata(path)
            .unwrap_or_else(|err| panic!("metadata {}: {err}", path.display()))
            .permissions()
            .mode()
            & 0o777
    };
    let log = QueryLog::start(&path, 7).unwrap();
    log.log(sample("perm.example"));
    assert_eq!(mode_of(&path), 0o600);
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", path.display()));
        assert!(sidecar.exists(), "missing {}", sidecar.display());
        assert_eq!(mode_of(&sidecar), 0o600, "{}", sidecar.display());
    }
    log.shutdown();

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("loosen");
    let log = QueryLog::start(&path, 7).unwrap();
    assert_eq!(
        mode_of(&path),
        0o600,
        "existing db mode is tightened on open"
    );
    log.shutdown();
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

#[test]
fn shared_totals_track_inserted_entries_after_drain() {
    let path = temp_db("totals");
    let log = QueryLog::start(&path, 7).unwrap();
    let totals = log.totals();
    let mut blocked = sample("blocked.example");
    blocked.blocked = true;
    log.log(sample("a.example"));
    log.log(sample("b.example"));
    log.log(blocked);
    log.shutdown();
    assert_eq!(totals.get(), (3, 1));
    clean(&path);
}

#[test]
fn rollup_migration_backfills_existing_raw_rows_once() {
    let path = temp_db("rollup-backfill");
    let now = now_unix();
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        for (name, blocked) in [
            ("existing.example", 0),
            ("existing.example", 1),
            ("blocked.example", 1),
        ] {
            conn.execute(
                "INSERT INTO queries(ts, client, name, qtype, rcode, blocked, latency_us)
                 VALUES (?1, '192.0.2.9', ?2, 1, 0, ?3, 10)",
                params![now - 30, name, blocked],
            )
            .unwrap();
        }
    }

    let log = QueryLog::start(&path, 7).unwrap();
    log.shutdown();
    // Starting again must not double-count the backfilled rollups.
    let log = QueryLog::start(&path, 7).unwrap();
    log.shutdown();

    let stats = crate::logquery::LogReader::new(&path)
        .stats(7)
        .expect("stats");
    assert_eq!(stats.days.iter().map(|day| day.total).sum::<u64>(), 3);
    assert_eq!(stats.days.iter().map(|day| day.blocked).sum::<u64>(), 2);
    assert_eq!(stats.top_queried[0].key, "existing.example");
    assert_eq!(stats.top_queried[0].count, 2);
    assert_eq!(stats.top_blocked[0].key, "blocked.example");
    assert_eq!(stats.top_clients[0].count, 3);

    let risk = crate::logquery::LogReader::new(&path)
        .device_risk(&["192.0.2.9".to_string()], 7, now)
        .expect("risk");
    assert_eq!(risk.total_queries, 3);
    assert_eq!(risk.blocked_queries, 2);
    assert_eq!(risk.new_domains.len(), 2);
    clean(&path);
}
