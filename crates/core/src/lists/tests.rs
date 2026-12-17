use super::*;
use crate::state::Store;

fn config() -> Config {
    Config {
        listen: vec!["127.0.0.1:5300".parse().expect("addr")],
        upstream: vec![crate::endpoint::Upstream::Udp(
            "127.0.0.1:53".parse().expect("addr"),
        )],
        default_lists: true,
        lists: vec![crate::config::ListSource {
            url: "/tmp/ferrous-test-list.txt".to_string(),
            interval_hours: 6,
            format: "plain".to_string(),
            category: "ads".to_string(),
            action: "block".to_string(),
        }],
        adlists_file: None,
        ..Config::default()
    }
}

#[test]
fn seeds_include_bundle_config_and_are_deduplicated() {
    let seeds = resolve_seeds(&config()).expect("seeds");
    assert_eq!(seeds.len(), 4, "3 bundle + 1 config");
    assert!(
        seeds
            .iter()
            .any(|seed| seed.url == "/tmp/ferrous-test-list.txt")
    );
    assert!(seeds.iter().any(|seed| seed.url.contains("StevenBlack")));
}

#[test]
fn due_uses_interval_and_last_attempt() {
    let mut row = ListRow {
        id: 1,
        url: "https://x.test/l".into(),
        format: "auto".into(),
        interval_hours: 6,
        enabled: true,
        blocked_rules: 0,
        allowed_rules: 0,
        skipped: 0,
        bad_regex: 0,
        last_error: None,
        updated_unix: Some(1_000),
        category: "ads".into(),
        action: "block".into(),
    };
    assert!(!is_due(&row, 1_000 + 6 * 3600 - 1));
    assert!(is_due(&row, 1_000 + 6 * 3600));
    row.updated_unix = None;
    assert!(is_due(&row, 0));
}

fn engine_blocking(domain: &str) -> ferrous_blocklist::Engine {
    let mut engine = ferrous_blocklist::Engine::new();
    engine.load(
        ferrous_blocklist::Format::AdblockPlus,
        &format!("||{domain}^\n"),
    );
    engine
}

#[tokio::test]
async fn install_fetched_discards_stale_rows_without_recording() {
    let ip: std::net::IpAddr = "192.0.2.60".parse().expect("ip");
    let outcome = LoadOutcome {
        blocked: 1,
        ..LoadOutcome::default()
    };

    let fresh_store = Store::open(None).expect("store");
    let fresh_row = fresh_store
        .insert_list("https://lists.test/a.txt", "auto", 24, "ads", "block")
        .expect("list");
    let fresh_filter = Filter::new();
    install_fetched(
        &fresh_store,
        &fresh_filter,
        &fresh_row,
        engine_blocking("ads.example"),
        &outcome,
    )
    .await
    .expect("install");
    assert_eq!(
        fresh_filter.classify(ip, "ads.example"),
        ferrous_blocklist::Verdict::Blocked
    );
    let recorded = fresh_store.list(fresh_row.id).expect("row").expect("some");
    assert_eq!(recorded.blocked_rules, 1);
    assert!(recorded.updated_unix.is_some());

    enum Change {
        Delete,
        Disable,
        Category,
        Action,
    }
    for change in [
        Change::Delete,
        Change::Disable,
        Change::Category,
        Change::Action,
    ] {
        let store = Store::open(None).expect("store");
        let row = store
            .insert_list("https://lists.test/a.txt", "auto", 24, "ads", "block")
            .expect("list");
        match change {
            Change::Delete => store.delete_list(row.id).expect("delete"),
            Change::Disable => store.set_list_enabled(row.id, false).expect("disable"),
            Change::Category => store.set_list_category(row.id, "social").expect("category"),
            Change::Action => store.set_list_action(row.id, "track").expect("action"),
        }
        let filter = Filter::new();
        install_fetched(
            &store,
            &filter,
            &row,
            engine_blocking("ads.example"),
            &outcome,
        )
        .await
        .expect("discard");
        assert_eq!(
            filter.classify(ip, "ads.example"),
            ferrous_blocklist::Verdict::Unlisted,
            "stale fetched list must not be installed"
        );
        if let Some(current) = store.list(row.id).expect("row") {
            assert_eq!(current.blocked_rules, 0);
            assert!(current.updated_unix.is_none());
        }
    }

    let mut base = fresh_row.clone();
    base.updated_unix = None;
    let mut changed = base.clone();
    changed.enabled = false;
    assert!(!same_origin(&changed, &base));
    let mut changed = base.clone();
    changed.url = "https://lists.test/other.txt".into();
    assert!(!same_origin(&changed, &base));
    let mut changed = base.clone();
    changed.format = "hosts".into();
    assert!(!same_origin(&changed, &base));
    let mut changed = base.clone();
    changed.category = "social".into();
    assert!(!same_origin(&changed, &base));
    let mut changed = base.clone();
    changed.action = "track".into();
    assert!(!same_origin(&changed, &base));
    assert!(same_origin(&base, &base.clone()));
}

#[test]
fn failed_load_records_only_for_unchanged_enabled_row() {
    let store = Store::open(None).expect("store");
    let row = store
        .insert_list("https://lists.test/a.txt", "auto", 24, "ads", "block")
        .expect("list");
    let first_error = LoadOutcome {
        error: Some("fetch failed".into()),
        ..LoadOutcome::default()
    };
    record_if_current(&store, &row, &first_error);
    let recorded = store.list(row.id).expect("row").expect("some");
    assert_eq!(recorded.last_error.as_deref(), Some("fetch failed"));
    let tried_at = recorded.updated_unix.expect("updated");

    store.set_list_enabled(row.id, false).expect("disable");
    let late_error = LoadOutcome {
        error: Some("late failure".into()),
        ..LoadOutcome::default()
    };
    record_if_current(&store, &row, &late_error);
    let disabled = store.list(row.id).expect("row").expect("some");
    assert_eq!(disabled.last_error.as_deref(), Some("fetch failed"));
    assert_eq!(disabled.updated_unix, Some(tried_at));

    store.delete_list(row.id).expect("delete");
    record_if_current(&store, &row, &late_error);
    assert!(store.list(row.id).expect("row").is_none());
}

#[tokio::test]
async fn start_loads_seeded_local_lists_and_scopes() {
    let path = std::env::temp_dir().join(format!("ferrous-lists-test-{}.txt", std::process::id()));
    std::fs::write(&path, "ads.example.com\n").expect("write list");

    let mut config = config();
    config.default_lists = false;
    config.lists = vec![crate::config::ListSource {
        url: path.to_string_lossy().into_owned(),
        interval_hours: 24,
        format: "plain".to_string(),
        category: "ads".to_string(),
        action: "block".to_string(),
    }];
    config.allowlist = vec!["ok.example".to_string()];

    let store = Arc::new(Store::open(None).expect("store"));
    let filter = start(&config, Arc::clone(&store)).await.expect("start");

    let ip: std::net::IpAddr = "192.0.2.50".parse().expect("ip");
    assert_eq!(
        filter.classify(ip, "ads.example.com"),
        ferrous_blocklist::Verdict::Blocked
    );
    assert_eq!(
        filter.classify(ip, "ok.example"),
        ferrous_blocklist::Verdict::Allowed
    );
    assert_eq!(
        filter.classify(ip, "clean.example"),
        ferrous_blocklist::Verdict::Unlisted
    );

    let lists = store.lists().expect("lists");
    assert_eq!(lists.len(), 1);
    assert_eq!(lists[0].blocked_rules, 1);
    assert_eq!(lists[0].last_error, None);
    assert!(lists[0].updated_unix.is_some());
}

/// Minimal HTTP server answering one request at a time; optional gate
/// delays the response until the test releases it.
async fn spawn_list_server(
    body: &'static str,
    gate: Option<tokio::sync::oneshot::Receiver<()>>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let mut gate = gate;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 512];
            while !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                }
            }
            if let Some(receiver) = gate.take() {
                let _ = receiver.await;
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (addr, task)
}

fn remote_config(url: String) -> Config {
    let mut config = config();
    config.default_lists = false;
    config.lists = vec![crate::config::ListSource {
        url,
        interval_hours: 24,
        format: "auto".to_string(),
        category: "ads".to_string(),
        action: "block".to_string(),
    }];
    config
}

#[tokio::test]
async fn start_returns_before_slow_remote_list_loads() {
    let (release, gate) = tokio::sync::oneshot::channel();
    let (addr, _server) = spawn_list_server("||slowads.example^\n", Some(gate)).await;
    let config = remote_config(format!("http://{addr}/list.txt"));
    let store = Arc::new(Store::open(None).expect("store"));
    let started = std::time::Instant::now();
    let filter = tokio::time::timeout(Duration::from_secs(2), start(&config, Arc::clone(&store)))
        .await
        .expect("start must not wait for a remote list")
        .expect("start");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "start blocked for {:?}",
        started.elapsed()
    );
    let ip: std::net::IpAddr = "192.0.2.51".parse().expect("ip");
    assert_eq!(
        filter.classify(ip, "slowads.example"),
        ferrous_blocklist::Verdict::Unlisted
    );

    let _ = release.send(());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while filter.classify(ip, "slowads.example") != ferrous_blocklist::Verdict::Blocked {
        assert!(
            tokio::time::Instant::now() < deadline,
            "background list was never installed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let lists = store.lists().expect("lists");
    assert_eq!(lists[0].blocked_rules, 1);
}

#[tokio::test]
async fn cached_remote_list_restores_synchronously_on_restart() {
    let db = std::env::temp_dir().join(format!(
        "ferrous-lists-cache-test-{}.db",
        std::process::id()
    ));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
    let _ = std::fs::remove_dir_all(format!("{}.cache", db.display()));

    let (addr, server) = spawn_list_server("||cachedads.example^\n", None).await;
    let config = remote_config(format!("http://{addr}/list.txt"));
    let ip: std::net::IpAddr = "192.0.2.52".parse().expect("ip");
    {
        let store = Arc::new(Store::open(Some(&db)).expect("store"));
        let filter = start(&config, Arc::clone(&store))
            .await
            .expect("first start");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while filter.classify(ip, "cachedads.example") != ferrous_blocklist::Verdict::Blocked {
            assert!(
                tokio::time::Instant::now() < deadline,
                "first load never finished"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    server.abort();

    // Second start: the server is gone, yet the cached snapshot is installed
    // before start returns, so blocking is active immediately.
    let store = Arc::new(Store::open(Some(&db)).expect("store"));
    let filter = start(&config, Arc::clone(&store))
        .await
        .expect("second start");
    assert_eq!(
        filter.classify(ip, "cachedads.example"),
        ferrous_blocklist::Verdict::Blocked
    );
    assert_eq!(store.lists().expect("lists")[0].blocked_rules, 1);

    drop(filter);
    drop(store);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
    let _ = std::fs::remove_dir_all(format!("{}.cache", db.display()));
}
