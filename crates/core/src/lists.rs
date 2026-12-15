//! Blocklist loading, refresh and matcher installation, driven by the store.
//!
//! Config list settings seed an empty store; after that the SQLite rows are the
//! source of truth, so the API can add, remove, disable and refresh lists.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use tracing::{info, warn};

use crate::config::{Config, DEFAULT_INTERVAL_HOURS};
use crate::error::{Error, Result};
use crate::filter::{Filter, FilterState, ListAction, ListMatcher};
use crate::list_cache;
use crate::source::{self, LoadOutcome};
use crate::state::{ListRow, SeedList, Store};

/// How often the supervisor looks for lists that are due.
const TICK: Duration = Duration::from_secs(60);

/// Seeds an empty store from config, installs local files and cached remote
/// snapshots synchronously, and returns a filter ready for listeners. Remote
/// lists that have no cache (or are due) load in the background, then hand off
/// to the refresh supervisor.
pub async fn start(config: &Config, store: Arc<Store>) -> Result<Filter> {
    let seeded = store.seed_lists(&resolve_seeds(config)?)?;
    if seeded > 0 {
        info!(seeded, "seeded blocklist subscriptions from config");
    }

    let client = source::http_client()?;
    let filter = Filter::new();
    filter.replace(initial_state(&store, &config.allowlist));
    let pending = install_fast_lists(&store, &filter);
    if !pending.is_empty() {
        info!(
            pending = pending.len(),
            "remote blocklists will load in the background"
        );
    }
    tokio::spawn(list_task(
        client,
        Arc::clone(&store),
        filter.clone(),
        pending,
    ));
    Ok(filter)
}

fn initial_state(store: &Store, allowlist: &[String]) -> FilterState {
    let mut state = FilterState {
        lists: Vec::new(),
        clients: store.client_scopes().unwrap_or_default(),
        allow: source::build_allowlist(allowlist),
        rules: crate::rules::snapshot(store),
        blocking: store.blocking_settings().unwrap_or_else(|err| {
            warn!(error = %err, "could not load blocking settings; using defaults");
            crate::blocking::BlockingSettings::default()
        }),
        ..FilterState::default()
    };
    match crate::services::snapshot(store) {
        Ok(services) => {
            state.services = services.matchers;
            state.client_services = services.client_overrides;
        }
        Err(err) => warn!(error = %err, "could not load blocked services"),
    }
    state
}

/// Installs local-file lists and cached remote snapshots before listeners
/// bind. Returns the remote lists that still need a background fetch.
fn install_fast_lists(store: &Store, filter: &Filter) -> Vec<ListRow> {
    let lists = match store.enabled_lists() {
        Ok(lists) => lists,
        Err(err) => {
            warn!(error = %err, "could not read enabled lists from the state database");
            return Vec::new();
        }
    };
    let now = unix_now();
    let mut pending = Vec::new();
    for row in lists {
        if !source::is_remote(&row.url) {
            load_local_row(store, filter, &row);
            continue;
        }
        if let Some(engine) = list_cache::load(store, &row) {
            info!(
                url = %row.url,
                blocked = engine.blocked_count(),
                "list restored from cache"
            );
            filter.with_mut(|state| state.set_list(matcher(&row, engine)));
            if is_due(&row, now) {
                pending.push(row);
            }
        } else {
            pending.push(row);
        }
    }
    pending
}

fn load_local_row(store: &Store, filter: &Filter, row: &ListRow) {
    match source::load_local(&row.url, &row.format) {
        Ok((engine, outcome)) => {
            record(store, row, &outcome);
            filter.with_mut(|state| state.set_list(matcher(row, engine)));
        }
        Err(err) => {
            warn!(url = %row.url, error = %err, "local list load failed");
            let outcome = LoadOutcome {
                error: Some(err),
                ..LoadOutcome::default()
            };
            record(store, row, &outcome);
        }
    }
}

/// Loads the initial background batch, then keeps refreshing due lists.
async fn list_task(
    client: reqwest::Client,
    store: Arc<Store>,
    filter: Filter,
    pending: Vec<ListRow>,
) {
    load_pending(&client, &store, &filter, pending).await;
    loop {
        tokio::time::sleep(TICK).await;
        let now = unix_now();
        let due: Vec<ListRow> = store
            .enabled_lists()
            .unwrap_or_default()
            .into_iter()
            .filter(|row| is_due(row, now))
            .collect();
        for row in due {
            let _ = refresh_row(&client, &store, &filter, &row).await;
        }
    }
}

async fn load_pending(
    client: &reqwest::Client,
    store: &Store,
    filter: &Filter,
    rows: Vec<ListRow>,
) {
    let mut tasks = tokio::task::JoinSet::new();
    for row in rows {
        let client = client.clone();
        tasks.spawn(async move {
            let result = source::load(&client, &row.url, &row.format).await;
            (row, result)
        });
    }
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((row, Ok((engine, outcome)))) => {
                if let Err(err) = install_fetched(store, filter, &row, engine, &outcome) {
                    warn!(url = %row.url, error = %err, "could not install loaded list");
                }
            }
            Ok((row, Err(err))) => {
                warn!(url = %row.url, error = %err, "list load failed; keeping previous rules");
                let outcome = LoadOutcome {
                    error: Some(err),
                    ..LoadOutcome::default()
                };
                match store.list(row.id) {
                    Ok(Some(current)) if current.enabled => record(store, &current, &outcome),
                    Ok(_) => {}
                    Err(err) => warn!(error = %err, "could not read list row after failed load"),
                }
            }
            Err(err) => warn!(error = %err, "list load task failed"),
        }
    }
}

/// Installs a fetched list into the live filter unless the row was deleted,
/// disabled or rewritten while the fetch was in flight.
fn install_fetched(
    store: &Store,
    filter: &Filter,
    row: &ListRow,
    engine: ferrous_blocklist::Engine,
    outcome: &LoadOutcome,
) -> Result<()> {
    let Some(current) = store.list(row.id)? else {
        info!(url = %row.url, "list was deleted while loading; discarding result");
        return Ok(());
    };
    if !current.enabled || current.url != row.url || current.format != row.format {
        info!(url = %row.url, "list changed while loading; discarding result");
        return Ok(());
    }
    record(store, &current, outcome);
    if source::is_remote(&current.url) {
        list_cache::save(store, &current, &engine);
    }
    filter.with_mut(|state| state.set_list(matcher(&current, engine)));
    Ok(())
}

fn resolve_seeds(config: &Config) -> Result<Vec<SeedList>> {
    let mut seeds = Vec::new();
    if config.default_lists {
        for list in ferrous_blocklist::DEFAULT_BUNDLE {
            seeds.push(SeedList {
                url: list.url.to_string(),
                format: "auto".to_string(),
                interval_hours: DEFAULT_INTERVAL_HOURS,
                category: "ads".to_string(),
                action: "block".to_string(),
            });
        }
    }
    for list in &config.lists {
        seeds.push(SeedList {
            url: list.url.clone(),
            format: list.format.clone(),
            interval_hours: list.interval_hours,
            category: list.category.clone(),
            action: list.action.clone(),
        });
    }
    if let Some(path) = &config.adlists_file {
        let text = std::fs::read_to_string(path)?;
        for url in source::parse_adlists(&text) {
            seeds.push(SeedList {
                url,
                format: "auto".to_string(),
                interval_hours: DEFAULT_INTERVAL_HOURS,
                category: "ads".to_string(),
                action: "block".to_string(),
            });
        }
    }

    let mut seen = HashSet::new();
    seeds.retain(|seed| seen.insert(seed.url.clone()));
    Ok(seeds)
}

fn matcher(row: &ListRow, engine: ferrous_blocklist::Engine) -> ListMatcher {
    let action = if row.action == "track" {
        ListAction::Track
    } else {
        ListAction::Block
    };
    ListMatcher {
        id: row.id,
        category: row.category.clone(),
        action,
        engine,
    }
}

/// Loads (or reloads) one list and installs its matcher. A failure records the
/// error and keeps the previous matcher.
async fn refresh_row(
    client: &reqwest::Client,
    store: &Store,
    filter: &Filter,
    row: &ListRow,
) -> LoadOutcome {
    match source::load(client, &row.url, &row.format).await {
        Ok((engine, outcome)) => {
            record(store, row, &outcome);
            if source::is_remote(&row.url) {
                list_cache::save(store, row, &engine);
            }
            filter.with_mut(|state| state.set_list(matcher(row, engine)));
            outcome
        }
        Err(err) => {
            warn!(url = %row.url, error = %err, "list load failed; keeping previous rules");
            let outcome = LoadOutcome {
                error: Some(err),
                ..LoadOutcome::default()
            };
            record(store, row, &outcome);
            outcome
        }
    }
}

fn record(store: &Store, row: &ListRow, outcome: &LoadOutcome) {
    if let Err(err) = store.record_list_load(row.id, outcome) {
        warn!(url = %row.url, error = %err, "could not record list load");
    }
}

fn is_due(row: &ListRow, now: i64) -> bool {
    match row.updated_unix {
        None => true,
        Some(attempted) => now.saturating_sub(attempted) >= (row.interval_hours as i64) * 3600,
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

// ------------------------------------------------ operations used by the API ----

/// Re-fetches list `id` now. Returns whether the fetch succeeded; either way the
/// store records the attempt.
pub async fn refresh_list(
    client: &reqwest::Client,
    store: &Store,
    filter: &Filter,
    id: i64,
) -> Result<bool> {
    let row = store.list(id)?.ok_or(Error::NotFound)?;
    let outcome = refresh_row(client, store, filter, &row).await;
    Ok(outcome.error.is_none())
}

/// Compiles a newly inserted list and installs its matcher.
pub async fn install_list(
    client: &reqwest::Client,
    store: &Store,
    filter: &Filter,
    id: i64,
) -> Result<()> {
    let row = store.list(id)?.ok_or(Error::NotFound)?;
    let (engine, outcome) = source::load(client, &row.url, &row.format)
        .await
        .map_err(|err| {
            let outcome = LoadOutcome {
                error: Some(err.clone()),
                ..LoadOutcome::default()
            };
            record(store, &row, &outcome);
            Error::ListFetch(err)
        })?;
    record(store, &row, &outcome);
    if source::is_remote(&row.url) {
        list_cache::save(store, &row, &engine);
    }
    filter.with_mut(|state| state.set_list(matcher(&row, engine)));
    Ok(())
}

/// Removes a list's matcher (deleted or disabled list) and its cached snapshot.
pub fn uninstall_list(store: &Store, filter: &Filter, id: i64) {
    filter.with_mut(|state| state.remove_list(id));
    list_cache::remove(store, id);
}

/// Re-reads client assignments after a client change.
pub fn sync_clients(store: &Store, filter: &Filter) -> Result<()> {
    let clients = store.client_scopes()?;
    filter.with_mut(|state| state.set_clients(clients));
    Ok(())
}

/// Applies a list's current category/action to its installed matcher without
/// re-fetching the list (it stays a no-op for lists that are not loaded).
pub fn update_metadata(store: &Store, filter: &Filter, id: i64) -> Result<()> {
    let row = store.list(id)?.ok_or(Error::NotFound)?;
    let action = if row.action == "track" {
        ListAction::Track
    } else {
        ListAction::Block
    };
    filter.with_mut(|state| state.update_meta(row.id, &row.category, action));
    Ok(())
}

#[cfg(test)]
mod tests {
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

    #[tokio::test]
    async fn start_loads_seeded_local_lists_and_scopes() {
        let path =
            std::env::temp_dir().join(format!("ferrous-lists-test-{}.txt", std::process::id()));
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
        let filter =
            tokio::time::timeout(Duration::from_secs(2), start(&config, Arc::clone(&store)))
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
}
