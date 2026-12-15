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
use crate::source::{self, LoadOutcome};
use crate::state::{ListRow, SeedList, Store};

/// How often the supervisor looks for lists that are due.
const TICK: Duration = Duration::from_secs(60);

/// Seeds an empty store from config, loads every enabled list, and starts the
/// refresh supervisor.
pub async fn start(config: &Config, store: Arc<Store>) -> Result<Filter> {
    let seeded = store.seed_lists(&resolve_seeds(config)?)?;
    if seeded > 0 {
        info!(seeded, "seeded blocklist subscriptions from config");
    }

    let client = source::http_client()?;
    let filter = Filter::new();
    load_all(&client, &store, &filter, &config.allowlist).await;
    spawn_supervisor(client, Arc::clone(&store), filter.clone());
    Ok(filter)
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

async fn load_all(client: &reqwest::Client, store: &Store, filter: &Filter, allowlist: &[String]) {
    let lists = match store.enabled_lists() {
        Ok(lists) => lists,
        Err(err) => {
            warn!(error = %err, "could not read enabled lists from the state database");
            Vec::new()
        }
    };

    let mut tasks = tokio::task::JoinSet::new();
    for row in lists {
        let client = client.clone();
        let url = row.url.clone();
        let format = row.format.clone();
        tasks.spawn(async move { (row, source::load(&client, &url, &format).await) });
    }

    let mut state = FilterState {
        lists: Vec::new(),
        clients: store.client_scopes().unwrap_or_default(),
        allow: source::build_allowlist(allowlist),
        ..FilterState::default()
    };
    // Compile enabled services and client overrides before serving starts.
    match crate::services::snapshot(store) {
        Ok(services) => {
            state.services = services.matchers;
            state.client_services = services.client_overrides;
        }
        Err(err) => warn!(error = %err, "could not load blocked services"),
    }
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((row, Ok((engine, outcome)))) => {
                record(store, &row, &outcome);
                state.set_list(matcher(&row, engine));
            }
            Ok((row, Err(err))) => {
                let outcome = LoadOutcome {
                    error: Some(err.clone()),
                    ..LoadOutcome::default()
                };
                record(store, &row, &outcome);
            }
            Err(err) => warn!(error = %err, "list load task failed"),
        }
    }
    filter.replace(state);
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

fn spawn_supervisor(client: reqwest::Client, store: Arc<Store>, filter: Filter) {
    tokio::spawn(async move {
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
                refresh_row(&client, &store, &filter, &row).await;
            }
        }
    });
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
    filter.with_mut(|state| state.set_list(matcher(&row, engine)));
    Ok(())
}

/// Removes a list's matcher (deleted or disabled list).
pub fn uninstall_list(filter: &Filter, id: i64) {
    filter.with_mut(|state| state.remove_list(id));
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
}
