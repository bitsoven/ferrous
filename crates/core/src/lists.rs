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
                if let Err(err) = install_fetched(store, filter, &row, engine, &outcome).await {
                    warn!(url = %row.url, error = %err, "could not install loaded list");
                }
            }
            Ok((row, Err(err))) => {
                warn!(url = %row.url, error = %err, "list load failed; keeping previous rules");
                let outcome = LoadOutcome {
                    error: Some(err),
                    ..LoadOutcome::default()
                };
                record_if_current(store, &row, &outcome);
            }
            Err(err) => warn!(error = %err, "list load task failed"),
        }
    }
}

/// Installs a fetched list into the live filter unless the row was deleted,
/// disabled or rewritten while the fetch was in flight. The compiled snapshot
/// is encoded and written on the blocking pool so a large list cannot stall
/// DNS/API work on the async runtime while refreshing.
async fn install_fetched(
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
    if !same_origin(&current, row) {
        info!(url = %row.url, "list changed while loading; discarding result");
        return Ok(());
    }
    record(store, &current, outcome);
    let engine = if source::is_remote(&current.url) {
        match store.cache_dir().map(std::path::Path::to_path_buf) {
            Some(dir) => {
                let cache_row = current.clone();
                tokio::task::spawn_blocking(move || {
                    list_cache::save_dir(&dir, &cache_row, &engine);
                    engine
                })
                .await
                .map_err(|err| Error::State(format!("list cache save task failed: {err}")))?
            }
            None => engine,
        }
    } else {
        engine
    };
    filter.with_mut(|state| state.set_list(matcher(&current, engine)));
    Ok(())
}

/// True when the stored row still represents the fetch that was started: it
/// must still be enabled with the same URL, format, category and action.
fn same_origin(current: &ListRow, fetched: &ListRow) -> bool {
    current.enabled
        && current.url == fetched.url
        && current.format == fetched.format
        && current.category == fetched.category
        && current.action == fetched.action
}

fn record_if_current(store: &Store, row: &ListRow, outcome: &LoadOutcome) {
    match store.list(row.id) {
        Ok(Some(current)) if same_origin(&current, row) => record(store, &current, outcome),
        Ok(_) => info!(url = %row.url, "list changed while loading; discarding result"),
        Err(err) => warn!(url = %row.url, error = %err, "could not read list row after load"),
    }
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
            if let Err(err) = install_fetched(store, filter, row, engine, &outcome).await {
                warn!(url = %row.url, error = %err, "could not install refreshed list");
            }
            outcome
        }
        Err(err) => {
            warn!(url = %row.url, error = %err, "list load failed; keeping previous rules");
            let outcome = LoadOutcome {
                error: Some(err),
                ..LoadOutcome::default()
            };
            record_if_current(store, row, &outcome);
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
    match source::load(client, &row.url, &row.format).await {
        Ok((engine, outcome)) => install_fetched(store, filter, &row, engine, &outcome).await,
        Err(err) => {
            let outcome = LoadOutcome {
                error: Some(err.clone()),
                ..LoadOutcome::default()
            };
            record_if_current(store, &row, &outcome);
            Err(Error::ListFetch(err))
        }
    }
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
mod tests;
