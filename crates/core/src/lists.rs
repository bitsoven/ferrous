//! Fetching, parsing, refreshing and swapping blocklists.
//!
//! The compiled [`Engine`] sits behind an `Arc` in an `RwLock`. Query handling
//! clones the `Arc` and classifies without holding the lock, so a refresh never
//! stalls DNS traffic. A failed refresh keeps the previous rules (fail open).

use std::collections::HashSet;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use ferrous_blocklist::{
    DEFAULT_BUNDLE, Engine, Format, Parsed, Verdict, detect, parse, parse_adlists_file,
};
use tracing::{info, warn};

use crate::config::{Config, DEFAULT_INTERVAL_HOURS, ListSource};
use crate::error::{Error, Result};

const FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// Handle to the current matcher. Cheap to clone and safe to read concurrently.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    inner: Arc<RwLock<Arc<Engine>>>,
}

impl Filter {
    pub fn new(engine: Engine) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(engine))),
        }
    }

    pub fn verdict(&self, domain: &str) -> Verdict {
        self.current().classify(domain)
    }

    /// Clones the current engine handle so classification runs lock-free.
    fn current(&self) -> Arc<Engine> {
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        Arc::clone(&guard)
    }

    fn replace(&self, engine: Engine) {
        let mut guard = match self.inner.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Arc::new(engine);
    }
}

/// One subscription and its most recently parsed rules.
struct SourceSlot {
    source: ListSource,
    parsed: Parsed,
}

struct Shared {
    filter: Filter,
    client: reqwest::Client,
    allowlist: Vec<String>,
    slots: Mutex<Vec<SourceSlot>>,
}

/// Builds the initial engine and spawns a refresh task per source.
///
/// With no sources configured this returns an empty filter and touches nothing.
pub async fn start(config: &Config) -> Result<Filter> {
    let sources = resolve_sources(config)?;
    let filter = Filter::default();
    if sources.is_empty() {
        return Ok(filter);
    }

    let client = http_client()?;
    let fetched = fetch_all(&client, &sources).await;
    let slots: Vec<SourceSlot> = sources
        .into_iter()
        .zip(fetched)
        .map(|(source, parsed)| SourceSlot {
            source,
            parsed: parsed.unwrap_or_default(),
        })
        .collect();

    let engine = build_engine(&slots, &config.allowlist);
    info!(
        blocked = engine.blocked_count(),
        allowed = engine.allowed_count(),
        "blocklists loaded"
    );
    filter.replace(engine);

    let shared = Arc::new(Shared {
        filter: filter.clone(),
        client,
        allowlist: config.allowlist.clone(),
        slots: Mutex::new(slots),
    });
    for index in 0..shared.slot_count() {
        tokio::spawn(refresh_loop(shared.clone(), index));
    }

    Ok(filter)
}

fn resolve_sources(config: &Config) -> Result<Vec<ListSource>> {
    let mut sources = Vec::new();
    if config.default_lists {
        for list in DEFAULT_BUNDLE {
            sources.push(ListSource {
                url: list.url.to_string(),
                interval_hours: DEFAULT_INTERVAL_HOURS,
                format: "auto".to_string(),
            });
        }
    }
    sources.extend(config.lists.iter().cloned());

    if let Some(path) = &config.adlists_file {
        let text = std::fs::read_to_string(path)?;
        for url in parse_adlists_file(&text) {
            sources.push(ListSource {
                url,
                interval_hours: DEFAULT_INTERVAL_HOURS,
                format: "auto".to_string(),
            });
        }
    }

    let mut seen = HashSet::new();
    sources.retain(|source| seen.insert(source.url.clone()));
    Ok(sources)
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .user_agent(concat!("ferrous/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| Error::ListFetch(err.to_string()))
}

/// Fetches and parses every source concurrently. Per-source failure is logged
/// and yields `None` so the rest of the lists still load.
async fn fetch_all(client: &reqwest::Client, sources: &[ListSource]) -> Vec<Option<Parsed>> {
    let mut tasks = tokio::task::JoinSet::new();
    for (index, source) in sources.iter().cloned().enumerate() {
        let client = client.clone();
        tasks.spawn(async move { (index, load_one(&client, &source).await) });
    }

    let mut results: Vec<Option<Parsed>> = vec![None; sources.len()];
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((index, Ok(parsed))) => results[index] = Some(parsed),
            Ok((index, Err(err))) => {
                warn!(url = %sources[index].url, error = %err, "list failed to load; continuing without it");
            }
            Err(err) => warn!(error = %err, "list fetch task failed"),
        }
    }
    results
}

async fn load_one(client: &reqwest::Client, source: &ListSource) -> Result<Parsed> {
    let text = fetch_text(client, &source.url).await?;
    let requested =
        Format::parse_name(&source.format).map_err(|err| Error::Config(err.to_string()))?;
    let format = if requested == Format::Auto {
        detect(&text)
    } else {
        requested
    };
    let parsed = parse(format, &text);
    info!(
        url = %source.url,
        format = ?format,
        blocked = parsed.blocked.len(),
        allowed = parsed.allowed.len(),
        skipped = parsed.skipped,
        "list parsed"
    );
    Ok(parsed)
}

async fn fetch_text(client: &reqwest::Client, location: &str) -> Result<String> {
    if location.starts_with("http://") || location.starts_with("https://") {
        let response = client
            .get(location)
            .send()
            .await
            .map_err(|err| Error::ListFetch(format!("{location}: {err}")))?;
        if !response.status().is_success() {
            return Err(Error::ListFetch(format!(
                "{location}: HTTP {}",
                response.status()
            )));
        }
        response
            .text()
            .await
            .map_err(|err| Error::ListFetch(format!("{location}: {err}")))
    } else {
        let path = location.strip_prefix("file://").unwrap_or(location);
        Ok(std::fs::read_to_string(path)?)
    }
}

fn build_engine(slots: &[SourceSlot], allowlist: &[String]) -> Engine {
    let mut engine = Engine::new();
    for slot in slots {
        engine.add_parsed(slot.parsed.clone());
    }
    for pattern in allowlist {
        if !engine.add_allow_pattern(pattern) {
            warn!(pattern = %pattern, "ignoring invalid allowlist pattern");
        }
    }
    engine
}

impl Shared {
    fn slot_count(&self) -> usize {
        self.slots.lock().map_or(0, |guard| guard.len())
    }

    fn interval_for(&self, index: usize) -> Duration {
        let hours = self
            .slots
            .lock()
            .ok()
            .and_then(|guard| guard.get(index).map(|slot| slot.source.interval_hours))
            .unwrap_or(DEFAULT_INTERVAL_HOURS);
        Duration::from_secs(hours.saturating_mul(3600))
    }

    fn source_for(&self, index: usize) -> Option<ListSource> {
        let guard = self.slots.lock().ok()?;
        guard.get(index).map(|slot| slot.source.clone())
    }
}

async fn refresh_loop(shared: Arc<Shared>, index: usize) {
    let interval = shared.interval_for(index);
    loop {
        tokio::time::sleep(interval).await;
        refresh_one(&shared, index).await;
    }
}

async fn refresh_one(shared: &Shared, index: usize) {
    let Some(source) = shared.source_for(index) else {
        return;
    };
    match load_one(&shared.client, &source).await {
        Ok(parsed) => {
            let engine = {
                let mut guard = match shared.slots.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard[index].parsed = parsed;
                build_engine(&guard, &shared.allowlist)
            };
            shared.filter.replace(engine);
            info!(url = %source.url, "list refreshed");
        }
        Err(err) => {
            warn!(url = %source.url, error = %err, "list refresh failed; keeping previous rules");
        }
    }
}
