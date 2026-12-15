//! Embedded blocked-services catalog, AdGuard Home compatible.
//!
//! The service list in `data/services.json` is derived from AdGuard Home's
//! blocked-services table (`AdguardTeam/AdGuardHome`,
//! `internal/filtering/servicelist.go`, generated from
//! `scripts/blocked-services/main.go`), Copyright AdGuard Software Ltd.,
//! licensed under GPL-3.0. Ferrous is GPL-3.0-only, so the data is reused
//! under compatible terms. Only the id, display name, group (mapped to a
//! display category), and ABP rules are kept; icons are dropped.
//!
//! The data keeps only the rules `ferrous_blocklist`'s ABP parser supports
//! (URL-anchored single-pipe rules are dropped) with duplicates removed.
//! `domainCount` in the API is the number of ABP rules in a service
//! definition (not unique registrable domains).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use ferrous_api::ServiceSchedule;
use serde::Deserialize;

use crate::error::{Error, Result};
use crate::filter::{Filter, ServiceMatcher};
use crate::state::Store;

pub(crate) mod schedule;

pub use schedule::{normalize, schedule_active, validate_schedule};

const CATALOG_JSON: &str = include_str!("../../data/services.json");

#[derive(Debug, Deserialize)]
struct RawService {
    id: String,
    name: String,
    category: String,
    rules: Vec<String>,
}

/// One catalog entry with its source rules and rule count.
#[derive(Debug)]
pub struct CatalogService {
    pub id: String,
    pub name: String,
    pub category: String,
    /// Number of ABP rules in the definition (the API's `domainCount`).
    pub domain_count: usize,
    pub(crate) rules: Vec<String>,
    /// Lazily compiled matcher reused by every snapshot/sync for this service.
    compiled: OnceLock<Arc<ferrous_blocklist::Engine>>,
}

impl CatalogService {
    /// Compiles this service's rules into a fresh matcher engine.
    pub(crate) fn compile(&self) -> ferrous_blocklist::Engine {
        compile_rules(&self.rules)
    }

    /// Returns this service's cached compiled engine, compiling once on first use.
    pub(crate) fn compiled(&self) -> &Arc<ferrous_blocklist::Engine> {
        self.compiled.get_or_init(|| Arc::new(self.compile()))
    }
}

fn compile_rules(rules: &[String]) -> ferrous_blocklist::Engine {
    let mut engine = ferrous_blocklist::Engine::new();
    if !rules.is_empty() {
        let report = engine.load(ferrous_blocklist::Format::AdblockPlus, &rules.join("\n"));
        if report.bad_regex > 0 || report.skipped > 0 {
            tracing::warn!(
                bad_regex = report.bad_regex,
                skipped = report.skipped,
                "blocked-service catalog has unparsed rules"
            );
        }
    }
    engine
}

static CATALOG: OnceLock<Vec<CatalogService>> = OnceLock::new();

/// Returns the embedded catalog in deterministic (category, name, id) order.
pub fn catalog() -> &'static [CatalogService] {
    CATALOG.get_or_init(|| match load_catalog() {
        Ok(services) => services,
        Err(err) => {
            tracing::error!(error = %err, "could not load embedded blocked-services catalog");
            Vec::new()
        }
    })
}

fn load_catalog() -> Result<Vec<CatalogService>> {
    let raw: Vec<RawService> = serde_json::from_str(CATALOG_JSON)
        .map_err(|err| Error::Config(format!("blocked-services catalog: {err}")))?;
    let mut services = Vec::with_capacity(raw.len());
    for entry in raw {
        if entry.id.trim().is_empty() || entry.name.trim().is_empty() || entry.rules.is_empty() {
            return Err(Error::Config(format!(
                "blocked-services catalog has an empty entry: `{}`",
                entry.id
            )));
        }
        services.push(CatalogService {
            id: entry.id,
            name: entry.name,
            category: entry.category,
            domain_count: entry.rules.len(),
            rules: entry.rules,
            compiled: OnceLock::new(),
        });
    }
    Ok(services)
}

/// Looks up one service definition by id.
pub fn find(id: &str) -> Option<&'static CatalogService> {
    catalog().iter().find(|service| service.id == id)
}

/// The compiled services and per-client override scopes for the live filter.
#[derive(Debug, Default)]
pub(crate) struct ServiceSnapshot {
    pub matchers: Vec<ServiceMatcher>,
    pub client_overrides: HashMap<IpAddr, HashSet<String>>,
}

/// Builds matchers for the union of globally enabled services and every
/// service referenced by an enabled client's override.
pub(crate) fn snapshot(store: &Store) -> Result<ServiceSnapshot> {
    let blocks = store.service_blocks()?;
    let mut global: HashMap<String, Option<ServiceSchedule>> = HashMap::new();
    let mut needed: HashSet<String> = HashSet::new();
    for row in blocks {
        if find(&row.service_id).is_none() {
            tracing::warn!(service = %row.service_id, "ignoring unknown stored service");
            continue;
        }
        needed.insert(row.service_id.clone());
        global.insert(row.service_id, normalize(row.schedule));
    }

    let client_overrides = store.client_service_overrides()?;
    for ids in client_overrides.values() {
        for id in ids {
            if find(id).is_some() {
                needed.insert(id.clone());
            }
        }
    }

    let mut ids: Vec<String> = needed.into_iter().collect();
    ids.sort_unstable();
    let matchers = ids
        .into_iter()
        .filter_map(|id| {
            let service = find(&id)?;
            Some(ServiceMatcher {
                id: service.id.clone(),
                engine: Arc::clone(service.compiled()),
                global_schedule: global.get(&service.id).copied(),
            })
        })
        .collect();

    Ok(ServiceSnapshot {
        matchers,
        client_overrides,
    })
}

/// Rebuilds and installs the live blocked-service matchers after a change to
/// global services, client overrides or client enabled state.
pub fn sync_filter(store: &Store, filter: &Filter) -> Result<()> {
    let snapshot = snapshot(store)?;
    filter.with_mut(|state| {
        state.services = snapshot.matchers;
        state.client_services = snapshot.client_overrides;
    });
    Ok(())
}

#[cfg(test)]
mod tests;
