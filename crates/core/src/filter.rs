//! The live filter: one compiled matcher per enabled list, per-client list
//! assignments, and the global allowlist (Phase 3/4).
//!
//! Classification holds a read lock only for the duration of the in-memory
//! lookups (no await), so list reloads can swap matchers without stalling
//! readers for long.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Local};
use ferrous_api::ServiceSchedule;
use ferrous_blocklist::{Engine, Verdict, lines::normalize};
use hickory_proto::rr::RecordType;

use crate::blocking::BlockingSettings;
use crate::rules::{RuleSet, RuleVerdict};
use crate::services::schedule_active;

#[derive(Clone, Debug, Default)]
pub struct Filter {
    inner: Arc<RwLock<FilterState>>,
}

/// A list either blocks matches or only classifies them into its category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListAction {
    Block,
    Track,
}

/// What the blocklists say about one domain for one client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    Unlisted,
    Allowed,
    Blocked {
        category: Option<String>,
    },
    /// A `track` list matched: never blocks by itself; Guardian quotas decide.
    Tracked {
        category: String,
    },
    /// An active blocked service matched before list evaluation.
    ServiceBlocked {
        service: String,
    },
    /// A custom user block rule (`$important` included) matched.
    RuleBlocked,
}

#[derive(Debug, Default)]
pub(crate) struct FilterState {
    /// One matcher per enabled list, keyed by its store id.
    pub lists: Vec<ListMatcher>,
    /// Enabled clients with an assigned list set. Absent IPs use every list.
    pub clients: HashMap<IpAddr, Vec<i64>>,
    /// Global allowlist from config; always wins.
    pub allow: Engine,
    /// Compiled union of globally enabled services and client overrides,
    /// ordered by service id.
    pub services: Vec<ServiceMatcher>,
    /// Enabled clients with a services override, keyed by IP. Present with an
    /// empty set means "override with no blocked services".
    pub client_services: HashMap<IpAddr, HashSet<String>>,
    /// User rules, recompiled after every API mutation.
    pub rules: RuleSet,
    /// How blocked queries are answered.
    pub blocking: BlockingSettings,
}

#[derive(Debug)]
pub(crate) struct ListMatcher {
    pub id: i64,
    pub category: String,
    pub action: ListAction,
    pub engine: Engine,
}

#[derive(Debug)]
pub(crate) struct ServiceMatcher {
    pub id: String,
    pub engine: Arc<Engine>,
    /// `Some(schedule)` when globally enabled (`None` = always on);
    /// `None` when compiled only for a client override.
    pub global_schedule: Option<Option<ServiceSchedule>>,
}

impl Filter {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_mut<R>(&self, update: impl FnOnce(&mut FilterState) -> R) -> R {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        update(&mut guard)
    }

    pub(crate) fn replace(&self, state: FilterState) {
        self.with_mut(|guard| *guard = state);
    }

    /// Full classification for the query path. The local clock is read only
    /// when a service with a timed schedule actually has to be checked.
    pub(crate) fn evaluate(&self, client: IpAddr, domain: &str, qtype: RecordType) -> Outcome {
        self.evaluate_with_clock(client, domain, qtype, None)
    }

    /// Full classification for the query path with an injectable clock.
    ///
    /// Precedence is documented in [`crate::rules`]: `$important` custom blocks
    /// first, then custom `@@` rules and the global allowlist, then ordinary
    /// custom blocks, then service blocks and lists (including list `@@`
    /// exceptions). Block-action list matches take precedence over track ones.
    #[cfg(test)]
    pub(crate) fn evaluate_at(
        &self,
        client: IpAddr,
        domain: &str,
        qtype: RecordType,
        now: &DateTime<Local>,
    ) -> Outcome {
        self.evaluate_with_clock(client, domain, qtype, Some(now))
    }

    fn evaluate_with_clock(
        &self,
        client: IpAddr,
        domain: &str,
        qtype: RecordType,
        now: Option<&DateTime<Local>>,
    ) -> Outcome {
        let Some(domain) = normalize(domain) else {
            return Outcome::Unlisted;
        };
        let domain = domain.as_ref();
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = &*guard;

        let rules = state.rules.evaluate_normalized(client, domain, qtype);
        if rules == RuleVerdict::ImportantBlock {
            return Outcome::RuleBlocked;
        }
        if rules == RuleVerdict::Allow
            || state.allow.classify_normalized(domain) == Verdict::Allowed
        {
            return Outcome::Allowed;
        }
        if rules == RuleVerdict::Block {
            return Outcome::RuleBlocked;
        }

        if let Some(service) = state.active_service(client, domain, now) {
            return Outcome::ServiceBlocked { service };
        }

        state.evaluate_lists(client, domain)
    }

    /// Blocklist verdict only; track-list matches report `Unlisted`.
    #[cfg(test)]
    pub fn classify(&self, client: IpAddr, domain: &str) -> Verdict {
        match self.evaluate(client, domain, RecordType::A) {
            Outcome::Allowed => Verdict::Allowed,
            Outcome::Blocked { .. } | Outcome::ServiceBlocked { .. } | Outcome::RuleBlocked => {
                Verdict::Blocked
            }
            Outcome::Unlisted | Outcome::Tracked { .. } => Verdict::Unlisted,
        }
    }

    /// Snapshot of the block-response settings, read by the reply builder.
    pub(crate) fn blocking(&self) -> BlockingSettings {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .blocking
    }
}

impl FilterState {
    /// Applies the client's assigned lists. A list `@@` exception wins; the
    /// first block-action match beats track-action matches.
    fn evaluate_lists(&self, client: IpAddr, domain: &str) -> Outcome {
        let assigned = self.clients.get(&client);
        let mut blocked: Option<String> = None;
        let mut tracked: Option<String> = None;
        for list in &self.lists {
            let applies = match assigned {
                Some(ids) => ids.contains(&list.id),
                None => true,
            };
            if !applies {
                continue;
            }
            match list.engine.classify_normalized(domain) {
                Verdict::Allowed => return Outcome::Allowed,
                Verdict::Blocked => match list.action {
                    ListAction::Block => {
                        if blocked.is_none() {
                            blocked = Some(list.category.clone());
                        }
                    }
                    ListAction::Track => {
                        if tracked.is_none() {
                            tracked = Some(list.category.clone());
                        }
                    }
                },
                Verdict::Unlisted => {}
            }
        }

        if let Some(category) = blocked {
            Outcome::Blocked {
                category: Some(category),
            }
        } else if let Some(category) = tracked {
            Outcome::Tracked { category }
        } else {
            Outcome::Unlisted
        }
    }

    /// Returns the id of the first active service blocking `domain` for
    /// `client`. Override clients use only their custom set, always on;
    /// other clients use the global set at its local-time schedules.
    fn active_service(
        &self,
        client: IpAddr,
        domain: &str,
        now: Option<&DateTime<Local>>,
    ) -> Option<String> {
        let overrides = self.client_services.get(&client);
        let mut local_now: Option<DateTime<Local>> = None;
        for service in &self.services {
            let applies = match overrides {
                Some(ids) => ids.contains(&service.id),
                None => service.global_schedule.is_some(),
            };
            if !applies || service.engine.classify_normalized(domain) != Verdict::Blocked {
                continue;
            }
            let active = match overrides {
                Some(_) => true,
                None => match service.global_schedule {
                    Some(None) => true,
                    Some(Some(schedule)) => {
                        let clock = match now {
                            Some(now) => now,
                            None => local_now.get_or_insert_with(Local::now),
                        };
                        schedule_active(&schedule, clock)
                    }
                    None => false,
                },
            };
            if active {
                return Some(service.id.clone());
            }
        }
        None
    }

    /// Adds or replaces the matcher for a list (new list, refresh, enable).
    pub(crate) fn set_list(&mut self, matcher: ListMatcher) {
        match self.lists.iter_mut().find(|list| list.id == matcher.id) {
            Some(existing) => *existing = matcher,
            None => self.lists.push(matcher),
        }
    }

    /// Drops the matcher for list `id` (delete or disable).
    pub(crate) fn remove_list(&mut self, id: i64) {
        self.lists.retain(|list| list.id != id);
    }

    pub(crate) fn set_clients(&mut self, clients: HashMap<IpAddr, Vec<i64>>) {
        self.clients = clients;
    }

    /// Updates the category/action metadata of an installed matcher in place,
    /// keeping its compiled rules (used when a list is patched via the API).
    pub(crate) fn update_meta(&mut self, id: i64, category: &str, action: ListAction) {
        if let Some(existing) = self.lists.iter_mut().find(|list| list.id == id) {
            existing.category = category.to_string();
            existing.action = action;
        }
    }
}

#[cfg(test)]
mod tests;
