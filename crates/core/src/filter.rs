//! The live filter: one compiled matcher per enabled list, per-client list
//! assignments, and the global allowlist (Phase 3/4).
//!
//! Classification holds a read lock only for the duration of the in-memory
//! lookups (no await), so list reloads can swap matchers without stalling
//! readers for long.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use ferrous_blocklist::{Engine, Verdict};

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
}

#[derive(Debug, Default)]
pub(crate) struct FilterState {
    /// One matcher per enabled list, keyed by its store id.
    pub lists: Vec<ListMatcher>,
    /// Enabled clients with an assigned list set. Absent IPs use every list.
    pub clients: HashMap<IpAddr, Vec<i64>>,
    /// Global allowlist from config; always wins.
    pub allow: Engine,
}

#[derive(Debug)]
pub(crate) struct ListMatcher {
    pub id: i64,
    pub category: String,
    pub action: ListAction,
    pub engine: Engine,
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

    /// Full classification for the query path (Phase 4).
    ///
    /// Block-action matches take precedence over track-action matches; a list's
    /// `@@` exception or the global allowlist wins over any block.
    pub(crate) fn evaluate(&self, client: IpAddr, domain: &str) -> Outcome {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = &*guard;

        if state.allow.classify(domain) == Verdict::Allowed {
            return Outcome::Allowed;
        }

        let assigned = state.clients.get(&client);
        let mut blocked: Option<String> = None;
        let mut tracked: Option<String> = None;
        for list in &state.lists {
            let applies = match assigned {
                Some(ids) => ids.contains(&list.id),
                None => true,
            };
            if !applies {
                continue;
            }
            match list.engine.classify(domain) {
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

    /// Blocklist verdict only; track-list matches report `Unlisted`.
    #[cfg(test)]
    pub fn classify(&self, client: IpAddr, domain: &str) -> Verdict {
        match self.evaluate(client, domain) {
            Outcome::Allowed => Verdict::Allowed,
            Outcome::Blocked { .. } => Verdict::Blocked,
            Outcome::Unlisted | Outcome::Tracked { .. } => Verdict::Unlisted,
        }
    }
}

impl FilterState {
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
mod tests {
    use super::*;

    use ferrous_blocklist::Format;

    fn engine(rules: &str) -> Engine {
        let mut engine = Engine::new();
        engine.load(Format::AdblockPlus, rules);
        engine
    }

    fn block_list(id: i64, category: &str, rules: &str) -> ListMatcher {
        ListMatcher {
            id,
            category: category.to_string(),
            action: ListAction::Block,
            engine: engine(rules),
        }
    }

    fn track_list(id: i64, category: &str, rules: &str) -> ListMatcher {
        ListMatcher {
            id,
            category: category.to_string(),
            action: ListAction::Track,
            engine: engine(rules),
        }
    }

    fn state() -> FilterState {
        let mut allow = Engine::new();
        allow.add_allow_pattern("trusted.example");
        FilterState {
            lists: vec![
                block_list(1, "ads", "||ads.example^\n@@||ok.ads.example^\n"),
                block_list(2, "tracker", "||tracker.example^\n"),
                track_list(3, "social", "||social.example^\n"),
            ],
            clients: HashMap::from([("192.0.2.10".parse().expect("ip"), vec![2])]),
            allow,
        }
    }

    fn filter(state: FilterState) -> Filter {
        let filter = Filter::new();
        filter.replace(state);
        filter
    }

    #[test]
    fn unknown_clients_use_every_enabled_list() {
        let filter = filter(state());
        let ip: IpAddr = "192.0.2.99".parse().expect("ip");

        assert_eq!(filter.classify(ip, "ads.example"), Verdict::Blocked);
        assert_eq!(filter.classify(ip, "tracker.example"), Verdict::Blocked);
        assert_eq!(filter.classify(ip, "clean.example"), Verdict::Unlisted);
    }

    #[test]
    fn assigned_clients_only_use_their_lists() {
        let filter = filter(state());
        let ip: IpAddr = "192.0.2.10".parse().expect("ip");

        assert_eq!(filter.classify(ip, "tracker.example"), Verdict::Blocked);
        assert_eq!(
            filter.classify(ip, "ads.example"),
            Verdict::Unlisted,
            "list 1 is not assigned to this client"
        );
    }

    #[test]
    fn global_allowlist_and_list_exceptions_win() {
        let filter = filter(state());
        let ip: IpAddr = "192.0.2.99".parse().expect("ip");

        assert_eq!(filter.classify(ip, "x.trusted.example"), Verdict::Allowed);
        assert_eq!(
            filter.classify(ip, "ok.ads.example"),
            Verdict::Allowed,
            "the list's @@ exception must override its block"
        );
    }

    #[test]
    fn list_mutations_change_classification() {
        let filter = filter(state());
        let ip: IpAddr = "192.0.2.99".parse().expect("ip");

        filter.with_mut(|state| state.remove_list(2));
        assert_eq!(filter.classify(ip, "tracker.example"), Verdict::Unlisted);

        filter.with_mut(|state| state.set_list(block_list(4, "tracker", "||tracker.example^\n")));
        assert_eq!(filter.classify(ip, "tracker.example"), Verdict::Blocked);

        filter.with_mut(|state| state.set_clients(HashMap::new()));
        let assigned: IpAddr = "192.0.2.10".parse().expect("ip");
        assert_eq!(
            filter.classify(assigned, "ads.example"),
            Verdict::Blocked,
            "clearing scopes puts the client back on all lists"
        );
    }

    #[test]
    fn track_lists_classify_without_blocking() {
        let filter = filter(state());
        let ip: IpAddr = "192.0.2.99".parse().expect("ip");

        assert_eq!(
            filter.evaluate(ip, "social.example"),
            Outcome::Tracked {
                category: "social".into()
            }
        );
        assert_eq!(
            filter.classify(ip, "social.example"),
            Verdict::Unlisted,
            "track lists never block on their own"
        );
    }

    #[test]
    fn block_action_wins_over_track_for_the_same_domain() {
        let mut state = state();
        state
            .lists
            .push(track_list(5, "ads", "||tracker.example^\n"));
        let filter = filter(state);
        let ip: IpAddr = "192.0.2.99".parse().expect("ip");

        assert_eq!(
            filter.evaluate(ip, "tracker.example"),
            Outcome::Blocked {
                category: Some("tracker".into())
            }
        );
    }
}
