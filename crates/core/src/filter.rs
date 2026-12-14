//! The live filter: one compiled matcher per enabled list, per-client list
//! assignments, and the global allowlist (Phase 3).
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

    /// Classifies `domain` for the client at `client`.
    ///
    /// Unknown client IPs use every enabled list. A client with an assigned
    /// list set is checked against those lists only. The global allowlist wins
    /// over everything, and a list's own `@@` exception wins over any block.
    pub fn classify(&self, client: IpAddr, domain: &str) -> Verdict {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = &*guard;

        if state.allow.classify(domain) == Verdict::Allowed {
            return Verdict::Allowed;
        }

        let assigned = state.clients.get(&client);
        let mut blocked = false;
        for list in &state.lists {
            let applies = match assigned {
                Some(ids) => ids.contains(&list.id),
                None => true,
            };
            if !applies {
                continue;
            }
            match list.engine.classify(domain) {
                Verdict::Allowed => return Verdict::Allowed,
                Verdict::Blocked => blocked = true,
                Verdict::Unlisted => {}
            }
        }

        if blocked {
            Verdict::Blocked
        } else {
            Verdict::Unlisted
        }
    }
}

impl FilterState {
    /// Adds or replaces the matcher for list `id` (new list, refresh, enable).
    pub(crate) fn set_list(&mut self, id: i64, engine: Engine) {
        match self.lists.iter_mut().find(|list| list.id == id) {
            Some(existing) => existing.engine = engine,
            None => self.lists.push(ListMatcher { id, engine }),
        }
    }

    /// Drops the matcher for list `id` (delete or disable).
    pub(crate) fn remove_list(&mut self, id: i64) {
        self.lists.retain(|list| list.id != id);
    }

    pub(crate) fn set_clients(&mut self, clients: HashMap<IpAddr, Vec<i64>>) {
        self.clients = clients;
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

    fn state() -> FilterState {
        let mut allow = Engine::new();
        allow.add_allow_pattern("trusted.example");
        FilterState {
            lists: vec![
                ListMatcher {
                    id: 1,
                    engine: engine("||ads.example^\n@@||ok.ads.example^\n"),
                },
                ListMatcher {
                    id: 2,
                    engine: engine("||tracker.example^\n"),
                },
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

        filter.with_mut(|state| state.set_list(3, engine("||tracker.example^\n")));
        assert_eq!(filter.classify(ip, "tracker.example"), Verdict::Blocked);

        filter.with_mut(|state| state.set_clients(HashMap::new()));
        let assigned: IpAddr = "192.0.2.10".parse().expect("ip");
        assert_eq!(
            filter.classify(assigned, "ads.example"),
            Verdict::Blocked,
            "clearing scopes puts the client back on all lists"
        );
    }
}
