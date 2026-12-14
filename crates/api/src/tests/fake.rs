use std::{
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
};

use async_trait::async_trait;

use crate::{
    ApiError, Backend, ClientPatch, ClientView, CountItem, DayStat, ListPatch, ListView, NewClient,
    NewList, QueryEntry, QueryLogPage, QueryLogQuery, StatsQuery, StatsView, StatusView,
};

#[derive(Clone, Default)]
pub(crate) struct FakeState {
    lists: Vec<ListView>,
    clients: Vec<ClientView>,
    next_id: i64,
    pub(crate) refresh_count: usize,
    pub(crate) last_query_log: Option<QueryLogQuery>,
    pub(crate) last_stats: Option<StatsQuery>,
}

pub(crate) struct FakeBackend {
    state: Mutex<FakeState>,
}

impl FakeBackend {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(FakeState {
                lists: vec![seed_list()],
                clients: vec![seed_client()],
                next_id: 100,
                ..FakeState::default()
            }),
        })
    }

    pub(crate) fn snapshot(&self) -> FakeState {
        self.lock().clone()
    }

    fn lock(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().expect("fake backend lock poisoned")
    }
}

fn seed_list() -> ListView {
    ListView {
        id: 1,
        url: "https://example.com/hosts.txt".into(),
        format: "hosts".into(),
        interval_hours: 24,
        enabled: true,
        blocked_rules: 1000,
        allowed_rules: 5,
        skipped: 1,
        bad_regex: 0,
        last_error: None,
        updated_unix: Some(1_700_000_000),
    }
}

fn seed_client() -> ClientView {
    ClientView {
        id: 1,
        name: "laptop".into(),
        ip: "192.168.1.10".into(),
        enabled: true,
        list_ids: vec![1],
    }
}

fn alloc_id(state: &mut FakeState) -> i64 {
    state.next_id += 1;
    state.next_id
}

fn validate_ip(ip: &str) -> Result<(), ApiError> {
    ip.parse::<IpAddr>()
        .map(|_| ())
        .map_err(|_| ApiError::Invalid(format!("invalid ip address: {ip}")))
}

#[async_trait]
impl Backend for FakeBackend {
    async fn status(&self) -> Result<StatusView, ApiError> {
        Ok(StatusView {
            version: "0.0.0-test".into(),
            uptime_secs: 42,
            queries_total: 100,
            queries_blocked: 25,
            cache_entries: 3,
            cache_capacity: 128,
            cache_hits: 10,
            cache_misses: 4,
            list_count: 1,
            client_count: 1,
        })
    }

    async fn lists(&self) -> Result<Vec<ListView>, ApiError> {
        Ok(self.lock().lists.clone())
    }

    async fn add_list(&self, new: NewList) -> Result<ListView, ApiError> {
        if new.url.trim().is_empty() {
            return Err(ApiError::Invalid("url must not be empty".into()));
        }
        let mut state = self.lock();
        let id = alloc_id(&mut state);
        let view = ListView {
            id,
            url: new.url,
            format: new.format.unwrap_or_else(|| "hosts".into()),
            interval_hours: new.interval_hours.unwrap_or(24),
            enabled: true,
            blocked_rules: 0,
            allowed_rules: 0,
            skipped: 0,
            bad_regex: 0,
            last_error: None,
            updated_unix: None,
        };
        state.lists.push(view.clone());
        Ok(view)
    }

    async fn patch_list(&self, id: i64, patch: ListPatch) -> Result<ListView, ApiError> {
        if patch.interval_hours == Some(0) {
            return Err(ApiError::Invalid("intervalHours must be positive".into()));
        }
        let mut state = self.lock();
        let list = state
            .lists
            .iter_mut()
            .find(|list| list.id == id)
            .ok_or(ApiError::NotFound)?;
        if let Some(enabled) = patch.enabled {
            list.enabled = enabled;
        }
        if let Some(hours) = patch.interval_hours {
            list.interval_hours = hours;
        }
        Ok(list.clone())
    }

    async fn delete_list(&self, id: i64) -> Result<(), ApiError> {
        let mut state = self.lock();
        let before = state.lists.len();
        state.lists.retain(|list| list.id != id);
        if state.lists.len() == before {
            Err(ApiError::NotFound)
        } else {
            Ok(())
        }
    }

    async fn refresh_list(&self, id: i64) -> Result<ListView, ApiError> {
        let mut state = self.lock();
        let list = state
            .lists
            .iter()
            .find(|list| list.id == id)
            .cloned()
            .ok_or(ApiError::NotFound)?;
        state.refresh_count += 1;
        Ok(list)
    }

    async fn clients(&self) -> Result<Vec<ClientView>, ApiError> {
        Ok(self.lock().clients.clone())
    }

    async fn add_client(&self, new: NewClient) -> Result<ClientView, ApiError> {
        validate_ip(&new.ip)?;
        if new.name.trim().is_empty() {
            return Err(ApiError::Invalid("name must not be empty".into()));
        }
        let mut state = self.lock();
        let id = alloc_id(&mut state);
        let view = ClientView {
            id,
            name: new.name,
            ip: new.ip,
            enabled: true,
            list_ids: new.list_ids,
        };
        state.clients.push(view.clone());
        Ok(view)
    }

    async fn patch_client(&self, id: i64, patch: ClientPatch) -> Result<ClientView, ApiError> {
        let mut state = self.lock();
        let client = state
            .clients
            .iter_mut()
            .find(|client| client.id == id)
            .ok_or(ApiError::NotFound)?;
        if let Some(name) = patch.name {
            if name.trim().is_empty() {
                return Err(ApiError::Invalid("name must not be empty".into()));
            }
            client.name = name;
        }
        if let Some(enabled) = patch.enabled {
            client.enabled = enabled;
        }
        if let Some(list_ids) = patch.list_ids {
            client.list_ids = list_ids;
        }
        Ok(client.clone())
    }

    async fn delete_client(&self, id: i64) -> Result<(), ApiError> {
        let mut state = self.lock();
        let before = state.clients.len();
        state.clients.retain(|client| client.id != id);
        if state.clients.len() == before {
            Err(ApiError::NotFound)
        } else {
            Ok(())
        }
    }

    async fn query_log(&self, query: QueryLogQuery) -> Result<QueryLogPage, ApiError> {
        self.lock().last_query_log = Some(query.clone());
        let mut entries = vec![
            QueryEntry {
                ts: 1_700_000_100,
                client: "192.168.1.10".into(),
                name: "ads.example.com".into(),
                qtype: 1,
                rcode: 3,
                blocked: true,
                latency_us: 120,
            },
            QueryEntry {
                ts: 1_700_000_101,
                client: "192.168.1.11".into(),
                name: "example.org".into(),
                qtype: 28,
                rcode: 0,
                blocked: false,
                latency_us: 340,
            },
        ];
        if let Some(blocked) = query.blocked {
            entries.retain(|entry| entry.blocked == blocked);
        }
        if let Some(client) = query.client.as_deref() {
            entries.retain(|entry| entry.client == client);
        }
        Ok(QueryLogPage {
            total: entries.len() as u64,
            entries,
        })
    }

    async fn stats(&self, query: StatsQuery) -> Result<StatsView, ApiError> {
        self.lock().last_stats = Some(query.clone());
        let days = query.days.unwrap_or(7);
        let days = (0..days)
            .map(|index| DayStat {
                date: format!("2026-01-{:02}", index + 1),
                total: 10,
                blocked: 2,
            })
            .collect();
        Ok(StatsView {
            days,
            top_blocked: vec![CountItem {
                key: "ads.example.com".into(),
                count: 7,
            }],
            top_clients: vec![CountItem {
                key: "192.168.1.10".into(),
                count: 9,
            }],
        })
    }
}
