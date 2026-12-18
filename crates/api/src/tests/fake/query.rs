use crate::{
    ApiError, CountItem, DayStat, QueryEntry, QueryLogPage, QueryLogQuery, QueryLogSettings,
    StatsQuery, StatsView, validate_query_log_settings,
};

use super::FakeBackend;

pub(super) fn query_log(
    backend: &FakeBackend,
    query: QueryLogQuery,
) -> Result<QueryLogPage, ApiError> {
    backend.lock().last_query_log = Some(query.clone());
    let mut entries = vec![
        QueryEntry {
            ts: 1_700_000_100,
            client: "192.168.1.10".into(),
            client_name: None,
            name: "ads.example.com".into(),
            qtype: 1,
            rcode: 3,
            blocked: true,
            latency_us: 120,
            category: Some("ads".into()),
            reason: Some("blocklist".into()),
        },
        QueryEntry {
            ts: 1_700_000_101,
            client: "192.168.1.11".into(),
            client_name: None,
            name: "example.org".into(),
            qtype: 28,
            rcode: 0,
            blocked: false,
            latency_us: 340,
            category: None,
            reason: None,
        },
    ];
    if let Some(blocked) = query.blocked {
        entries.retain(|entry| entry.blocked == blocked);
    }
    if let Some(client) = query.client.as_deref() {
        entries.retain(|entry| entry.client == client);
    }
    if let Some(search) = query.q.as_deref() {
        let needle = search.to_lowercase();
        entries.retain(|entry| {
            entry.name.to_lowercase().contains(&needle)
                || entry.client.to_lowercase().contains(&needle)
                || entry
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.to_lowercase().contains(&needle))
        });
    }
    Ok(QueryLogPage {
        total: entries.len() as u64,
        entries,
    })
}

pub(super) fn settings_get(backend: &FakeBackend) -> Result<QueryLogSettings, ApiError> {
    Ok(backend.lock().querylog_settings)
}

pub(super) fn settings_put(
    backend: &FakeBackend,
    settings: QueryLogSettings,
) -> Result<QueryLogSettings, ApiError> {
    validate_query_log_settings(&settings)?;
    backend.lock().querylog_settings = settings;
    Ok(settings)
}

pub(super) fn stats(backend: &FakeBackend, query: StatsQuery) -> Result<StatsView, ApiError> {
    backend.lock().last_stats = Some(query.clone());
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
            label: None,
        }],
        top_queried: vec![
            CountItem {
                key: "ads.example.com".into(),
                count: 7,
                label: None,
            },
            CountItem {
                key: "example.org".into(),
                count: 3,
                label: None,
            },
        ],
        top_clients: vec![CountItem {
            key: "192.168.1.10".into(),
            count: 9,
            label: None,
        }],
    })
}
