use crate::{
    ApiError, CountItem, DayStat, QueryEntry, QueryLogPage, QueryLogQuery, StatsQuery, StatsView,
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
    Ok(QueryLogPage {
        total: entries.len() as u64,
        entries,
    })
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
        }],
        top_clients: vec![CountItem {
            key: "192.168.1.10".into(),
            count: 9,
        }],
    })
}
