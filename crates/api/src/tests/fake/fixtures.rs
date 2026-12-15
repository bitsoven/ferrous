use crate::{ClientView, ListView, QuotaView, TimeRequestView};

pub(super) fn seed_list() -> ListView {
    ListView {
        id: 1,
        url: "https://example.com/hosts.txt".into(),
        format: "hosts".into(),
        category: "ads".into(),
        action: "block".into(),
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

pub(super) fn seed_client() -> ClientView {
    ClientView {
        id: 1,
        name: "laptop".into(),
        ip: "192.168.1.10".into(),
        enabled: true,
        list_ids: vec![1],
        paused: false,
        paused_until_unix: None,
        services_override: false,
        service_ids: Vec::new(),
        quotas: vec![QuotaView {
            id: 1,
            category: "gaming".into(),
            minutes: 60,
            days_mask: 31,
        }],
    }
}

pub(super) fn seed_time_request(
    id: i64,
    status: &str,
    decided_unix: Option<i64>,
) -> TimeRequestView {
    TimeRequestView {
        id,
        client_id: 1,
        client_name: "laptop".into(),
        client_ip: "192.168.1.10".into(),
        category: "gaming".into(),
        minutes: 30,
        status: status.into(),
        created_unix: 1_700_000_000,
        decided_unix,
    }
}
