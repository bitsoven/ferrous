use super::*;

use chrono::TimeZone;
use ferrous_api::ServiceSchedule;
use ferrous_blocklist::Format;
use hickory_proto::rr::RecordType;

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

fn service(id: &str, rules: &str, global: Option<Option<ServiceSchedule>>) -> ServiceMatcher {
    ServiceMatcher {
        id: id.to_string(),
        engine: Arc::new(engine(rules)),
        global_schedule: global,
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
        ..FilterState::default()
    }
}

fn filter(state: FilterState) -> Filter {
    let filter = Filter::new();
    filter.replace(state);
    filter
}

fn at(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> DateTime<Local> {
    Local
        .with_ymd_and_hms(year, month, day, hour, minute, 0)
        .single()
        .expect("unambiguous local time")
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
        filter.evaluate(ip, "social.example", RecordType::A),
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
        filter.evaluate(ip, "tracker.example", RecordType::A),
        Outcome::Blocked {
            category: Some("tracker".into())
        }
    );
}

fn service_state() -> FilterState {
    let mut state = state();
    state.services = vec![
        service(
            "discord",
            "||discord.com^\n||ads.example^\n||ok.ads.example^\n",
            Some(None),
        ),
        service(
            "tiktok",
            "||tiktok.com^\n@@||allowed.tiktok.com^\n",
            Some(Some(ServiceSchedule {
                days_mask: 1,
                start_minute: 540,
                end_minute: 1020,
            })),
        ),
    ];
    state
}

#[test]
fn enabled_service_blocks_and_wins_over_list_exceptions() {
    let filter = filter(service_state());
    let ip: IpAddr = "192.0.2.99".parse().expect("ip");
    let now = at(2024, 1, 1, 12, 0);

    assert_eq!(
        filter.evaluate_at(ip, "discord.com", RecordType::A, &now),
        Outcome::ServiceBlocked {
            service: "discord".into()
        }
    );
    assert_eq!(
        filter.evaluate_at(ip, "ads.example", RecordType::A, &now),
        Outcome::ServiceBlocked {
            service: "discord".into()
        },
        "service blocks take precedence over list blocking"
    );
    assert_eq!(
        filter.evaluate_at(ip, "ok.ads.example", RecordType::A, &now),
        Outcome::ServiceBlocked {
            service: "discord".into()
        },
        "service blocks take precedence over list @@ exceptions"
    );
    assert_eq!(
        filter.evaluate_at(ip, "clean.example", RecordType::A, &now),
        Outcome::Unlisted
    );
}

#[test]
fn global_allowlist_wins_over_service_blocks() {
    let mut state = service_state();
    state.allow.add_allow_pattern("trusted.discord.com");
    state.allow.add_allow_pattern("allowed.tiktok.com");
    let filter = filter(state);
    let ip: IpAddr = "192.0.2.99".parse().expect("ip");
    let now = at(2024, 1, 1, 12, 0);

    assert_eq!(
        filter.evaluate_at(ip, "trusted.discord.com", RecordType::A, &now),
        Outcome::Allowed
    );
    assert_eq!(
        filter.evaluate_at(ip, "allowed.tiktok.com", RecordType::A, &now),
        Outcome::Allowed
    );
}

#[test]
fn scheduled_service_is_active_only_inside_its_window() {
    let filter = filter(service_state());
    let ip: IpAddr = "192.0.2.99".parse().expect("ip");

    // Monday 09:00..17:00 window.
    assert_eq!(
        filter.evaluate_at(ip, "tiktok.com", RecordType::A, &at(2024, 1, 1, 8, 59)),
        Outcome::Unlisted
    );
    assert_eq!(
        filter.evaluate_at(ip, "tiktok.com", RecordType::A, &at(2024, 1, 1, 9, 0)),
        Outcome::ServiceBlocked {
            service: "tiktok".into()
        }
    );
    assert_eq!(
        filter.evaluate_at(ip, "tiktok.com", RecordType::A, &at(2024, 1, 1, 17, 0)),
        Outcome::Unlisted
    );
    // Tuesday is not in the Monday-only mask.
    assert_eq!(
        filter.evaluate_at(ip, "tiktok.com", RecordType::A, &at(2024, 1, 2, 12, 0)),
        Outcome::Unlisted
    );
}

#[test]
fn client_override_replaces_global_set_and_ignores_schedules() {
    let mut state = service_state();
    let kid: IpAddr = "192.0.2.20".parse().expect("ip");
    let teen: IpAddr = "192.0.2.21".parse().expect("ip");
    state
        .client_services
        .insert(kid, HashSet::from(["tiktok".to_string()]));
    state.client_services.insert(teen, HashSet::new());
    let filter = filter(state);
    let now = at(2024, 1, 2, 12, 0);
    let other: IpAddr = "192.0.2.99".parse().expect("ip");

    // Kid overrides global: discord no longer applies; tiktok is always on
    // even though its global schedule excludes Tuesday.
    assert_eq!(
        filter.evaluate_at(kid, "discord.com", RecordType::A, &now),
        Outcome::Unlisted
    );
    assert_eq!(
        filter.evaluate_at(kid, "tiktok.com", RecordType::A, &now),
        Outcome::ServiceBlocked {
            service: "tiktok".into()
        }
    );
    // Empty override blocks no services, not even global ones.
    assert_eq!(
        filter.evaluate_at(teen, "discord.com", RecordType::A, &now),
        Outcome::Unlisted
    );
    // A client without an override still follows the global set.
    assert_eq!(
        filter.evaluate_at(other, "discord.com", RecordType::A, &now),
        Outcome::ServiceBlocked {
            service: "discord".into()
        }
    );
    assert_eq!(
        filter.evaluate_at(other, "tiktok.com", RecordType::A, &now),
        Outcome::Unlisted
    );
}

#[test]
fn override_only_service_does_not_apply_globally() {
    let mut state = service_state();
    state
        .services
        .push(service("reddit", "||reddit.com^\n", None));
    let kid: IpAddr = "192.0.2.20".parse().expect("ip");
    state
        .client_services
        .insert(kid, HashSet::from(["reddit".to_string()]));
    let filter = filter(state);
    let now = at(2024, 1, 1, 12, 0);
    let other: IpAddr = "192.0.2.99".parse().expect("ip");

    assert_eq!(
        filter.evaluate_at(kid, "reddit.com", RecordType::A, &now),
        Outcome::ServiceBlocked {
            service: "reddit".into()
        }
    );
    assert_eq!(
        filter.evaluate_at(other, "reddit.com", RecordType::A, &now),
        Outcome::Unlisted
    );
}

fn rule_rows(texts: &[&str]) -> Vec<crate::state::RuleRow> {
    texts
        .iter()
        .enumerate()
        .map(|(index, text)| crate::state::RuleRow {
            id: index as i64 + 1,
            text: text.to_string(),
            enabled: true,
            created_unix: 0,
        })
        .collect()
}

#[test]
fn custom_rule_precedence_in_filter() {
    let mut state = service_state();
    state.rules = crate::rules::compile(&rule_rows(&[
        "@@||ok.ads.example^",
        "@@||social.example^",
        "||clean.example^",
        "@@||trusted.discord.com^",
        "||trusted.discord.com^$important",
        "||trusted.example^",
    ]));
    let filter = filter(state);
    let ip: IpAddr = "192.0.2.99".parse().expect("ip");
    let now = at(2024, 1, 1, 12, 0);

    assert_eq!(
        filter.evaluate_at(ip, "ok.ads.example", RecordType::A, &now),
        Outcome::Allowed,
        "custom allow beats an active service block"
    );
    assert_eq!(
        filter.evaluate_at(ip, "social.example", RecordType::A, &now),
        Outcome::Allowed,
        "custom allow on a track-list domain is Allowed, not Tracked/quota'd"
    );
    assert_eq!(
        filter.evaluate_at(ip, "clean.example", RecordType::A, &now),
        Outcome::RuleBlocked,
        "ordinary custom blocks are reported as rule blocks"
    );
    assert_eq!(
        filter.evaluate_at(ip, "trusted.discord.com", RecordType::A, &now),
        Outcome::RuleBlocked,
        "$important beats both the custom allow and the global allowlist"
    );
    assert_eq!(
        filter.evaluate_at(ip, "trusted.example", RecordType::A, &now),
        Outcome::Allowed,
        "the global allowlist beats an ordinary custom block"
    );
}

#[test]
fn query_names_are_normalized_and_invalid_names_are_unlisted() {
    let filter = filter(service_state());
    let ip: IpAddr = "192.0.2.99".parse().expect("ip");
    let now = at(2024, 1, 1, 12, 0);

    for (canonical, raw) in [
        ("ads.example", "ADS.EXAMPLE."),
        ("x.trusted.example", " X.TRUSTED.EXAMPLE. "),
        ("discord.com", "DISCORD.COM."),
    ] {
        assert_eq!(
            filter.evaluate_at(ip, raw, RecordType::A, &now),
            filter.evaluate_at(ip, canonical, RecordType::A, &now),
            "{raw}"
        );
    }
    for bad in ["", ".", ".ads.example", "ads..example", "not a domain"] {
        assert_eq!(
            filter.evaluate_at(ip, bad, RecordType::A, &now),
            Outcome::Unlisted,
            "{bad:?}"
        );
    }
}
