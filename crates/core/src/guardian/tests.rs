//! Guardian policy tests: clustering math, quota boundaries, day masks, pause
//! precedence, alert threshold/cooldown.

use std::net::IpAddr;
use std::sync::Arc;

use super::*;
use crate::logquery::LogReader;
use crate::querylog::{Entry, QueryLog};
use crate::state::Store;

fn ip() -> IpAddr {
    "192.0.2.10".parse().expect("ip")
}

fn temp_log(tag: &str) -> std::path::PathBuf {
    let path =
        std::env::temp_dir().join(format!("ferrous-guardian-{tag}-{}.db", std::process::id()));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

// ------------------------------------------------------------ clustering ----

#[test]
fn empty_and_single_query_usage() {
    assert_eq!(usage_seconds(&[]), 0);
    assert_eq!(usage_minutes(&[]), 0);
    assert_eq!(usage_seconds(&[1_000]), SESSION_TAIL_SECS);
    assert_eq!(usage_minutes(&[1_000]), 1);
}

#[test]
fn queries_within_the_gap_cluster_into_one_session() {
    // 0, 120, 240 ... 7140 (every 2 min): span 7140 + 60 tail = 7200 s = 120 min.
    let stamps: Vec<i64> = (0..=119).map(|minute| minute * 60).collect();
    assert_eq!(usage_seconds(&stamps), 7_200);
    assert_eq!(usage_minutes(&stamps), 120);

    // Unsorted input gives the same answer.
    let mut shuffled = stamps.clone();
    shuffled.reverse();
    assert_eq!(usage_seconds(&shuffled), 7_200);
}

#[test]
fn a_gap_longer_than_five_minutes_starts_a_new_session() {
    // Two isolated queries: 60 s + 60 s = 120 s = 2 min, not a 10-minute span.
    assert_eq!(usage_seconds(&[0, 600]), 120);
    assert_eq!(usage_minutes(&[0, 600]), 2);

    // Exactly the gap limit stays in one session (0..300 spans 300 s + 60 = 360).
    assert_eq!(usage_seconds(&[0, 300]), 360);
    // One second beyond splits: 60 + 60 = 120.
    assert_eq!(usage_seconds(&[0, 301]), 120);
}

#[test]
fn a_two_hour_quota_blocks_on_the_query_after_the_budget_is_spent() {
    let mut stamps: Vec<i64> = (0..=119).map(|minute| minute * 60).collect();
    // At the 120th minute the session (incl. tail) is exactly 120 min: allowed.
    assert_eq!(usage_minutes(&stamps), 120);
    assert!(usage_minutes(&stamps) <= 120);
    // The next query extends the session past the budget.
    stamps.push(120 * 60);
    assert!(usage_minutes(&stamps) > 120);
}

// ------------------------------------------------------------------ days ----

#[test]
fn day_info_uses_local_midnight_and_weekday_bit() {
    let now = unix_now();
    let day = day_info(now).expect("day info");
    assert_eq!(day.date.len(), 10, "YYYY-MM-DD");
    assert!(day.weekday_bit.is_power_of_two() && day.weekday_bit <= 64);
    assert!(day.start_unix <= now);
    assert!(now - day.start_unix < 2 * 86_400);

    let local: DateTime<Local> = Local.timestamp_opt(now, 0).single().expect("local");
    assert_eq!(day.weekday_bit, 1 << local.weekday().num_days_from_monday());
}

// --------------------------------------------------------------- alerts ----

#[test]
fn alerts_fire_at_threshold_then_respect_cooldown_and_window() {
    let mut tracker = AlertTracker::default();
    let target = ip();

    assert_eq!(tracker.record(target, "adult", 1_000), None);
    assert_eq!(tracker.record(target, "adult", 1_010), None);
    assert_eq!(tracker.record(target, "adult", 1_020), Some(3));

    // Within cooldown: no new alert even though more attempts arrive.
    assert_eq!(tracker.record(target, "adult", 1_030), None);
    // After cooldown the count restarts; three fresh attempts alert again.
    let cooled = 1_020 + ALERT_COOLDOWN_SECS;
    assert_eq!(tracker.record(target, "adult", cooled), None);
    assert_eq!(tracker.record(target, "adult", cooled + 1), None);
    assert_eq!(tracker.record(target, "adult", cooled + 2), Some(3));
    // Other clients and categories are tracked separately.
    assert_eq!(tracker.record(target, "proxy", 1_020), None);
    assert_eq!(
        tracker.record("192.0.2.99".parse().expect("ip"), "adult", 1_020),
        None
    );
}

// ---------------------------------------------------------- live guardian ----

fn setup(tag: &str, quota_minutes: u32, days_mask: u8) -> (Arc<Store>, std::path::PathBuf, i64) {
    let store = Arc::new(Store::open(None).expect("store"));
    let list = store
        .insert_list("https://social.test/l.txt", "plain", 24, "social", "track")
        .expect("list");
    let client = store
        .insert_client("Kid", ip(), &[list.id])
        .expect("client");
    store
        .insert_quota(client.id, "social", quota_minutes, days_mask)
        .expect("quota");
    let path = temp_log(tag);
    (store, path, client.id)
}

fn log_rows(path: &std::path::Path, timestamps: &[i64], category: &str, blocked: bool) {
    let log = QueryLog::start(path, 7).expect("log");
    for &ts in timestamps {
        log.log(Entry {
            ts_unix: ts,
            client: ip().to_string(),
            name: "feed.social.example".into(),
            qtype: 1,
            rcode: 0,
            blocked,
            latency_us: 10,
            category: Some(category.to_string()),
            reason: None,
        });
    }
    log.shutdown();
}

fn guardian(store: Arc<Store>, path: &std::path::Path) -> Guardian {
    Guardian::new(
        store,
        Some(LogReader::new(path)),
        reqwest::Client::new(),
        None,
        vec!["adult".to_string(), "proxy".to_string()],
    )
    .expect("guardian")
}

#[test]
fn quota_blocks_after_clustered_usage_exceeds_the_budget() {
    let now = unix_now();
    // Two minutes of active session (queries 30 s apart over 2 min) with a
    // 2-minute quota: the next query (now) pushes usage past the budget.
    let (store, path, _) = setup("quota", 2, 127);
    log_rows(
        &path,
        &[now - 180, now - 150, now - 120, now - 90, now - 60],
        "social",
        false,
    );
    let guardian = guardian(store, &path);

    assert_eq!(
        guardian.quota_block(ip(), "social", now),
        Some("quota:social".to_string())
    );
    // Categories without a quota are never quota-blocked.
    assert_eq!(guardian.quota_block(ip(), "games", now), None);
    // Unknown clients have no quota.
    assert_eq!(
        guardian.quota_block("192.0.2.99".parse().expect("ip"), "social", now),
        None
    );
}

#[test]
fn usage_under_the_budget_is_allowed_and_blocked_rows_do_not_count() {
    let now = unix_now();
    let (store, path, _) = setup("under", 30, 127);
    // Five minutes of usage, plus many blocked rows that must not count.
    log_rows(
        &path,
        &[now - 300, now - 240, now - 180, now - 120, now - 60],
        "social",
        false,
    );
    log_rows(&path, &[now - 200, now - 150, now - 100], "social", true);
    let guardian = guardian(store, &path);

    assert_eq!(guardian.quota_block(ip(), "social", now), None);
}

#[test]
fn yesterday_usage_does_not_count_toward_today() {
    let now = unix_now();
    let day = day_info(now).expect("day");
    let (store, path, _) = setup("midnight", 2, 127);
    // A long session yesterday (ends before local midnight).
    let yesterday: Vec<i64> = (1..=20).map(|i| day.start_unix - 60 * i).collect();
    log_rows(&path, &yesterday, "social", false);
    let guardian = guardian(store, &path);

    assert_eq!(
        guardian.quota_block(ip(), "social", now),
        None,
        "midnight resets usage"
    );
}

#[test]
fn weekday_mask_and_granted_minutes_adjust_the_budget() {
    let now = unix_now();
    let day = day_info(now).expect("day");

    // Quota only applies on other weekdays: today is unlimited.
    let other_days = 0b0111_1111 & !day.weekday_bit;
    if other_days != 0 {
        let (store, path, _) = setup("mask", 1, other_days);
        log_rows(&path, &[now - 600, now - 540], "social", false);
        let guardian = guardian(store, &path);
        assert_eq!(guardian.quota_block(ip(), "social", now), None);
        let _ = std::fs::remove_file(&path);
    }

    // Over budget, but an approved time request adds 30 minutes.
    let (store, path, client_id) = setup("grant", 2, 127);
    log_rows(&path, &[now - 600, now - 540], "social", false);
    let request = store
        .create_time_request(client_id, "social", 30, now)
        .expect("request");
    store
        .decide_time_request(request.id, true, now, &day.date)
        .expect("approve");
    let guardian = guardian(store, &path);
    assert_eq!(guardian.quota_block(ip(), "social", now), None);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn pauses_are_enforced_household_first_and_reload_from_store() {
    let (store, path, client_id) = setup("pause", 30, 127);
    let guardian = guardian(Arc::clone(&store), &path);

    assert_eq!(guardian.pause_reason(ip()), None);
    store.set_client_paused(client_id, true).expect("pause");
    guardian.reload().expect("reload");
    assert_eq!(guardian.pause_reason(ip()), Some("paused"));
    assert_eq!(
        guardian.pause_reason("192.0.2.99".parse().expect("ip")),
        None,
        "other clients are unaffected by one client's pause"
    );

    store.set_household_paused(true).expect("household");
    guardian.reload().expect("reload");
    assert_eq!(guardian.pause_reason(ip()), Some("household_paused"));
    assert_eq!(
        guardian.pause_reason("192.0.2.99".parse().expect("ip")),
        Some("household_paused"),
        "household pause covers unknown clients too"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn timed_pauses_expire_without_reload_and_keep_priority() {
    let (store, path, client_id) = setup("timed-pause", 30, 127);
    let guardian = guardian(Arc::clone(&store), &path);
    let now = 1_700_000_000;

    // Per-client timer: active before expiry, gone at and after expiry.
    store
        .pause_client_until(client_id, now + 60)
        .expect("timed client pause");
    guardian.reload().expect("reload");
    assert_eq!(guardian.pause_reason_at(ip(), now), Some("paused"));
    assert_eq!(guardian.pause_reason_at(ip(), now + 59), Some("paused"));
    assert_eq!(guardian.pause_reason_at(ip(), now + 60), None);
    assert_eq!(guardian.pause_reason_at(ip(), now + 3_600), None);

    // Household timer trumps the per-client timer and expires on its own.
    store
        .set_household_paused_until(now + 120)
        .expect("timed household pause");
    guardian.reload().expect("reload");
    assert_eq!(
        guardian.pause_reason_at(ip(), now),
        Some("household_paused")
    );
    assert_eq!(
        guardian.pause_reason_at("192.0.2.99".parse().expect("ip"), now),
        Some("household_paused")
    );
    assert_eq!(guardian.pause_reason_at(ip(), now + 121), None);

    // Reloading cleared timers keeps the pause indefinite.
    store
        .set_client_paused(client_id, true)
        .expect("indefinite");
    store.set_household_paused(true).expect("indefinite");
    guardian.reload().expect("reload");
    assert_eq!(
        guardian.pause_reason_at(ip(), i64::MAX / 2),
        Some("household_paused")
    );
    store.set_household_paused(false).expect("resume");
    guardian.reload().expect("reload");
    assert_eq!(
        guardian.pause_reason_at(ip(), i64::MAX / 2),
        Some("paused"),
        "indefinite client pause never expires"
    );
    store.set_client_paused(client_id, false).expect("resume");
    guardian.reload().expect("reload");
    assert_eq!(guardian.pause_reason_at(ip(), now), None);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn alert_payloads_only_for_configured_categories_with_a_webhook() {
    let (store, path, _) = setup("alert", 30, 127);
    let with_hook = Guardian::new(
        Arc::clone(&store),
        None,
        reqwest::Client::new(),
        Some("http://127.0.0.1:9/hook".to_string()),
        vec!["Adult".to_string()],
    )
    .expect("guardian");

    assert_eq!(
        with_hook.record_attempt(ip(), "a.example", Some("adult")),
        None
    );
    assert_eq!(
        with_hook.record_attempt(ip(), "b.example", Some("adult")),
        None
    );
    let payload = with_hook
        .record_attempt(ip(), "c.example", Some("adult"))
        .expect("third attempt alerts");
    assert_eq!(payload.attempts, 3);
    assert_eq!(payload.category, "adult");
    assert_eq!(payload.domain, "c.example");
    assert_eq!(
        with_hook.record_attempt(ip(), "d.example", Some("adult")),
        None
    );
    assert_eq!(
        with_hook.record_attempt(ip(), "a.example", Some("social")),
        None
    );

    let no_hook = guardian(Arc::clone(&store), &path);
    for _ in 0..5 {
        assert_eq!(
            no_hook.record_attempt(ip(), "a.example", Some("adult")),
            None
        );
    }

    // Allowed hits in a tracked alert category alert with allowed=true.
    let allowed_guard = Guardian::new(
        Arc::clone(&store),
        None,
        reqwest::Client::new(),
        Some("http://127.0.0.1:9/hook".to_string()),
        vec!["security".to_string()],
    )
    .expect("guardian");
    for i in 0..2 {
        assert_eq!(
            allowed_guard.record_allowed_activity(ip(), &format!("t{i}.example"), Some("security")),
            None
        );
    }
    let allowed_payload = allowed_guard
        .record_allowed_activity(ip(), "t2.example", Some("security"))
        .expect("allowed alert");
    assert!(allowed_payload.allowed);
    assert_eq!(allowed_payload.attempts, 3);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn webhook_payload_serializes_with_camel_free_snake_fields() {
    let payload = AlertPayload {
        client: "192.0.2.10".into(),
        category: "adult".into(),
        domain: "x.example".into(),
        attempts: 3,
        ts_unix: 42,
        allowed: false,
    };
    let value = serde_json::to_value(AttemptEvent {
        event: "blocked_attempt",
        client: payload.client.clone(),
        category: payload.category.clone(),
        domain: payload.domain.clone(),
        attempts: payload.attempts,
        allowed: payload.allowed,
        ts_unix: payload.ts_unix,
    })
    .expect("json");
    assert_eq!(value["event"], "blocked_attempt");
    assert_eq!(value["attempts"], 3);
    assert_eq!(value["allowed"], false);
}
