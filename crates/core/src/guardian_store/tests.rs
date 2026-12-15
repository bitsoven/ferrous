//! Guardian store tests: quotas, pauses, time requests, grants and migration.

use super::*;

fn store() -> Store {
    Store::open(None).expect("in-memory store")
}

fn client_with_list(store: &Store) -> (i64, i64) {
    let list = store
        .insert_list(
            "https://social.test/list.txt",
            "plain",
            24,
            "social",
            "track",
        )
        .expect("list");
    let client = store
        .insert_client("Kid", "192.0.2.10".parse().expect("ip"), &[list.id])
        .expect("client");
    (client.id, list.id)
}

#[test]
fn list_category_and_action_round_trip() {
    let store = store();
    let list = store
        .insert_list(
            "https://social.test/list.txt",
            "plain",
            24,
            "Social",
            "TRACK",
        )
        .expect("list");
    assert_eq!(list.category, "social");
    assert_eq!(list.action, "track");

    store.set_list_category(list.id, "adult").expect("category");
    store.set_list_action(list.id, "block").expect("action");
    let updated = store.list(list.id).expect("get").expect("row");
    assert_eq!(updated.category, "adult");
    assert_eq!(updated.action, "block");

    assert!(
        store
            .insert_list("https://x.test/l", "plain", 24, "bad category!", "block")
            .is_err()
    );
    assert!(
        store
            .insert_list("https://y.test/l", "plain", 24, "ads", "drop")
            .is_err()
    );
}

#[test]
fn client_pause_flag_round_trips() {
    let store = store();
    let (client_id, _) = client_with_list(&store);
    assert!(!store.client(client_id).expect("get").expect("row").paused);
    store.set_client_paused(client_id, true).expect("pause");
    assert!(store.client(client_id).expect("get").expect("row").paused);
    let ip: std::net::IpAddr = "192.0.2.10".parse().expect("ip");
    assert_eq!(
        store.client_by_ip(ip).expect("by ip").expect("row").id,
        client_id
    );
}

#[test]
fn quota_crud_validates_and_conflicts() {
    let store = store();
    let (client_id, _) = client_with_list(&store);

    let quota = store
        .insert_quota(client_id, "Social", 120, 0b0001_1111)
        .expect("insert");
    assert_eq!(quota.category, "social");
    assert_eq!(quota.minutes, 120);
    assert_eq!(quota.days_mask, 0b0001_1111);

    let duplicate = store.insert_quota(client_id, "social", 60, 127);
    assert!(matches!(duplicate, Err(Error::Conflict(_))));

    let updated = store
        .update_quota(quota.id, Some(90), None)
        .expect("update");
    assert_eq!(updated.minutes, 90);
    assert_eq!(updated.days_mask, 0b0001_1111);

    assert!(store.insert_quota(client_id, "games", 0, 127).is_err());
    assert!(store.insert_quota(client_id, "games", 2000, 127).is_err());
    assert!(store.insert_quota(client_id, "games", 30, 0).is_err());
    assert!(store.insert_quota(client_id, "games", 30, 128).is_err());
    assert!(matches!(
        store.insert_quota(9999, "games", 30, 127),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        store.update_quota(9999, Some(30), None),
        Err(Error::NotFound)
    ));

    store.delete_quota(quota.id).expect("delete");
    assert!(matches!(store.delete_quota(quota.id), Err(Error::NotFound)));
    assert!(store.quotas().expect("list").is_empty());
}

#[test]
fn household_pause_is_a_persisted_setting() {
    let store = store();
    assert!(!store.household_paused().expect("default"));
    assert_eq!(store.household_paused_until().expect("no timer"), None);
    store.set_household_paused(true).expect("pause");
    assert!(store.household_paused().expect("paused"));
    store.set_household_paused_until(2_000).expect("timed");
    assert!(store.household_paused().expect("timed paused"));
    assert_eq!(store.household_paused_until().expect("until"), Some(2_000));
    // Indefinite pause clears the timer; resume clears both.
    store.set_household_paused(true).expect("indefinite");
    assert_eq!(store.household_paused_until().expect("cleared"), None);
    store
        .set_household_paused_until(3_000)
        .expect("timed again");
    store.set_household_paused(false).expect("resume");
    assert!(!store.household_paused().expect("resumed"));
    assert_eq!(store.household_paused_until().expect("resumed"), None);
}

#[test]
fn client_timed_pause_round_trips_and_clears() {
    let store = store();
    let (client_id, _) = client_with_list(&store);

    store.pause_client_until(client_id, 2_000).expect("timed");
    let row = store.client(client_id).expect("get").expect("row");
    assert!(row.paused);
    assert_eq!(row.paused_until, Some(2_000));

    store
        .set_client_paused(client_id, true)
        .expect("indefinite");
    let row = store.client(client_id).expect("get").expect("row");
    assert!(row.paused);
    assert_eq!(row.paused_until, None);

    store
        .pause_client_until(client_id, 3_000)
        .expect("timed again");
    store.resume_client(client_id).expect("resume");
    let row = store.client(client_id).expect("get").expect("row");
    assert!(!row.paused);
    assert_eq!(row.paused_until, None);

    assert!(matches!(
        store.pause_client_until(9999, 4_000),
        Err(Error::NotFound)
    ));
    assert!(matches!(store.resume_client(9999), Err(Error::NotFound)));
}

#[test]
fn time_request_lifecycle_grants_only_on_approval() {
    let store = store();
    let (client_id, _) = client_with_list(&store);

    let first = store
        .create_time_request(client_id, "social", 30, 1_000)
        .expect("create");
    assert_eq!(first.status, "pending");
    assert_eq!(first.client_name, "Kid");
    assert_eq!(first.client_ip, "192.0.2.10");

    let second = store
        .create_time_request(client_id, "gaming", 15, 1_001)
        .expect("create");
    assert_eq!(store.time_requests(Some("pending")).expect("list").len(), 2);

    let approved = store
        .decide_time_request(first.id, true, 2_000, "2026-12-14")
        .expect("approve");
    assert_eq!(approved.status, "approved");
    assert_eq!(approved.decided_unix, Some(2_000));
    assert_eq!(
        store
            .granted_minutes(client_id, "social", "2026-12-14")
            .expect("grant"),
        30
    );
    assert_eq!(
        store
            .granted_minutes(client_id, "social", "2026-12-15")
            .expect("other day"),
        0
    );

    let denied = store
        .decide_time_request(second.id, false, 2_100, "2026-12-14")
        .expect("deny");
    assert_eq!(denied.status, "denied");
    assert_eq!(
        store
            .granted_minutes(client_id, "social", "2026-12-14")
            .expect("grant"),
        30,
        "denial grants nothing"
    );

    assert!(matches!(
        store.decide_time_request(first.id, true, 3_000, "2026-12-14"),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        store.decide_time_request(9999, true, 3_000, "2026-12-14"),
        Err(Error::NotFound)
    ));
    assert!(
        store
            .create_time_request(client_id, "social", 0, 4_000)
            .is_err()
    );
    assert!(
        store
            .create_time_request(client_id, "social", 500, 4_000)
            .is_err()
    );
    assert!(matches!(
        store.create_time_request(9999, "social", 30, 4_000),
        Err(Error::NotFound)
    ));
    assert_eq!(store.time_requests(None).expect("all").len(), 2);
    assert_eq!(
        store
            .time_requests(Some("approved"))
            .expect("approved")
            .len(),
        1
    );
    assert_eq!(
        store
            .time_requests_limited(Some("all"), Some(1))
            .expect("limited")
            .len(),
        1
    );
}

#[test]
fn duplicate_pending_time_request_conflicts() {
    let store = store();
    let (client_id, _) = client_with_list(&store);

    let first = store
        .create_time_request(client_id, "social", 30, 1_000)
        .expect("first");
    let duplicate = store.create_time_request(client_id, "social", 15, 1_001);
    assert!(matches!(duplicate, Err(Error::Conflict(_))));
    assert_eq!(
        store.time_requests(Some("pending")).expect("pending").len(),
        1
    );

    // Another category can still have a pending request.
    let other = store
        .create_time_request(client_id, "gaming", 20, 1_002)
        .expect("other category");
    store
        .decide_time_request(first.id, false, 2_000, "2026-12-14")
        .expect("deny first");
    let again = store
        .create_time_request(client_id, "social", 25, 2_001)
        .expect("new pending after decision");
    assert_ne!(again.id, first.id);
    assert_ne!(other.id, again.id);
}

#[test]
fn concurrent_creates_and_approvals_do_not_duplicate() {
    use std::sync::{Arc, Barrier};

    let store = Arc::new(store());
    let (client_id, _) = client_with_list(&store);

    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|i| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                store.create_time_request(client_id, "social", 30, 1_000 + i)
            })
        })
        .collect();
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("thread joins"))
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(Error::Conflict(_))))
            .count(),
        1
    );
    let request = store
        .time_requests(Some("pending"))
        .expect("pending")
        .into_iter()
        .next()
        .expect("one pending");
    assert_eq!(
        store.time_requests(Some("pending")).expect("pending").len(),
        1
    );

    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                store.decide_time_request(request.id, true, 2_000, "2026-12-14")
            })
        })
        .collect();
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("thread joins"))
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(Error::Conflict(_))))
            .count(),
        1
    );
    assert_eq!(
        store
            .granted_minutes(client_id, "social", "2026-12-14")
            .expect("grant"),
        30,
        "only one approval inserts a grant"
    );
}

#[test]
fn opening_an_old_database_adds_the_new_columns() {
    let path = std::env::temp_dir().join(format!("ferrous-migrate-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let conn = Connection::open(&path).expect("old db");
        conn.execute_batch(
            "CREATE TABLE lists (id INTEGER PRIMARY KEY, url TEXT NOT NULL UNIQUE, format TEXT NOT NULL DEFAULT 'auto', interval_hours INTEGER NOT NULL DEFAULT 24, enabled INTEGER NOT NULL DEFAULT 1, blocked_rules INTEGER NOT NULL DEFAULT 0, allowed_rules INTEGER NOT NULL DEFAULT 0, skipped INTEGER NOT NULL DEFAULT 0, bad_regex INTEGER NOT NULL DEFAULT 0, last_error TEXT, updated_unix INTEGER);
             CREATE TABLE clients (id INTEGER PRIMARY KEY, name TEXT NOT NULL, ip TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1);
             INSERT INTO lists (url) VALUES ('https://old.test/l.txt');
             INSERT INTO clients (name, ip) VALUES ('Old', '192.0.2.9');",
        )
        .expect("old schema");
    }

    let store = Store::open(Some(&path)).expect("migrated store");
    let list = &store.lists().expect("lists")[0];
    assert_eq!(list.category, "ads");
    assert_eq!(list.action, "block");
    let client = &store.clients().expect("clients")[0];
    assert!(!client.paused);
    assert_eq!(client.paused_until, None);
    assert!(!store.household_paused().expect("setting"));
    assert_eq!(
        store.querylog_settings(7).expect("querylog settings"),
        crate::querylog_settings::QueryLogSettings {
            retention_days: 7,
            anonymize_clients: false,
        }
    );

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}
