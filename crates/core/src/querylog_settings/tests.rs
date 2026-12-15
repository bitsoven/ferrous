//! Query-log settings store tests: seeding, persistence and validation.

use super::*;

#[test]
fn defaults_seed_once_and_updates_persist() {
    let store = Store::open(None).expect("store");
    let initial = store.querylog_settings(30).expect("seed");
    assert_eq!(
        initial,
        QueryLogSettings {
            retention_days: 30,
            anonymize_clients: false,
        }
    );

    let updated = QueryLogSettings {
        retention_days: 14,
        anonymize_clients: true,
    };
    store.set_querylog_settings(&updated).expect("save");
    // The saved row wins over the default supplied on later reads.
    assert_eq!(store.querylog_settings(30).expect("read"), updated);
}

#[test]
fn rejection_keeps_the_previous_values() {
    let store = Store::open(None).expect("store");
    let initial = store.querylog_settings(7).expect("seed");

    for days in [0, 366, u32::MAX] {
        let bad = QueryLogSettings {
            retention_days: days,
            anonymize_clients: true,
        };
        assert!(matches!(
            store.set_querylog_settings(&bad),
            Err(Error::Config(_))
        ));
    }
    assert_eq!(store.querylog_settings(7).expect("read"), initial);
}

#[test]
fn out_of_range_stored_value_falls_back_to_default() {
    let store = Store::open(None).expect("store");
    let _ = store.querylog_settings(7).expect("seed");
    store
        .conn()
        .execute(
            "UPDATE querylog_settings SET retention_days = 9999 WHERE id = 1",
            [],
        )
        .expect("corrupt");
    let loaded = store.querylog_settings(10).expect("read");
    assert_eq!(loaded.retention_days, 10);
}
