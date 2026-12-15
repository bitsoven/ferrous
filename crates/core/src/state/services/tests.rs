//! Tests for blocked-services persistence.

use super::*;

fn store() -> Store {
    Store::open(None).expect("in-memory store")
}

fn schedule(days_mask: u8, start_minute: u16, end_minute: u16) -> ServiceSchedule {
    ServiceSchedule {
        days_mask,
        start_minute,
        end_minute,
    }
}

#[test]
fn global_blocks_replace_and_normalize_always_on() {
    let store = store();
    let rows = vec![
        ServiceBlockRow {
            service_id: "tiktok".into(),
            schedule: None,
        },
        ServiceBlockRow {
            service_id: "youtube".into(),
            schedule: Some(schedule(1, 540, 1020)),
        },
        ServiceBlockRow {
            service_id: "discord".into(),
            schedule: Some(ALWAYS_ON),
        },
    ];
    store.replace_service_blocks(&rows).expect("replace");
    let stored = store.service_blocks().expect("blocks");
    assert_eq!(
        stored,
        vec![
            ServiceBlockRow {
                service_id: "discord".into(),
                schedule: None,
            },
            ServiceBlockRow {
                service_id: "tiktok".into(),
                schedule: None,
            },
            ServiceBlockRow {
                service_id: "youtube".into(),
                schedule: Some(schedule(1, 540, 1020)),
            },
        ]
    );

    store.replace_service_blocks(&[]).expect("clear");
    assert!(store.service_blocks().expect("blocks").is_empty());
}

#[test]
fn replace_rejects_invalid_schedule_without_changing_state() {
    let store = store();
    store
        .replace_service_blocks(&[ServiceBlockRow {
            service_id: "tiktok".into(),
            schedule: None,
        }])
        .expect("seed");
    let bad = vec![ServiceBlockRow {
        service_id: "youtube".into(),
        schedule: Some(schedule(0, 0, 60)),
    }];
    assert!(matches!(
        store.replace_service_blocks(&bad),
        Err(Error::Config(_))
    ));
    let stored = store.service_blocks().expect("blocks");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].service_id, "tiktok");
}

#[test]
fn client_override_round_trips_and_clears_when_disabled() {
    let store = store();
    let ip: IpAddr = "192.0.2.10".parse().expect("ip");
    let client = store.insert_client("Kid", ip, &[]).expect("client");
    assert!(!client.services_override);
    assert!(client.service_ids.is_empty());

    store
        .set_client_services(client.id, true, &["discord".into(), "tiktok".into()])
        .expect("override");
    let updated = store.client(client.id).expect("get").expect("row");
    assert!(updated.services_override);
    assert_eq!(updated.service_ids, vec!["discord", "tiktok"]);
    let overrides = store.client_service_overrides().expect("overrides");
    assert_eq!(
        overrides.get(&ip),
        Some(&HashSet::from([
            "discord".to_string(),
            "tiktok".to_string()
        ]))
    );

    store
        .set_client_services(client.id, false, &["tiktok".into()])
        .expect("inherit");
    let updated = store.client(client.id).expect("get").expect("row");
    assert!(!updated.services_override);
    assert!(updated.service_ids.is_empty());
    assert!(
        store
            .client_service_overrides()
            .expect("overrides")
            .is_empty()
    );
}

#[test]
fn empty_override_is_kept_so_client_does_not_inherit_global() {
    let store = store();
    let ip: IpAddr = "192.0.2.11".parse().expect("ip");
    let client = store.insert_client("Phone", ip, &[]).expect("client");
    store
        .set_client_services(client.id, true, &[])
        .expect("empty override");
    let overrides = store.client_service_overrides().expect("overrides");
    assert_eq!(overrides.get(&ip), Some(&HashSet::new()));
}

#[test]
fn disabled_clients_do_not_carry_overrides() {
    let store = store();
    let ip: IpAddr = "192.0.2.12".parse().expect("ip");
    let client = store.insert_client("Tablet", ip, &[]).expect("client");
    store
        .set_client_services(client.id, true, &["tiktok".into()])
        .expect("override");
    store.set_client_enabled(client.id, false).expect("disable");
    assert!(
        store
            .client_service_overrides()
            .expect("overrides")
            .is_empty()
    );
    assert!(store.client(client.id).expect("get").is_some());
}

#[test]
fn client_delete_cascades_service_rows() {
    let store = store();
    let client = store
        .insert_client("Laptop", "192.0.2.13".parse().expect("ip"), &[])
        .expect("client");
    store
        .set_client_services(client.id, true, &["tiktok".into()])
        .expect("override");
    store.delete_client(client.id).expect("delete");
    let ids = store
        .client_service_ids(client.id)
        .expect("service rows query");
    assert!(ids.is_empty());
}

#[test]
fn set_client_services_rejects_unknown_client_and_service() {
    let store = store();
    let client = store
        .insert_client("Laptop", "192.0.2.14".parse().expect("ip"), &[])
        .expect("client");
    assert!(matches!(
        store.set_client_services(9999, true, &[]),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        store.set_client_services(client.id, true, &["not-a-service".into()]),
        Err(Error::Config(_))
    ));
}

#[test]
fn migration_adds_services_override_to_existing_clients_table() {
    let path = std::env::temp_dir().join(format!(
        "ferrous-services-migrate-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    {
        let conn = Connection::open(&path).expect("old db");
        conn.execute_batch(
                "PRAGMA foreign_keys = ON;
                 CREATE TABLE lists (
                     id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL UNIQUE,
                     format TEXT NOT NULL DEFAULT 'auto', interval_hours INTEGER NOT NULL DEFAULT 24,
                     enabled INTEGER NOT NULL DEFAULT 1, blocked_rules INTEGER NOT NULL DEFAULT 0,
                     allowed_rules INTEGER NOT NULL DEFAULT 0, skipped INTEGER NOT NULL DEFAULT 0,
                     bad_regex INTEGER NOT NULL DEFAULT 0, last_error TEXT, updated_unix INTEGER
                 );
                 CREATE TABLE clients (
                     id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
                     ip TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1
                 );
                 CREATE TABLE client_lists (
                     client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
                     list_id INTEGER NOT NULL REFERENCES lists(id) ON DELETE CASCADE,
                     PRIMARY KEY (client_id, list_id)
                 );
                 INSERT INTO clients (name, ip) VALUES ('Old', '192.0.2.50');",
            )
            .expect("old schema");
    }

    let store = Store::open(Some(&path)).expect("open migrated");
    let clients = store.clients().expect("clients");
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0].name, "Old");
    assert!(!clients[0].services_override);
    assert!(clients[0].service_ids.is_empty());
    store
        .replace_service_blocks(&[ServiceBlockRow {
            service_id: "tiktok".into(),
            schedule: None,
        }])
        .expect("tables exist after migration");
    drop(store);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[test]
fn add_service_block_merges_without_overwriting() {
    let store = store();
    let window = schedule(1, 540, 1020);
    assert!(
        store
            .add_service_block("youtube", Some(window))
            .expect("insert")
    );
    assert!(!store.add_service_block("youtube", None).expect("duplicate"));
    let rows = store.service_blocks().expect("blocks");
    assert_eq!(
        rows,
        vec![ServiceBlockRow {
            service_id: "youtube".into(),
            schedule: Some(window),
        }]
    );
    assert!(matches!(
        store.add_service_block("no-such-service", None),
        Err(Error::Config(_))
    ));
}
