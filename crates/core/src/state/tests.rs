//! Tests for the parent module, split out to keep files under ~400 lines.

use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn store() -> Store {
    Store::open(None).expect("in-memory store")
}

#[test]
fn list_crud_and_conflicts() {
    let store = store();
    let list = store
        .insert_list("https://example.test/list.txt", "auto", 24, "ads", "block")
        .expect("insert");
    assert_eq!(store.lists().expect("lists").len(), 1);
    assert_eq!(
        store.list(list.id).expect("get").expect("row").url,
        list.url
    );

    let duplicate = store.insert_list("https://example.test/list.txt", "auto", 24, "ads", "block");
    assert!(matches!(duplicate, Err(Error::Conflict(_))));

    store.set_list_enabled(list.id, false).expect("disable");
    assert!(store.enabled_lists().expect("enabled").is_empty());

    store.delete_list(list.id).expect("delete");
    assert!(matches!(store.list(list.id), Ok(None)));
    assert!(matches!(store.delete_list(list.id), Err(Error::NotFound)));
}

#[test]
fn seeds_only_an_empty_database() {
    let store = store();
    let seeds = vec![
        SeedList {
            url: "https://a.test/l.txt".into(),
            format: "auto".into(),
            interval_hours: 24,
            category: "ads".into(),
            action: "block".into(),
        },
        SeedList {
            url: "https://b.test/l.txt".into(),
            format: "auto".into(),
            interval_hours: 12,
            category: "ads".into(),
            action: "block".into(),
        },
    ];
    assert_eq!(store.seed_lists(&seeds).expect("seed"), 2);
    assert_eq!(store.seed_lists(&seeds).expect("reseed"), 0);
    assert_eq!(store.lists().expect("lists").len(), 2);
}

#[test]
fn client_assignment_round_trips() {
    let store = store();
    let a = store
        .insert_list("https://a.test/l.txt", "auto", 24, "ads", "block")
        .expect("a");
    let b = store
        .insert_list("https://b.test/l.txt", "auto", 24, "ads", "block")
        .expect("b");
    let ip: IpAddr = "192.0.2.10".parse().expect("ip");

    let client = store
        .insert_client("Laptop", ip, &[a.id, b.id])
        .expect("client");
    assert_eq!(client.list_ids, vec![a.id, b.id]);

    store
        .set_client_lists(client.id, &[b.id])
        .expect("reassign");
    store
        .set_client_name(client.id, "Laptop 2")
        .expect("rename");
    let updated = store.client(client.id).expect("get").expect("row");
    assert_eq!(updated.name, "Laptop 2");
    assert_eq!(updated.list_ids, vec![b.id]);
    assert_eq!(
        store.client_scopes().expect("scopes").get(&ip),
        Some(&vec![b.id])
    );

    let duplicate = store.insert_client("Other", ip, &[]);
    assert!(matches!(duplicate, Err(Error::Conflict(_))));

    store.delete_client(client.id).expect("delete");
    assert!(store.clients().expect("clients").is_empty());
}

#[test]
fn client_rejects_unknown_list() {
    let store = store();
    let err = store.insert_client("X", "192.0.2.1".parse().expect("ip"), &[999]);
    assert!(matches!(err, Err(Error::Config(_))));
    assert!(store.clients().expect("clients").is_empty());
}

#[test]
fn failed_client_list_assignment_keeps_existing_links() {
    let store = store();
    let list = store
        .insert_list("https://a.test/l.txt", "auto", 24, "ads", "block")
        .expect("list");
    let client = store
        .insert_client("Laptop", "192.0.2.20".parse().expect("ip"), &[list.id])
        .expect("client");
    let err = store.set_client_lists(client.id, &[list.id, 999]);
    assert!(matches!(err, Err(Error::Config(_))));
    let current = store.client(client.id).expect("get").expect("row");
    assert_eq!(current.list_ids, vec![list.id]);
}

#[test]
fn rule_update_conflict_leaves_rule_unchanged() {
    let store = store();
    let first = store.insert_rule("||a.example^", true).expect("first");
    let second = store.insert_rule("||b.example^", true).expect("second");
    let err = store.update_rule(first.id, Some("||b.example^"), Some(false));
    assert!(matches!(err, Err(Error::Conflict(_))));
    assert_eq!(store.rule(first.id).expect("get"), Some(first));
    assert_eq!(store.rule(second.id).expect("get"), Some(second));
    assert!(matches!(
        store.update_rule(9999, Some("||x.example^"), Some(false)),
        Err(Error::NotFound)
    ));
}

#[cfg(unix)]
#[test]
fn state_db_sidecars_and_list_cache_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let db = std::env::temp_dir().join(format!(
        "ferrous-state-perms-{}-{nanos}.db",
        std::process::id()
    ));
    let cleanup = || {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
        }
        let _ = std::fs::remove_dir_all(format!("{}.cache", db.display()));
    };
    cleanup();

    let store = Store::open(Some(&db)).expect("store");
    store
        .insert_rule("||perm.example^", true)
        .expect("write forces WAL");
    let mode_of = |path: &Path| {
        std::fs::metadata(path)
            .unwrap_or_else(|err| panic!("metadata {}: {err}", path.display()))
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode_of(&db), 0o600);
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", db.display()));
        assert!(sidecar.exists(), "missing {}", sidecar.display());
        assert_eq!(mode_of(&sidecar), 0o600, "{}", sidecar.display());
    }

    let row = store
        .insert_list("https://lists.test/perm.txt", "auto", 24, "ads", "block")
        .expect("list");
    crate::list_cache::save(&store, &row, &ferrous_blocklist::Engine::new());
    let cache_dir = PathBuf::from(format!("{}.cache", db.display()));
    assert_eq!(mode_of(&cache_dir), 0o700);
    let cache_file = cache_dir.join(format!("{}.bin", row.id));
    assert_eq!(mode_of(&cache_file), 0o600);

    drop(store);
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).expect("loosen");
    let reopened = Store::open(Some(&db)).expect("reopen");
    assert_eq!(mode_of(&db), 0o600, "existing db mode is tightened on open");
    drop(reopened);
    cleanup();
}

#[test]
fn disabled_clients_and_empty_scopes_are_excluded() {
    let store = store();
    let list = store
        .insert_list("https://a.test/l.txt", "auto", 24, "ads", "block")
        .expect("list");
    let ip: IpAddr = "192.0.2.2".parse().expect("ip");
    let client = store
        .insert_client("Phone", ip, &[list.id])
        .expect("client");
    store.set_client_enabled(client.id, false).expect("disable");
    assert!(store.client_scopes().expect("scopes").is_empty());
}
