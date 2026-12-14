//! Tests for the parent module, split out to keep files under ~400 lines.

use super::*;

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
