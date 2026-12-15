//! Auth store tests: users, sessions and migration.

use rusqlite::{Connection, params};

use super::*;
use crate::auth::{hash_password, verify_password};

fn store() -> Store {
    Store::open(None).expect("in-memory store")
}

fn add_user(store: &Store, username: &str) -> UserRow {
    store
        .create_user(username, &format!("hash-{username}"))
        .expect("create user")
}

#[test]
fn users_are_unique_and_lookupable() {
    let store = store();
    assert_eq!(store.user_count().expect("count"), 0);
    assert!(store.users().expect("users").is_empty());

    let user = add_user(&store, "admin");
    assert!(user.id > 0);
    assert_eq!(user.username, "admin");
    assert_eq!(store.user_count().expect("count"), 1);

    let (found, hash) = store.user_by_name("admin").expect("lookup").expect("row");
    assert_eq!(found, user);
    assert_eq!(hash, "hash-admin");
    assert!(store.user_by_name("missing").expect("lookup").is_none());

    let duplicate = store.create_user("admin", "other-hash");
    assert!(matches!(duplicate, Err(Error::Conflict(_))));
    assert_eq!(store.user_count().expect("count"), 1);

    assert!(matches!(
        store.create_user("bad name", "hash"),
        Err(Error::Config(_))
    ));
    assert_eq!(store.user_count().expect("count"), 1);
}

#[test]
fn users_list_in_id_order_and_lookup_by_id() {
    let store = store();
    let alice = add_user(&store, "alice");
    let bob = add_user(&store, "bob");
    let carol = add_user(&store, "carol");
    assert!(alice.id < bob.id && bob.id < carol.id);

    let users = store.users().expect("users");
    assert_eq!(users, vec![alice.clone(), bob.clone(), carol.clone()]);

    let (found, hash) = store.user_by_id(bob.id).expect("lookup").expect("row");
    assert_eq!(found, bob);
    assert_eq!(hash, "hash-bob");
    assert!(store.user_by_id(9999).expect("lookup").is_none());
}

#[test]
fn set_user_password_changes_verification() {
    let store = store();
    let old_hash = hash_password("old-password").expect("old hash");
    let user = store.create_user("admin", &old_hash).expect("user");
    let (_, stored) = store.user_by_name("admin").expect("lookup").expect("row");
    assert!(verify_password(&stored, "old-password"));

    let new_hash = hash_password("new-password").expect("new hash");
    store
        .set_user_password(user.id, &new_hash)
        .expect("update password");
    let (_, stored) = store.user_by_id(user.id).expect("lookup").expect("row");
    assert_eq!(stored, new_hash);
    assert!(!verify_password(&stored, "old-password"));
    assert!(verify_password(&stored, "new-password"));

    assert!(matches!(
        store.set_user_password(9999, &new_hash),
        Err(Error::NotFound)
    ));
}

#[test]
fn sessions_create_lookup_and_expire() {
    let store = store();
    let user = add_user(&store, "admin");

    store
        .create_session(user.id, "tok-valid", 1_000)
        .expect("session");
    assert_eq!(
        store.session_user("tok-valid", 999).expect("lookup"),
        Some(user.clone())
    );
    assert!(
        store
            .session_user("tok-unknown", 0)
            .expect("lookup")
            .is_none()
    );

    assert!(matches!(
        store.create_session(9999, "tok-orphan", 1_000),
        Err(Error::NotFound)
    ));
    assert!(
        store
            .session_user("tok-orphan", 0)
            .expect("lookup")
            .is_none()
    );

    store
        .create_session(user.id, "tok-expired", 1_000)
        .expect("session");
    assert!(
        store
            .session_user("tok-expired", 1_000)
            .expect("expired lookup")
            .is_none()
    );
    let remaining: i64 = store
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM sessions WHERE token_hash = ?1",
            params!["tok-expired"],
            |row| row.get(0),
        )
        .expect("count");
    assert_eq!(remaining, 0, "expired session row must be deleted");
}

#[test]
fn delete_session_and_delete_user_sessions() {
    let store = store();
    let alice = add_user(&store, "alice");
    let bob = add_user(&store, "bob");
    store
        .create_session(alice.id, "tok-a1", 10_000)
        .expect("session");
    store
        .create_session(alice.id, "tok-a2", 10_000)
        .expect("session");
    store
        .create_session(bob.id, "tok-b1", 10_000)
        .expect("session");

    store.delete_session("tok-a1").expect("delete session");
    assert!(store.session_user("tok-a1", 0).expect("lookup").is_none());
    assert_eq!(
        store.session_user("tok-a2", 0).expect("lookup"),
        Some(alice.clone())
    );
    assert!(matches!(
        store.delete_session("tok-a1"),
        Err(Error::NotFound)
    ));

    store
        .delete_user_sessions(alice.id)
        .expect("delete user sessions");
    assert!(store.session_user("tok-a2", 0).expect("lookup").is_none());
    assert_eq!(
        store.session_user("tok-b1", 0).expect("lookup"),
        Some(bob.clone())
    );
    store
        .create_session(alice.id, "tok-a3", 10_000)
        .expect("session");
    store
        .create_session(alice.id, "tok-a4", 10_000)
        .expect("session");
    store
        .delete_user_sessions_except(alice.id, "tok-a3")
        .expect("keep one");
    assert_eq!(
        store.session_user("tok-a3", 0).expect("lookup"),
        Some(alice.clone())
    );
    assert!(store.session_user("tok-a4", 0).expect("lookup").is_none());
    store
        .delete_user_sessions(alice.id)
        .expect("no sessions left is fine");
    assert!(matches!(
        store.delete_user_sessions(9999),
        Err(Error::NotFound)
    ));
}

#[test]
fn migration_is_idempotent() {
    let conn = Connection::open_in_memory().expect("in-memory db");
    migrate(&conn).expect("first migrate");
    migrate(&conn).expect("second migrate");

    let indexes: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'sessions_user'",
            [],
            |row| row.get(0),
        )
        .expect("index");
    assert_eq!(indexes, 1);

    conn.execute(
        "INSERT INTO users (username, password_hash, created_unix) VALUES ('admin', 'hash', 1)",
        [],
    )
    .expect("insert user");
    let id = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, created_unix, expires_unix) VALUES ('tok', ?1, 1, 2)",
        params![id],
    )
    .expect("insert session");
}
