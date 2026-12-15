//! Username/password admin auth end to end: login sets a session cookie, the
//! cookie authorises API calls, logout revokes it, and a bearer token still
//! works for scripts.

mod common;

use std::path::PathBuf;

use ferrous_core::{Config, Store, hash_password};
use serde_json::{Value, json};

fn temp_db(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("ferrous-auth-{tag}-{}.db", std::process::id()));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

fn session_cookie(response: &reqwest::Response) -> String {
    let header = response
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("ferrous_session="))
        .expect("session cookie");
    header.split(';').next().expect("cookie pair").to_string()
}

async fn wait_for_api(client: &reqwest::Client, base: &str) {
    for _ in 0..60 {
        if let Ok(response) = client.get(format!("{base}/api/auth/session")).send().await
            && response.status().is_success()
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("admin API never became ready");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_cookie_flow_and_bearer_token() {
    let db = temp_db("flow");
    {
        let store = Store::open(Some(&db)).expect("store");
        let hash = hash_password("initial-pass").expect("hash");
        store.create_user("admin", &hash).expect("user");
    }

    let api_addr = common::free_tcp_port();
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (_listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.api_listen = Some(api_addr);
        config.api_token = Some("script-token".to_string());
    })
    .await;

    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;

    // Unauthenticated: protected endpoints reject, session endpoint answers.
    assert_eq!(
        http.get(format!("{base}/api/status"))
            .send()
            .await
            .expect("status")
            .status(),
        401
    );
    let session: Value = http
        .get(format!("{base}/api/auth/session"))
        .send()
        .await
        .expect("session")
        .json()
        .await
        .expect("json");
    assert_eq!(session["authenticated"], false);
    assert_eq!(session["authRequired"], true);

    // Wrong password is a generic 401; right password sets an HttpOnly cookie.
    let bad = http
        .post(format!("{base}/api/auth/login"))
        .json(&json!({"username": "admin", "password": "wrong-pass"}))
        .send()
        .await
        .expect("bad login");
    assert_eq!(bad.status(), 401);

    let login = http
        .post(format!("{base}/api/auth/login"))
        .json(&json!({"username": "admin", "password": "initial-pass"}))
        .send()
        .await
        .expect("login");
    assert_eq!(login.status(), 200);
    let set_cookie = login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .expect("set-cookie")
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Path=/"));
    let cookie = session_cookie(&login);
    let body: Value = login.json().await.expect("login body");
    assert_eq!(body["user"]["username"], "admin");

    // A second browser session, to be revoked when the password changes.
    let second_login = http
        .post(format!("{base}/api/auth/login"))
        .json(&json!({"username": "admin", "password": "initial-pass"}))
        .send()
        .await
        .expect("second login");
    assert_eq!(second_login.status(), 200);
    let other_cookie = session_cookie(&second_login);

    // The cookie authorises the admin API.
    assert_eq!(
        http.get(format!("{base}/api/status"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .expect("status")
            .status(),
        200
    );
    let session: Value = http
        .get(format!("{base}/api/auth/session"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("session")
        .json()
        .await
        .expect("json");
    assert_eq!(session["authenticated"], true);
    assert_eq!(session["user"]["username"], "admin");

    // Changing the password then logging in with it works.
    let change = http
        .post(format!("{base}/api/auth/password"))
        .header(reqwest::header::COOKIE, &cookie)
        .json(&json!({"currentPassword": "initial-pass", "newPassword": "new-secret-pass"}))
        .send()
        .await
        .expect("change password");
    assert_eq!(change.status(), 200);
    // The caller's current session survives; the other session is revoked.
    assert_eq!(
        http.get(format!("{base}/api/status"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .expect("status after change")
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{base}/api/status"))
            .header(reqwest::header::COOKIE, &other_cookie)
            .send()
            .await
            .expect("other session after change")
            .status(),
        401
    );
    let old_login = http
        .post(format!("{base}/api/auth/login"))
        .json(&json!({"username": "admin", "password": "initial-pass"}))
        .send()
        .await
        .expect("old login");
    assert_eq!(old_login.status(), 401);
    let new_login = http
        .post(format!("{base}/api/auth/login"))
        .json(&json!({"username": "admin", "password": "new-secret-pass"}))
        .send()
        .await
        .expect("new login");
    assert_eq!(new_login.status(), 200);

    // Logout revokes the session cookie.
    assert_eq!(
        http.post(format!("{base}/api/auth/logout"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .expect("logout")
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{base}/api/status"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .expect("status")
            .status(),
        401
    );

    // Bearer tokens remain valid for scripts.
    assert_eq!(
        http.get(format!("{base}/api/status"))
            .bearer_auth("script-token")
            .send()
            .await
            .expect("bearer")
            .status(),
        200
    );

    let _ = std::fs::remove_file(&db);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_loopback_api_needs_a_token_or_user() {
    let db = temp_db("policy");
    let config = Config {
        listen: vec![common::free_port()],
        upstream: vec![ferrous_core::Upstream::Udp(
            "127.0.0.1:53".parse().expect("addr"),
        )],
        state_db: Some(db.clone()),
        api_listen: Some("0.0.0.0:0".parse().expect("addr")),
        ..Config::default()
    };

    let result = ferrous_core::serve(config, async {}).await;
    let policy_error = matches!(
        &result,
        Err(ferrous_core::Error::Config(message))
            if message.contains("user account") || message.contains("api_token")
    );
    assert!(policy_error, "unexpected: {result:?}");

    let _ = std::fs::remove_file(&db);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_mode_enforces_loopback_host_and_locks_once_a_user_exists() {
    let db = temp_db("stale");
    let api_addr = common::free_tcp_port();
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let (_listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.api_listen = Some(api_addr);
    })
    .await;

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;

    // Open mode is loopback-only: a rebinding Host is rejected before routing.
    let evil = http
        .get(format!("{base}/api/status"))
        .header(reqwest::header::HOST, "evil.example")
        .send()
        .await
        .expect("evil host status");
    assert_eq!(evil.status(), 403);
    let loopback = http
        .get(format!("{base}/api/status"))
        .header(reqwest::header::HOST, "localhost")
        .send()
        .await
        .expect("loopback host status");
    assert_eq!(loopback.status(), 200);

    let session: Value = http
        .get(format!("{base}/api/auth/session"))
        .send()
        .await
        .expect("session")
        .json()
        .await
        .expect("json");
    assert_eq!(session["authRequired"], false);

    // Creating the first user turns auth on without restarting the server.
    {
        let store = Store::open(Some(&db)).expect("store");
        let hash = hash_password("new-user-pass").expect("hash");
        store.create_user("admin", &hash).expect("user");
    }
    let status = http
        .get(format!("{base}/api/status"))
        .send()
        .await
        .expect("status after user");
    assert_eq!(status.status(), 401);
    let session: Value = http
        .get(format!("{base}/api/auth/session"))
        .send()
        .await
        .expect("session after user")
        .json()
        .await
        .expect("json");
    assert_eq!(session["authRequired"], true);

    let _ = std::fs::remove_file(&db);
}
