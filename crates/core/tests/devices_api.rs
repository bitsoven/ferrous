//! End-to-end device inventory API: lease discovery, overrides and persistence.

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "ferrous-devices-api-{tag}-{}-{nanos}.{ext}",
        std::process::id()
    ))
}

async fn json_of(response: reqwest::Response) -> Value {
    let status = response.status();
    let text = response.text().await.expect("body");
    assert!(status.is_success(), "unexpected HTTP {status}: {text}");
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("not json: {text}"))
}

async fn wait_for_api(http: &reqwest::Client, base: &str) {
    for _ in 0..60 {
        if let Ok(response) = http.get(format!("{base}/api/devices")).send().await
            && response.status().is_success()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("admin API never became ready");
}

async fn start_on(
    upstream: std::net::SocketAddr,
    db: &Path,
    leases: &Path,
    api_addr: std::net::SocketAddr,
) -> tokio::sync::oneshot::Sender<()> {
    let db = db.to_path_buf();
    let leases = leases.to_path_buf();
    let (_listen, shutdown) = common::start_server(upstream, move |config| {
        config.state_db = Some(db);
        config.api_listen = Some(api_addr);
        config.dhcp_lease_files = vec![leases];
    })
    .await;
    shutdown
}

async fn start(
    db: &Path,
    leases: &Path,
    api_addr: std::net::SocketAddr,
) -> tokio::sync::oneshot::Sender<()> {
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    start_on(upstream, db, leases, api_addr).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ptr_resolves_hostname_for_private_clients() {
    let db = temp_path("ptr-state", "db");
    let leases = temp_path("ptr-leases", "txt");
    std::fs::write(&leases, "0 * 192.168.1.50 * *\n").expect("write leases");
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let http = reqwest::Client::new();

    // Private reverse DNS is opt-in through the DNS settings, so first save
    // the mock upstream as the private reverse server, then restart.
    let api_addr = common::free_tcp_port();
    let base = format!("http://{api_addr}");
    let shutdown = start_on(upstream, &db, &leases, api_addr).await;
    wait_for_api(&http, &base).await;
    let mut dns = json_of(
        http.get(format!("{base}/api/dns"))
            .send()
            .await
            .expect("dns"),
    )
    .await;
    dns["privateReverseServers"] = json!([format!("udp://{upstream}")]);
    let saved = http
        .put(format!("{base}/api/dns"))
        .json(&dns)
        .send()
        .await
        .expect("put dns");
    assert!(
        saved.status().is_success(),
        "save private reverse: {}",
        saved.status()
    );
    drop(shutdown);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let api_addr = common::free_tcp_port();
    let base = format!("http://{api_addr}");
    let shutdown = start_on(upstream, &db, &leases, api_addr).await;
    wait_for_api(&http, &base).await;

    let mut found = None;
    for _ in 0..80 {
        let devices = json_of(
            http.get(format!("{base}/api/devices"))
                .send()
                .await
                .expect("list"),
        )
        .await;
        found = devices.as_array().and_then(|list| {
            list.iter()
                .find(|device| device["key"] == "ip:192.168.1.50")
                .and_then(|device| device["hostname"].as_str().map(str::to_string))
        });
        if found.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(found.as_deref(), Some("phone.lan"));

    drop(shutdown);
    let _ = std::fs::remove_file(&leases);
    for suffix in ["", "-wal", "-shm"] {
        let mut name = db.as_os_str().to_os_string();
        name.push(suffix);
        let _ = std::fs::remove_file(name);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_api_lists_patches_and_persists_overrides() {
    let db = temp_path("state", "db");
    let leases = temp_path("leases", "txt");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0);
    std::fs::write(
        &leases,
        format!(
            "{} 00:1b:63:84:45:e6 192.168.1.30 kids-iphone *\n",
            now + 3600
        ),
    )
    .expect("write leases");
    let api_addr = common::free_tcp_port();
    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");

    let shutdown = start(&db, &leases, api_addr).await;
    wait_for_api(&http, &base).await;

    let devices = json_of(
        http.get(format!("{base}/api/devices"))
            .send()
            .await
            .expect("list"),
    )
    .await;
    // Linux CI hosts also report real kernel neighbor entries, so locate the
    // lease-backed device by key instead of assuming its list position.
    let device = devices
        .as_array()
        .and_then(|list| {
            list.iter()
                .find(|device| device["key"] == "mac:00:1b:63:84:45:e6")
        })
        .expect("lease-backed device");
    assert_eq!(device["key"], "mac:00:1b:63:84:45:e6");
    assert_eq!(device["hostname"], "kids-iphone");
    assert_eq!(device["vendor"], "Apple, Inc.");
    assert_eq!(device["deviceType"], "phone");
    assert_eq!(device["typeSource"], "auto");
    assert_eq!(device["online"], true);
    assert_eq!(device["sources"], json!(["dhcp"]));

    let key = device["key"].as_str().expect("key");
    let patched = json_of(
        http.patch(format!("{base}/api/devices/{key}"))
            .json(&json!({ "label": "Kid iPhone", "deviceType": "tablet" }))
            .send()
            .await
            .expect("patch"),
    )
    .await;
    assert_eq!(patched["label"], "Kid iPhone");
    assert_eq!(patched["deviceType"], "tablet");
    assert_eq!(patched["typeSource"], "user");

    let bad_type = http
        .patch(format!("{base}/api/devices/{key}"))
        .json(&json!({ "deviceType": "toaster" }))
        .send()
        .await
        .expect("bad type");
    assert_eq!(bad_type.status(), 400);

    let unknown = http
        .patch(format!("{base}/api/devices/ip:203.0.113.9"))
        .json(&json!({ "label": "ghost" }))
        .send()
        .await
        .expect("unknown");
    assert_eq!(unknown.status(), 404);

    drop(shutdown);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Overrides survive a restart; the discovery snapshot is rebuilt from lease.
    let api_addr = common::free_tcp_port();
    let base = format!("http://{api_addr}");
    let shutdown = start(&db, &leases, api_addr).await;
    wait_for_api(&http, &base).await;
    let devices = json_of(
        http.get(format!("{base}/api/devices"))
            .send()
            .await
            .expect("list"),
    )
    .await;
    let restored = devices
        .as_array()
        .and_then(|list| {
            list.iter()
                .find(|device| device["key"] == "mac:00:1b:63:84:45:e6")
        })
        .expect("lease-backed device after restart");
    assert_eq!(restored["label"], "Kid iPhone");
    assert_eq!(restored["deviceType"], "tablet");
    assert_eq!(restored["typeSource"], "user");

    let cleared = json_of(
        http.patch(format!("{base}/api/devices/{key}"))
            .json(&json!({ "label": "  ", "deviceType": "" }))
            .send()
            .await
            .expect("clear"),
    )
    .await;
    assert_eq!(cleared["label"], Value::Null);
    assert_eq!(cleared["typeSource"], "auto");

    drop(shutdown);
    let _ = std::fs::remove_file(&leases);
    for suffix in ["", "-wal", "-shm"] {
        let mut name = db.as_os_str().to_os_string();
        name.push(suffix);
        let _ = std::fs::remove_file(name);
    }
}
