//! End-to-end configuration backup/restore: export content, secret exclusion,
//! atomic restore with live runtime resync, and rejected inputs.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferrous_core::Store;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

const API_TOKEN: &str = "api-token-secret-xyz";
const WEBHOOK: &str = "https://hooks.example/ferrous-secret-webhook";
const ADMIN_PASSWORD: &str = "admin-password-secret";
const SESSION_HASH: &str = "session-token-hash-secret";
const WG_PUBLIC: &str = "wg-public-key-secret";
const WG_PRIVATE: &str = "wg-private-key-secret";

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ferrous-backup-api-{tag}-{}.{ext}",
        std::process::id()
    ));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

async fn json_of(response: reqwest::Response) -> Value {
    let status = response.status();
    let text = response.text().await.expect("body");
    assert!(status.is_success(), "unexpected HTTP {status}: {text}");
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("not json: {text}"))
}

async fn wait_for_api(http: &reqwest::Client, base: &str) {
    for _ in 0..80 {
        if let Ok(response) = http.get(format!("{base}/api/status")).send().await
            && response.status().is_success()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("admin API never became ready");
}

async fn answer_ip(
    client: &UdpSocket,
    listen: SocketAddr,
    id: u16,
    name: &str,
) -> (Message, Option<Ipv4Addr>) {
    let payload = common::query_bytes(id, name, RecordType::A);
    let message = common::ask(client, &payload, listen, id).await;
    let ip = match message.answers.first().map(|record| &record.data) {
        Some(RData::A(A(ip))) => Some(*ip),
        _ => None,
    };
    (message, ip)
}

fn add_secrets(db: &Path) -> (Store, String) {
    let store = Store::open(Some(db)).expect("direct store");
    let hash = ferrous_core::hash_password(ADMIN_PASSWORD).expect("hash");
    let user = store.create_user("admin", &hash).expect("user");
    store
        .create_session(user.id, SESSION_HASH, 9_999_999_999)
        .expect("session");
    store
        .insert_wireguard_peer("phone", "10.64.0.2".parse().expect("ip"), WG_PUBLIC, None)
        .expect("peer");
    store
        .set_setting("wireguard_private_key", WG_PRIVATE)
        .expect("wg key");
    (store, hash)
}

async fn populate(http: &reqwest::Client, base: &str, list_path: &str) {
    let lists = json_of(
        http.get(format!("{base}/api/lists"))
            .send()
            .await
            .expect("lists"),
    )
    .await;
    let list = lists
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["url"] == list_path))
        .unwrap_or_else(|| panic!("seeded list {list_path} missing: {lists}"));
    let list_id = list["id"].as_i64().expect("list id");

    let client = json_of(
        http.post(format!("{base}/api/clients"))
            .json(&json!({ "name": "Kid tablet", "ip": "192.168.1.20", "listIds": [list_id] }))
            .send()
            .await
            .expect("add client"),
    )
    .await;
    let client_id = client["id"].as_i64().expect("client id");
    json_of(
        http.post(format!("{base}/api/clients/{client_id}/quotas"))
            .json(&json!({ "category": "gaming", "minutes": 60, "daysMask": 31 }))
            .send()
            .await
            .expect("quota"),
    )
    .await;
    json_of(
        http.put(format!("{base}/api/clients/{client_id}/services"))
            .json(&json!({ "override": true, "serviceIds": ["youtube"] }))
            .send()
            .await
            .expect("client services"),
    )
    .await;

    json_of(
        http.put(format!("{base}/api/services"))
            .json(&json!({
                "enabled": [
                    { "id": "youtube", "schedule": null },
                    { "id": "discord", "schedule": { "daysMask": 31, "startMinute": 60, "endMinute": 120 } }
                ]
            }))
            .send()
            .await
            .expect("services"),
    )
    .await;

    for (text, enabled) in [("||ads.example^", true), ("@@||ok.example^", true)] {
        json_of(
            http.post(format!("{base}/api/rules"))
                .json(&json!({ "text": text, "enabled": enabled }))
                .send()
                .await
                .expect("rule"),
        )
        .await;
    }
    json_of(
        http.post(format!("{base}/api/rewrites"))
            .json(&json!({ "domain": "nas.home.lan", "answer": "192.168.1.10" }))
            .send()
            .await
            .expect("rewrite"),
    )
    .await;
    json_of(
        http.put(format!("{base}/api/safety"))
            .json(&json!({ "safeSearchEnabled": true }))
            .send()
            .await
            .expect("safety"),
    )
    .await;
    json_of(
        http.put(format!("{base}/api/blocking"))
            .json(&json!({ "mode": "nxdomain", "ipv4": null, "ipv6": null }))
            .send()
            .await
            .expect("blocking"),
    )
    .await;

    let mut dns = json_of(
        http.get(format!("{base}/api/dns"))
            .send()
            .await
            .expect("dns"),
    )
    .await;
    dns["cache"]["capacity"] = json!(64);
    dns["cache"]["minTtl"] = json!(30);
    dns["cache"]["maxTtl"] = json!(300);
    dns["disallowedDomains"] = json!(["Blocked.Example."]);
    json_of(
        http.put(format!("{base}/api/dns"))
            .json(&dns)
            .send()
            .await
            .expect("put dns"),
    )
    .await;

    json_of(
        http.put(format!("{base}/api/dhcp"))
            .json(&json!({
                "enabled": false,
                "listen": "0.0.0.0:6767",
                "rangeStart": "192.168.1.100",
                "rangeEnd": "192.168.1.200",
                "subnetMask": "255.255.255.0",
                "gateway": "192.168.1.1",
                "leaseTimeSecs": 3600,
                "dnsServers": ["192.168.1.2"]
            }))
            .send()
            .await
            .expect("put dhcp"),
    )
    .await;
    json_of(
        http.post(format!("{base}/api/dhcp/static-leases"))
            .json(&json!({
                "mac": "aa:bb:cc:dd:ee:01",
                "ip": "192.168.1.50",
                "hostname": "printer"
            }))
            .send()
            .await
            .expect("static lease"),
    )
    .await;

    json_of(
        http.put(format!("{base}/api/querylog/settings"))
            .json(&json!({ "retentionDays": 30, "anonymizeClients": true }))
            .send()
            .await
            .expect("query log"),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_export_restore_and_live_sync() {
    let db = temp_path("state", "db");
    let qlog = temp_path("queries", "db");
    let list_file = temp_path("list", "txt");
    std::fs::write(&list_file, "ads.example\n").expect("write list");
    let list_path = list_file.to_string_lossy().into_owned();
    let api_addr = common::free_tcp_port();
    let (upstream, _hits) = common::spawn_counting_sink_upstream();
    let db_for_server = db.clone();
    let qlog_for_server = qlog.clone();
    let seeded_list_path = list_path.clone();
    let (listen, shutdown) = common::start_server(upstream, move |config| {
        config.state_db = Some(db_for_server);
        config.query_log = Some(qlog_for_server);
        config.api_listen = Some(api_addr);
        config.api_token = Some(API_TOKEN.into());
        config.alert_webhook = Some(WEBHOOK.into());
        config.alert_categories = vec!["adult".into(), "gambling".into()];
        config.default_lists = false;
        config.lists = vec![ferrous_core::config::ListSource {
            url: seeded_list_path,
            interval_hours: 12,
            format: "hosts".into(),
            category: "ads".into(),
            action: "block".into(),
        }];
    })
    .await;

    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {API_TOKEN}").parse().expect("header"),
    );
    let http = reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("client");
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;

    populate(&http, &base, &list_path).await;
    let (direct, admin_hash) = add_secrets(&db);

    // Export: versioned, complete and free of secrets.
    let response = http
        .get(format!("{base}/api/backup"))
        .send()
        .await
        .expect("backup");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let raw_backup = response.text().await.expect("backup text");
    for secret in [
        API_TOKEN,
        WEBHOOK,
        ADMIN_PASSWORD,
        &admin_hash,
        SESSION_HASH,
        WG_PUBLIC,
        WG_PRIVATE,
    ] {
        assert!(
            !raw_backup.contains(secret),
            "backup leaked secret `{secret}`"
        );
    }
    for forbidden in ["password", "webhook", "paused", "blockedRules", "lastError"] {
        assert!(
            !raw_backup.contains(forbidden),
            "backup contains `{forbidden}`"
        );
    }
    let doc: Value = serde_json::from_str(&raw_backup).expect("backup json");
    assert_eq!(doc["format"], "ferrous-backup");
    assert_eq!(doc["version"], 1);
    assert!(doc["createdUnix"].is_i64());
    let data = &doc["data"];
    assert_eq!(data["lists"].as_array().map(Vec::len), Some(1));
    assert_eq!(data["lists"][0]["url"], list_path.as_str());
    assert_eq!(data["lists"][0]["intervalHours"], 12);
    assert_eq!(data["clients"].as_array().map(Vec::len), Some(1));
    assert_eq!(data["clients"][0]["ip"], "192.168.1.20");
    assert_eq!(data["clients"][0]["quotas"][0]["minutes"], 60);
    assert_eq!(data["clients"][0]["servicesOverride"], true);
    assert_eq!(data["clients"][0]["serviceIds"], json!(["youtube"]));
    assert_eq!(
        data["guardian"],
        json!({ "alertCategories": ["adult", "gambling"] })
    );
    assert_eq!(data["services"].as_array().map(Vec::len), Some(2));
    assert_eq!(data["rules"].as_array().map(Vec::len), Some(2));
    assert_eq!(data["rewrites"][0]["domain"], "nas.home.lan");
    assert_eq!(data["blocking"]["mode"], "nxdomain");
    assert_eq!(data["safety"]["safeSearchEnabled"], true);
    assert_eq!(data["dns"]["cache"]["capacity"], 64);
    assert_eq!(data["dns"]["disallowedDomains"], json!(["blocked.example"]));
    assert_eq!(data["dhcp"]["settings"]["listen"], "0.0.0.0:6767");
    assert_eq!(data["dhcp"]["settings"]["leaseTimeSecs"], 3600);
    assert_eq!(data["dhcp"]["staticLeases"][0]["mac"], "aa:bb:cc:dd:ee:01");
    assert!(data["dhcp"].get("leases").is_none());
    assert_eq!(
        data["queryLog"],
        json!({ "retentionDays": 30, "anonymizeClients": true })
    );

    // Mutate managed configuration away from the backup.
    json_of(
        http.post(format!("{base}/api/rules"))
            .json(&json!({ "text": "||mutated.example^" }))
            .send()
            .await
            .expect("rule"),
    )
    .await;
    json_of(
        http.put(format!("{base}/api/safety"))
            .json(&json!({ "safeSearchEnabled": false }))
            .send()
            .await
            .expect("safety"),
    )
    .await;
    json_of(
        http.post(format!("{base}/api/clients"))
            .json(&json!({ "name": "Extra", "ip": "192.168.1.77", "listIds": [] }))
            .send()
            .await
            .expect("client"),
    )
    .await;

    // Restore the saved document.
    let summary = json_of(
        http.post(format!("{base}/api/backup/restore"))
            .json(&doc)
            .send()
            .await
            .expect("restore"),
    )
    .await;
    assert_eq!(summary["restartRequired"], false);
    assert_eq!(
        summary["restored"],
        json!({
            "lists": 1,
            "clients": 1,
            "quotas": 1,
            "listAssignments": 1,
            "services": 2,
            "rules": 2,
            "rewrites": 1,
            "staticLeases": 1,
            "devices": 0,
            "alertCategories": 2,
        })
    );

    // Every API read reflects the restored configuration immediately.
    let rules = json_of(
        http.get(format!("{base}/api/rules"))
            .send()
            .await
            .expect("rules"),
    )
    .await;
    let rule_texts: Vec<&str> = rules
        .as_array()
        .expect("rules")
        .iter()
        .map(|rule| rule["text"].as_str().expect("text"))
        .collect();
    assert_eq!(rule_texts, ["||ads.example^", "@@||ok.example^"]);
    let rewrites = json_of(
        http.get(format!("{base}/api/rewrites"))
            .send()
            .await
            .expect("rewrites"),
    )
    .await;
    assert_eq!(rewrites.as_array().map(Vec::len), Some(1));
    assert_eq!(rewrites[0]["domain"], "nas.home.lan");
    let safety = json_of(
        http.get(format!("{base}/api/safety"))
            .send()
            .await
            .expect("safety"),
    )
    .await;
    assert_eq!(safety["safeSearchEnabled"], true);
    let blocking = json_of(
        http.get(format!("{base}/api/blocking"))
            .send()
            .await
            .expect("blocking"),
    )
    .await;
    assert_eq!(blocking["mode"], "nxdomain");
    let dns = json_of(
        http.get(format!("{base}/api/dns"))
            .send()
            .await
            .expect("dns"),
    )
    .await;
    assert_eq!(dns["cache"]["capacity"], 64);
    assert_eq!(dns["cache"]["minTtl"], 30);
    assert_eq!(dns["cache"]["maxTtl"], 300);
    assert_eq!(dns["disallowedDomains"], json!(["blocked.example"]));
    let dhcp = json_of(
        http.get(format!("{base}/api/dhcp"))
            .send()
            .await
            .expect("dhcp"),
    )
    .await;
    assert_eq!(dhcp["listen"], "0.0.0.0:6767");
    assert_eq!(dhcp["leaseTimeSecs"], 3600);
    assert_eq!(dhcp["enabled"], false);
    let statics = json_of(
        http.get(format!("{base}/api/dhcp/static-leases"))
            .send()
            .await
            .expect("statics"),
    )
    .await;
    assert_eq!(statics.as_array().map(Vec::len), Some(1));
    assert_eq!(statics[0]["hostname"], "printer");
    let qlog_settings = json_of(
        http.get(format!("{base}/api/querylog/settings"))
            .send()
            .await
            .expect("qlog"),
    )
    .await;
    assert_eq!(
        qlog_settings,
        json!({ "retentionDays": 30, "anonymizeClients": true })
    );
    let clients = json_of(
        http.get(format!("{base}/api/clients"))
            .send()
            .await
            .expect("clients"),
    )
    .await;
    assert_eq!(clients.as_array().map(Vec::len), Some(1));
    assert_eq!(clients[0]["name"], "Kid tablet");
    assert_eq!(clients[0]["paused"], false);
    assert_eq!(clients[0]["servicesOverride"], true);
    assert_eq!(clients[0]["serviceIds"], json!(["youtube"]));
    assert_eq!(clients[0]["quotas"][0]["category"], "gaming");
    let lists = json_of(
        http.get(format!("{base}/api/lists"))
            .send()
            .await
            .expect("lists"),
    )
    .await;
    let new_list_id = lists[0]["id"].as_i64().expect("new list id");
    assert_eq!(clients[0]["listIds"], json!([new_list_id]));
    let services = json_of(
        http.get(format!("{base}/api/services"))
            .send()
            .await
            .expect("services"),
    )
    .await;
    let youtube = services
        .as_array()
        .and_then(|all| all.iter().find(|s| s["id"] == "youtube"))
        .expect("youtube");
    let discord = services
        .as_array()
        .and_then(|all| all.iter().find(|s| s["id"] == "discord"))
        .expect("discord");
    assert_eq!(youtube["enabled"], true);
    assert_eq!(discord["schedule"]["startMinute"], 60);
    let guardian = json_of(
        http.get(format!("{base}/api/guardian"))
            .send()
            .await
            .expect("guardian"),
    )
    .await;
    assert_eq!(guardian["alertCategories"], json!(["adult", "gambling"]));
    assert_eq!(guardian["alertWebhookConfigured"], true);

    // Live DNS runtime was resynchronized: rewrite answers and rules/blocking apply.
    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("udp");
    let (reply, ip) = answer_ip(&udp, listen, 1, "nas.home.lan.").await;
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(ip, Some(Ipv4Addr::new(192, 168, 1, 10)));
    let (reply, _) = answer_ip(&udp, listen, 2, "ads.example.").await;
    assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);

    // Secrets and accounts on the target database are untouched.
    let users = direct.users().expect("users");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].username, "admin");
    let (_, stored_hash) = direct.user_by_name("admin").expect("user").expect("row");
    assert_eq!(stored_hash, admin_hash);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64);
    assert!(
        direct
            .session_user(SESSION_HASH, now)
            .expect("session")
            .is_some()
    );
    let peers = direct.wireguard_peers().expect("peers");
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].public_key, WG_PUBLIC);
    assert_eq!(
        direct.setting("wireguard_private_key").expect("setting"),
        Some(WG_PRIVATE.to_string())
    );
    // The API token still authenticates requests.
    let (status, _) = {
        let response = http
            .get(format!("{base}/api/backup"))
            .send()
            .await
            .expect("backup");
        (response.status(), ())
    };
    assert_eq!(status, reqwest::StatusCode::OK);

    // Rejected restores return 400 and leave configuration and secrets unchanged.
    let before = json_of(
        http.get(format!("{base}/api/backup"))
            .send()
            .await
            .expect("b"),
    )
    .await;
    let mut bad_docs = Vec::new();
    let mut missing_format = doc.clone();
    missing_format
        .as_object_mut()
        .expect("doc")
        .remove("format");
    bad_docs.push(("missing format", missing_format));
    let mut bad_version = doc.clone();
    bad_version["version"] = json!(2);
    bad_docs.push(("unsupported version", bad_version));
    let mut unknown_service = doc.clone();
    unknown_service["data"]["services"] = json!([{ "id": "nope", "schedule": null }]);
    bad_docs.push(("unknown service", unknown_service));
    let mut dup_client = doc.clone();
    let mut extra = dup_client["data"]["clients"][0].clone();
    extra["name"] = json!("Clone");
    dup_client["data"]["clients"]
        .as_array_mut()
        .expect("clients")
        .push(extra);
    bad_docs.push(("duplicate client", dup_client));
    let mut bad_rule = doc.clone();
    bad_rule["data"]["rules"] = json!([{ "text": "bad rule text", "enabled": true }]);
    bad_docs.push(("bad rule", bad_rule));

    for (label, bad) in bad_docs {
        let response = http
            .post(format!("{base}/api/backup/restore"))
            .json(&bad)
            .send()
            .await
            .expect("restore bad");
        assert_eq!(
            response.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{label}"
        );
        let body: Value = response.json().await.expect("error json");
        assert!(
            body["error"].as_str().is_some_and(|e| !e.is_empty()),
            "{label}"
        );
    }
    let malformed = http
        .post(format!("{base}/api/backup/restore"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("{not json")
        .send()
        .await
        .expect("malformed");
    assert_eq!(malformed.status(), reqwest::StatusCode::BAD_REQUEST);

    let mut after = json_of(
        http.get(format!("{base}/api/backup"))
            .send()
            .await
            .expect("a"),
    )
    .await;
    let mut before_cmp = before;
    before_cmp["createdUnix"] = json!(0);
    after["createdUnix"] = json!(0);
    let new_list = after["data"]["lists"][0]["id"].clone();
    before_cmp["data"]["lists"][0]["id"] = new_list.clone();
    before_cmp["data"]["clients"][0]["listIds"] = json!([new_list]);
    assert_eq!(after, before_cmp);
    assert_eq!(direct.users().expect("users").len(), 1);
    assert_eq!(
        direct.setting("wireguard_private_key").expect("setting"),
        Some(WG_PRIVATE.to_string())
    );

    let _ = shutdown.send(());
}
