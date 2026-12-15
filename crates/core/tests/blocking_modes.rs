//! End to end: configurable blocking modes applied live through the API.

mod common;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use ferrous_core::config::ListSource;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, RecordType};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

fn temp_path(tag: &str, ext: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ferrous-blocking-{tag}-{}.{ext}",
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

async fn wait_for_api(client: &reqwest::Client, base: &str) {
    for _ in 0..60 {
        if let Ok(response) = client.get(format!("{base}/api/status")).send().await
            && response.status().is_success()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("admin API never became ready");
}

async fn query(
    client: &UdpSocket,
    listen: SocketAddr,
    id: u16,
    name: &str,
    qtype: RecordType,
) -> Message {
    let payload = common::query_bytes(id, name, qtype);
    common::ask(client, &payload, listen, id).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocking_modes_answer_dns_live() {
    let db = temp_path("state", "db");
    let api_addr = common::free_tcp_port();
    let list = temp_path("list", "txt");
    std::fs::write(&list, "ads.example\n").expect("write list");
    let upstream = common::spawn_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.state_db = Some(db.clone());
        config.api_listen = Some(api_addr);
        config.lists = vec![ListSource {
            url: list.to_string_lossy().into_owned(),
            interval_hours: 24,
            format: "plain".to_string(),
            category: "ads".to_string(),
            action: "block".to_string(),
        }];
    })
    .await;

    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    wait_for_api(&http, &base).await;
    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("dns client");

    // Default: GET reports defaults and A/AAAA get NULL addresses.
    let current = json_of(
        http.get(format!("{base}/api/blocking"))
            .send()
            .await
            .expect("get"),
    )
    .await;
    assert_eq!(
        current,
        json!({ "mode": "default", "ipv4": null, "ipv6": null })
    );
    let blocked = query(&dns, listen, 1, "ads.example.", RecordType::A).await;
    assert_eq!(
        blocked.answers.first().map(|r| &r.data),
        Some(&RData::A(A(Ipv4Addr::UNSPECIFIED)))
    );

    // NXDOMAIN: no answers for any type.
    let updated = json_of(
        http.put(format!("{base}/api/blocking"))
            .json(&json!({ "mode": "nxdomain" }))
            .send()
            .await
            .expect("put nxdomain"),
    )
    .await;
    assert_eq!(updated["mode"], "nxdomain");
    for (id, qtype) in [
        (2, RecordType::A),
        (3, RecordType::AAAA),
        (4, RecordType::TXT),
    ] {
        let reply = query(&dns, listen, id, "ads.example.", qtype).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        assert!(reply.answers.is_empty());
    }

    // REFUSED: no answers.
    json_of(
        http.put(format!("{base}/api/blocking"))
            .json(&json!({ "mode": "refused" }))
            .send()
            .await
            .expect("put refused"),
    )
    .await;
    let refused = query(&dns, listen, 5, "ads.example.", RecordType::A).await;
    assert_eq!(refused.metadata.response_code, ResponseCode::Refused);
    assert!(refused.answers.is_empty());

    // Custom: A/AAAA use the configured addresses, other types are empty NOERROR.
    json_of(
        http.put(format!("{base}/api/blocking"))
            .json(&json!({
                "mode": "custom",
                "ipv4": "192.0.2.55",
                "ipv6": "2001:db8::55"
            }))
            .send()
            .await
            .expect("put custom"),
    )
    .await;
    let custom_a = query(&dns, listen, 6, "ads.example.", RecordType::A).await;
    assert_eq!(custom_a.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        custom_a.answers.first().map(|r| &r.data),
        Some(&RData::A(A(Ipv4Addr::new(192, 0, 2, 55))))
    );
    let custom_aaaa = query(&dns, listen, 7, "ads.example.", RecordType::AAAA).await;
    assert_eq!(
        custom_aaaa.answers.first().map(|r| &r.data),
        Some(&RData::AAAA(AAAA(
            "2001:db8::55".parse::<Ipv6Addr>().expect("v6")
        )))
    );
    let custom_txt = query(&dns, listen, 8, "ads.example.", RecordType::TXT).await;
    assert_eq!(custom_txt.metadata.response_code, ResponseCode::NoError);
    assert!(custom_txt.answers.is_empty());

    // Clean domains still forward in custom mode.
    let clean = query(&dns, listen, 9, "clean.example.", RecordType::A).await;
    assert_eq!(
        clean.answers.first().map(|r| &r.data),
        Some(&RData::A(A(common::UPSTREAM_A)))
    );

    // Invalid updates are rejected with 400 and leave the active mode intact.
    for body in [
        json!({ "mode": "drop" }),
        json!({ "mode": "custom", "ipv4": "192.0.2.55" }),
        json!({ "mode": "custom", "ipv4": "nope", "ipv6": "2001:db8::55" }),
    ] {
        let status = http
            .put(format!("{base}/api/blocking"))
            .json(&body)
            .send()
            .await
            .expect("bad update")
            .status();
        assert_eq!(status, 400, "{body}");
    }
    let still_custom = query(&dns, listen, 10, "ads.example.", RecordType::A).await;
    assert_eq!(
        still_custom.answers.first().map(|r| &r.data),
        Some(&RData::A(A(Ipv4Addr::new(192, 0, 2, 55))))
    );

    let read = json_of(
        http.get(format!("{base}/api/blocking"))
            .send()
            .await
            .expect("read"),
    )
    .await;
    assert_eq!(
        read,
        json!({ "mode": "custom", "ipv4": "192.0.2.55", "ipv6": "2001:db8::55" })
    );
}
