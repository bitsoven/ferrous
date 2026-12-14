//! Phase 1 end to end: blocked domains are answered locally, everything else is
//! forwarded, and allowlist patterns override block rules.

mod common;

use std::net::{Ipv4Addr, Ipv6Addr};

use ferrous_core::config::ListSource;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, RecordType};
use tokio::net::UdpSocket;

fn temp_list(tag: &str, content: &str) -> String {
    let path = std::env::temp_dir().join(format!("ferrous-test-{tag}-{}.txt", std::process::id()));
    std::fs::write(&path, content).expect("write temp list");
    path.to_string_lossy().into_owned()
}

fn list_source(path: String) -> ListSource {
    ListSource {
        url: path,
        interval_hours: 1,
        format: "auto".to_string(),
        category: "ads".to_string(),
        action: "block".to_string(),
    }
}

async fn query(
    client: &UdpSocket,
    listen: std::net::SocketAddr,
    id: u16,
    name: &str,
    qtype: RecordType,
) -> Message {
    let payload = common::query_bytes(id, name, qtype);
    common::ask(client, &payload, listen, id).await
}

fn single_rdata(message: &Message) -> &RData {
    assert_eq!(message.answers.len(), 1, "expected exactly one answer");
    &message.answers[0].data
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_domains_are_answered_locally_and_others_forwarded() {
    let list = temp_list("plain", "ads.example.com\n");
    let upstream = common::spawn_sink_upstream();
    let (listen, _shutdown) =
        common::start_server(upstream, |config| config.lists.push(list_source(list))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    // A -> 0.0.0.0, authoritative NOERROR, like Pi-hole's NULL mode.
    let blocked = query(&client, listen, 1, "ads.example.com.", RecordType::A).await;
    assert_eq!(blocked.metadata.response_code, ResponseCode::NoError);
    assert!(blocked.metadata.authoritative);
    assert_eq!(*single_rdata(&blocked), RData::A(A(Ipv4Addr::UNSPECIFIED)));

    // Subdomains inherit the block.
    let sub = query(&client, listen, 2, "x.y.ads.example.com.", RecordType::A).await;
    assert_eq!(*single_rdata(&sub), RData::A(A(Ipv4Addr::UNSPECIFIED)));

    // AAAA -> ::, other types -> empty NOERROR.
    let v6 = query(&client, listen, 3, "ads.example.com.", RecordType::AAAA).await;
    assert_eq!(*single_rdata(&v6), RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)));
    let txt = query(&client, listen, 4, "ads.example.com.", RecordType::TXT).await;
    assert_eq!(txt.metadata.response_code, ResponseCode::NoError);
    assert!(txt.answers.is_empty());

    // A clean domain goes to the upstream and comes back with its answer.
    let clean = query(&client, listen, 5, "clean.example.com.", RecordType::A).await;
    assert!(!clean.metadata.authoritative);
    assert_eq!(*single_rdata(&clean), RData::A(A(common::UPSTREAM_A)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowlist_exact_and_wildcard_override_blocks() {
    let list = temp_list("allow", "ads.example.com\ntrusted.example\nwild.example\n");
    let upstream = common::spawn_sink_upstream();
    let (listen, _shutdown) = common::start_server(upstream, |config| {
        config.lists.push(list_source(list));
        config.allowlist = vec![
            "ads.example.com".to_string(),
            "*.wild.example".to_string(),
            "not a pattern".to_string(),
        ];
    })
    .await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    // Exact allow overrides the block for the domain and its subdomains.
    let allowed = query(&client, listen, 1, "ads.example.com.", RecordType::A).await;
    assert_eq!(*single_rdata(&allowed), RData::A(A(common::UPSTREAM_A)));
    let allowed_sub = query(&client, listen, 2, "a.ads.example.com.", RecordType::A).await;
    assert_eq!(*single_rdata(&allowed_sub), RData::A(A(common::UPSTREAM_A)));

    // Wildcard allows subdomains only; the apex still blocks.
    let wild_sub = query(&client, listen, 3, "a.wild.example.", RecordType::A).await;
    assert_eq!(*single_rdata(&wild_sub), RData::A(A(common::UPSTREAM_A)));
    let wild_apex = query(&client, listen, 4, "wild.example.", RecordType::A).await;
    assert_eq!(
        *single_rdata(&wild_apex),
        RData::A(A(Ipv4Addr::UNSPECIFIED))
    );

    // Unlisted allowed pattern was ignored, not fatal; other blocks still hold.
    let blocked = query(&client, listen, 5, "ads.trusted.example.", RecordType::A).await;
    assert_eq!(*single_rdata(&blocked), RData::A(A(Ipv4Addr::UNSPECIFIED)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abp_lists_block_and_allow_end_to_end() {
    let list = temp_list(
        "abp",
        "! comment\n||tracker.example^\n@@||safe.tracker.example^\n||ad*.wild.example^\n",
    );
    let upstream = common::spawn_sink_upstream();
    let (listen, _shutdown) =
        common::start_server(upstream, |config| config.lists.push(list_source(list))).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");

    let blocked = query(&client, listen, 1, "tracker.example.", RecordType::A).await;
    assert_eq!(*single_rdata(&blocked), RData::A(A(Ipv4Addr::UNSPECIFIED)));

    // @@ exception in the list allows the domain and its subdomains.
    let allowed = query(&client, listen, 2, "x.safe.tracker.example.", RecordType::A).await;
    assert_eq!(*single_rdata(&allowed), RData::A(A(common::UPSTREAM_A)));
    let still_blocked = query(&client, listen, 3, "deep.tracker.example.", RecordType::A).await;
    assert_eq!(
        *single_rdata(&still_blocked),
        RData::A(A(Ipv4Addr::UNSPECIFIED))
    );

    // `*` wildcard rule.
    let wildcard = query(&client, listen, 4, "ad1.wild.example.", RecordType::A).await;
    assert_eq!(*single_rdata(&wildcard), RData::A(A(Ipv4Addr::UNSPECIFIED)));
    let not_matching = query(&client, listen, 5, "bad.wild.example.", RecordType::A).await;
    assert_eq!(
        *single_rdata(&not_matching),
        RData::A(A(common::UPSTREAM_A))
    );
}
