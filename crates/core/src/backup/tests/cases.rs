use super::*;

#[test]
fn export_contains_configuration_and_no_secrets() {
    let store = populated_store();
    let doc = source_doc();
    assert_eq!(doc.format, "ferrous-backup");
    assert_eq!(doc.version, 1);
    assert_eq!(doc.data.lists.len(), 2);
    assert_eq!(doc.data.clients.len(), 2);
    assert_eq!(doc.data.guardian.alert_categories, ["adult", "gambling"]);
    assert_eq!(doc.data.services.len(), 2);
    assert_eq!(doc.data.rules.len(), 2);
    assert_eq!(doc.data.rewrites.len(), 2);
    assert!(doc.data.safety.safe_search_enabled);
    assert_eq!(doc.data.blocking.mode, "custom");
    assert_eq!(doc.data.dhcp.static_leases.len(), 1);
    assert_eq!(doc.data.query_log.retention_days, 30);
    assert_eq!(doc.data.devices.len(), 2);

    let text = serde_json::to_string(&doc).expect("json");
    let user = store.user_by_name("admin").expect("user").expect("admin");
    for secret in [
        user.1.as_str(),
        ADMIN_PASSWORD,
        "session-hash-secret",
        "wg-public-key-secret",
        crate::wg::encode_key([7u8; 32]).as_str(),
        WEBHOOK_SECRET,
    ] {
        assert!(!text.contains(secret), "backup leaked secret `{secret}`");
    }
    for forbidden in [
        "password",
        "passwordHash",
        "token",
        "tokenHash",
        "webhook",
        "paused",
        "blockedRules",
        "lastError",
        "updatedUnix",
        "privateKey",
        "private_key",
        "\"leases\"",
    ] {
        assert!(
            !text.contains(forbidden),
            "backup contains forbidden key/word `{forbidden}`: {text}"
        );
    }
    let value = serde_json::to_value(&doc).expect("value");
    let clients = value["data"]["clients"].as_array().expect("clients");
    assert!(clients.iter().all(|client| client.get("paused").is_none()));
    assert_eq!(
        value["data"]["dhcp"]["settings"]["dnsServers"],
        json!(["192.168.1.2", "1.1.1.1"])
    );
}

#[test]
fn restore_replaces_configuration_and_preserves_target_secrets() {
    let doc = source_doc();
    let target = Store::open(None).expect("target");
    let (target_hash, target_session, target_public) = add_target_secrets(&target);
    target
        .insert_list("https://old.example/list.txt", "hosts", 24, "ads", "block")
        .expect("list");
    let old_client = target
        .insert_client("Old", "192.168.1.99".parse().expect("ip"), &[])
        .expect("client");
    target
        .insert_quota(old_client.id, "gaming", 10, 31)
        .expect("quota");
    target
        .create_time_request(old_client.id, "gaming", 30, 1_700_000_000)
        .expect("request");
    target.insert_rule("||old.example^", true).expect("rule");
    target.set_safe_search_enabled(false).expect("safety");
    let source_store = populated_store();
    let source_hash = source_store
        .user_by_name("admin")
        .expect("user")
        .expect("row")
        .1;

    let summary = restore(&target, doc.clone()).expect("restore");
    assert_eq!(
        summary.restored,
        RestoreCounts {
            lists: 2,
            clients: 2,
            quotas: 2,
            list_assignments: 2,
            services: 2,
            rules: 2,
            rewrites: 2,
            static_leases: 1,
            devices: 2,
            alert_categories: 2,
        }
    );
    assert!(!summary.restart_required);

    // Target secrets are untouched and source secrets were not imported.
    let users = target.users().expect("users");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].username, "target-admin");
    let (_, stored_hash) = target
        .user_by_name("target-admin")
        .expect("user")
        .expect("row");
    assert_eq!(stored_hash, target_hash);
    assert_ne!(stored_hash, source_hash);
    assert!(
        target
            .session_user(&target_session, 1_800_000_000)
            .expect("session")
            .is_some()
    );
    let peers = target.wireguard_peers().expect("peers");
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].public_key, target_public);
    assert_eq!(
        wg_settings::load(&target).expect("wg").private_key,
        Some([9u8; 32]),
        "target WireGuard private key is preserved"
    );
    assert!(target.user_by_name("admin").expect("user").is_none());

    // Configuration matches the backup, with fresh list ids remapped.
    let lists = target.lists().expect("lists");
    assert_eq!(lists.len(), 2);
    assert!(lists.iter().all(|row| row.blocked_rules == 0
        && row.allowed_rules == 0
        && row.last_error.is_none()
        && row.updated_unix.is_none()));
    let url_by_id: HashMap<i64, &str> =
        lists.iter().map(|row| (row.id, row.url.as_str())).collect();
    let clients = target.clients().expect("clients");
    assert_eq!(clients.len(), 2);
    assert!(
        clients
            .iter()
            .all(|client| !client.paused && client.paused_until.is_none())
    );
    let kid = clients
        .iter()
        .find(|client| client.name == "Kid tablet")
        .expect("kid");
    let mut kid_lists: Vec<&str> = kid
        .list_ids
        .iter()
        .map(|id| url_by_id.get(id).copied().expect("list url"))
        .collect();
    kid_lists.sort_unstable();
    assert_eq!(
        kid_lists,
        [
            "https://lists.example/ads.txt",
            "https://lists.example/track.txt"
        ]
    );
    assert!(kid.services_override);
    assert_eq!(kid.service_ids, ["tiktok", "youtube"]);
    assert_eq!(target.quotas().expect("quotas").len(), 2);
    assert!(target.time_requests(None).expect("requests").is_empty());
    assert!(!target.household_paused().expect("pause"));
    assert!(target.safe_search_enabled().expect("safety"));
    assert_eq!(
        target.alert_categories().expect("categories"),
        Some(vec!["adult".to_string(), "gambling".to_string()])
    );
    assert_eq!(
        snapshot_of_store(&target).expect("snapshot"),
        snapshot_of(&doc)
    );
}

#[test]
fn restore_clears_runtime_dhcp_leases_and_declines() {
    let doc = source_doc();
    let target = Store::open(None).expect("target");
    let now = crate::state::unix_now();
    target
        .upsert_dhcp_lease(&crate::state::DhcpLeaseRow {
            mac: "aa:bb:cc:dd:ee:99".into(),
            ip: "192.168.1.150".parse().expect("ip"),
            hostname: Some("old".into()),
            expires_unix: Some(now + 3600),
            is_static: false,
            updated_unix: now,
        })
        .expect("lease");
    target
        .decline_dhcp_ip("192.168.1.151".parse().expect("ip"), now)
        .expect("decline");
    assert_eq!(target.dhcp_leases().expect("leases").len(), 1);
    assert_eq!(target.dhcp_declined_ips(0).expect("declined").len(), 1);

    restore(&target, doc).expect("restore");
    assert!(
        target.dhcp_leases().expect("leases").is_empty(),
        "restored backup excludes runtime leases"
    );
    assert!(
        target.dhcp_declined_ips(0).expect("declined").is_empty(),
        "restored backup clears declined addresses"
    );
    assert_eq!(target.dhcp_static_leases().expect("statics").len(), 1);
}

#[test]
fn restore_rejects_invalid_documents_atomically() {
    let target = populated_store();
    let before = snapshot_of_store(&target).expect("snapshot before");
    let base = source_doc();

    let mut wrong_format = base.clone();
    wrong_format.format = "other".into();
    let mut wrong_version = base.clone();
    wrong_version.version = 2;
    let mut bad_rule = base.clone();
    bad_rule.data.rules[0].text = "not a valid rule".into();
    let mut unknown_service = base.clone();
    unknown_service.data.services[0].id = "nope".into();
    let mut unknown_client_service = base.clone();
    unknown_client_service.data.clients[0].service_ids = vec!["nope".into()];
    let mut unknown_list = base.clone();
    unknown_list.data.clients[0].list_ids = vec![999];
    let mut bad_dns = base.clone();
    bad_dns.data.dns.upstreams = vec!["not-an-upstream".into()];
    let mut bad_rewrite = base.clone();
    bad_rewrite.data.rewrites[0].domain = "bad domain".into();
    let mut dup_client = base.clone();
    dup_client.data.clients[1].ip = dup_client.data.clients[0].ip.clone();
    let mut dup_rule = base.clone();
    dup_rule.data.rules[1].text = dup_rule.data.rules[0].text.clone();
    let mut dup_lease = base.clone();
    dup_lease
        .data
        .dhcp
        .static_leases
        .push(dup_lease.data.dhcp.static_leases[0].clone());
    let mut bad_blocking = base.clone();
    bad_blocking.data.blocking.mode = "drop".into();
    let mut bad_dhcp = base.clone();
    bad_dhcp.data.dhcp.settings.gateway = "192.168.1.150".into();
    let mut bad_static_outside = base.clone();
    bad_static_outside.data.dhcp.static_leases[0].ip = "192.168.2.50".into();
    let mut bad_static_gateway = base.clone();
    bad_static_gateway.data.dhcp.static_leases[0].ip = "192.168.1.1".into();
    let mut dup_list_url = base.clone();
    let mut extra_list = dup_list_url.data.lists[0].clone();
    extra_list.id = 99;
    dup_list_url.data.lists.push(extra_list);
    let mut bad_querylog = base.clone();
    bad_querylog.data.query_log.retention_days = 0;
    let mut bad_device = base.clone();
    bad_device.data.devices[0].device_type = Some("toaster".into());
    let mut bad_quota = base.clone();
    bad_quota.data.clients[0].quotas[0].minutes = 0;

    let cases: Vec<(&str, BackupDocument)> = vec![
        ("wrong format", wrong_format),
        ("wrong version", wrong_version),
        ("bad rule", bad_rule),
        ("unknown service", unknown_service),
        ("unknown client service", unknown_client_service),
        ("unknown list", unknown_list),
        ("bad dns", bad_dns),
        ("bad rewrite", bad_rewrite),
        ("duplicate client", dup_client),
        ("duplicate rule", dup_rule),
        ("duplicate lease", dup_lease),
        ("bad blocking", bad_blocking),
        ("bad dhcp", bad_dhcp),
        ("static lease outside dhcp subnet", bad_static_outside),
        ("static lease on dhcp gateway", bad_static_gateway),
        ("duplicate list url", dup_list_url),
        ("bad query log", bad_querylog),
        ("bad device", bad_device),
        ("bad quota", bad_quota),
    ];
    for (label, doc) in cases {
        let err = restore(&target, doc).expect_err(label);
        assert!(matches!(err, Error::Config(_)), "{label}: {err}");
        assert_eq!(
            snapshot_of_store(&target).expect("snapshot after"),
            before,
            "{label} changed state"
        );
    }
}

/// Snapshot of all managed sections (list ids replaced by URLs) so tests can
/// compare stores across restores without depending on autoincrement ids.
fn snapshot_of(doc: &BackupDocument) -> serde_json::Value {
    let mut value = serde_json::to_value(&doc.data).expect("value");
    let url_by_id: HashMap<i64, String> = doc
        .data
        .lists
        .iter()
        .map(|list| (list.id, list.url.clone()))
        .collect();
    for list in value["lists"].as_array_mut().expect("lists") {
        list.as_object_mut().expect("obj").remove("id");
    }
    for client in value["clients"].as_array_mut().expect("clients") {
        let ids = client["listIds"].as_array().cloned().unwrap_or_default();
        let urls: Vec<serde_json::Value> = ids
            .iter()
            .map(|id| {
                let id = id.as_i64().expect("id");
                json!(url_by_id.get(&id).expect("list url"))
            })
            .collect();
        client["listIds"] = serde_json::Value::Array(urls);
    }
    value
}

fn snapshot_of_store(store: &Store) -> Result<serde_json::Value> {
    let categories = store
        .alert_categories()?
        .unwrap_or_else(|| vec!["adult".into(), "gambling".into()]);
    let doc = export(store, categories, 7)?;
    Ok(snapshot_of(&doc))
}
