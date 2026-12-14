//! Tests for the parent module, split out to keep files under ~400 lines.

use super::*;

fn parse(text: &str) -> Result<Config> {
    let config: Config = toml::from_str(text)?;
    config.validate()?;
    Ok(config)
}

const BASICS: &str = r#"
        listen = ["127.0.0.1:5300"]
        upstream = ["1.1.1.1:53"]
    "#;

#[test]
fn parses_a_normal_config() {
    let config = parse(
        r#"
            listen = ["127.0.0.1:5300"]
            upstream = ["1.1.1.1:53", "9.9.9.9:53"]
            "#,
    )
    .expect("valid config");
    assert_eq!(config.listen.len(), 1);
    assert_eq!(config.upstream.len(), 2);
    assert!(config.lists.is_empty());
    assert!(!config.default_lists);
}

#[test]
fn parses_phase1_sources_with_defaults() {
    let config = parse(&format!(
        r#"{BASICS}
            default_lists = true
            adlists_file = "adlists.list"
            allowlist = ["trusted.example"]
            [[lists]]
            url = "https://lists.example/block.txt"
            format = "abp"
            "#
    ))
    .expect("valid config");

    assert!(config.default_lists);
    assert_eq!(config.lists.len(), 1);
    assert_eq!(config.lists[0].interval_hours, DEFAULT_INTERVAL_HOURS);
    assert_eq!(config.lists[0].format, "abp");
    assert_eq!(config.allowlist, ["trusted.example"]);
}

#[test]
fn rejects_zero_interval() {
    let err = parse(&format!(
        r#"{BASICS}
            [[lists]]
            url = "https://lists.example/block.txt"
            interval_hours = 0
            "#
    ))
    .expect_err("zero interval");
    assert!(matches!(err, Error::Config(m) if m.contains("interval_hours")));
}

#[test]
fn rejects_unknown_format() {
    let err = parse(&format!(
        r#"{BASICS}
            [[lists]]
            url = "https://lists.example/block.txt"
            format = "rpz"
            "#
    ))
    .expect_err("unknown format");
    assert!(matches!(err, Error::Config(m) if m.contains("format")));
}

#[test]
fn parses_encrypted_upstreams_in_order() {
    let config = parse(
        r#"
            listen = ["127.0.0.1:5300"]
            upstream = [
                "1.1.1.1:53",
                "tls://1.1.1.1:853#cloudflare-dns.com",
                "https://dns.quad9.net/dns-query",
            ]
            "#,
    )
    .expect("valid config");
    assert_eq!(config.upstream.len(), 3);
    assert!(matches!(config.upstream[0], Upstream::Udp(_)));
    assert!(matches!(config.upstream[1], Upstream::Tls { .. }));
    assert!(matches!(config.upstream[2], Upstream::Https { .. }));
}

#[test]
fn rejects_unparseable_upstream_entry() {
    let err = parse(
        r#"
            listen = ["127.0.0.1:5300"]
            upstream = ["tls://1.1.1.1:853"]
            "#,
    )
    .expect_err("missing DoT server name");
    assert!(matches!(err, Error::Toml(_)));
}

#[test]
fn rejects_empty_upstream() {
    let err = parse(
        r#"
            listen = ["127.0.0.1:5300"]
            upstream = []
            "#,
    )
    .expect_err("empty upstream");
    assert!(matches!(err, Error::Config(m) if m.contains("upstream")));
}

#[test]
fn rejects_missing_upstream() {
    let err = parse(r#"listen = ["127.0.0.1:5300"]"#).expect_err("missing upstream");
    assert!(matches!(err, Error::Toml(_)));
}

#[test]
fn rejects_empty_listen() {
    let err = parse(
        r#"
            listen = []
            upstream = ["1.1.1.1:53"]
            "#,
    )
    .expect_err("empty listen");
    assert!(matches!(err, Error::Config(m) if m.contains("listen")));
}

#[test]
fn rejects_unknown_keys() {
    let err = parse(
        r#"
            listen = ["127.0.0.1:5300"]
            upstream = ["1.1.1.1:53"]
            cache = true
            "#,
    )
    .expect_err("unknown key");
    assert!(matches!(err, Error::Toml(_)));
}

#[test]
fn rejects_malformed_address() {
    let err = parse(
        r#"
            listen = ["not-an-addr"]
            upstream = ["1.1.1.1:53"]
            "#,
    )
    .expect_err("bad addr");
    assert!(matches!(err, Error::Toml(_)));
}

#[test]
fn phase2_defaults() {
    let config = parse(BASICS).expect("valid config");
    assert_eq!(config.cache_capacity, DEFAULT_CACHE_CAPACITY);
    assert_eq!(config.query_log, None);
    assert_eq!(
        config.query_log_retention_days,
        DEFAULT_QUERY_LOG_RETENTION_DAYS
    );
}

#[test]
fn parses_cache_and_query_log_settings() {
    let config = parse(&format!(
        r#"{BASICS}
            cache_capacity = 0
            query_log = "/tmp/ferrous-queries.db"
            query_log_retention_days = 30
            "#
    ))
    .expect("valid config");
    assert_eq!(config.cache_capacity, 0);
    assert_eq!(
        config.query_log.as_deref(),
        Some(std::path::Path::new("/tmp/ferrous-queries.db"))
    );
    assert_eq!(config.query_log_retention_days, 30);
}

#[test]
fn rejects_out_of_range_retention() {
    for days in [0, 366] {
        let err = parse(&format!("{BASICS}\nquery_log_retention_days = {days}"))
            .expect_err("bad retention");
        assert!(matches!(err, Error::Config(m) if m.contains("query_log_retention_days")));
    }
}

#[test]
fn parses_tls_listeners() {
    let config = parse(&format!(
        r#"{BASICS}
            tls_listen = "127.0.0.1:8530"
            doh_listen = "127.0.0.1:8443"
            tls_cert = "/etc/ferrous/cert.pem"
            tls_key = "/etc/ferrous/key.pem"
            "#
    ))
    .expect("valid tls config");
    assert_eq!(
        config.tls_listen,
        Some("127.0.0.1:8530".parse().expect("addr"))
    );
    assert_eq!(config.doh_path, DEFAULT_DOH_PATH);
}

#[test]
fn rejects_tls_listener_without_material() {
    let err =
        parse(&format!("{BASICS}\ntls_listen = \"127.0.0.1:8530\"")).expect_err("missing cert");
    assert!(matches!(err, Error::Config(m) if m.contains("tls_cert")));
}

#[test]
fn rejects_material_without_listener() {
    let err = parse(&format!(
        r#"{BASICS}
            tls_cert = "/etc/ferrous/cert.pem"
            tls_key = "/etc/ferrous/key.pem"
            "#
    ))
    .expect_err("orphan cert");
    assert!(matches!(err, Error::Config(m) if m.contains("without")));
}

#[test]
fn rejects_bad_doh_path() {
    for path in ["dns-query", "/dns-query/", "/"] {
        let err = parse(&format!(
            r#"{BASICS}
                doh_path = "{path}"
                "#
        ))
        .expect_err("bad doh path");
        assert!(matches!(err, Error::Config(m) if m.contains("doh_path")));
    }
}

#[test]
fn phase3_defaults_have_no_api() {
    let config = parse(BASICS).expect("valid config");
    assert_eq!(config.api_listen, None);
    assert_eq!(config.state_db, None);
    assert_eq!(config.api_token, None);
}

#[test]
fn parses_api_settings_on_loopback_without_token() {
    let config = parse(&format!(
        r#"{BASICS}
            state_db = "/tmp/ferrous-state.db"
            api_listen = "127.0.0.1:5301"
            "#
    ))
    .expect("valid api config");
    assert_eq!(
        config.api_listen,
        Some("127.0.0.1:5301".parse().expect("addr"))
    );
}

#[test]
fn rejects_api_without_state_db() {
    let err =
        parse(&format!("{BASICS}\napi_listen = \"127.0.0.1:5301\"")).expect_err("no state db");
    assert!(matches!(err, Error::Config(m) if m.contains("state_db")));
}

#[test]
fn rejects_public_api_without_token() {
    let err = parse(&format!(
        r#"{BASICS}
            state_db = "/tmp/ferrous-state.db"
            api_listen = "0.0.0.0:5301"
            "#
    ))
    .expect_err("exposed without token");
    assert!(matches!(err, Error::Config(m) if m.contains("api_token")));
}

#[test]
fn accepts_public_api_with_token_and_rejects_empty_token() {
    let ok = parse(&format!(
        r#"{BASICS}
            state_db = "/tmp/ferrous-state.db"
            api_listen = "0.0.0.0:5301"
            api_token = "secret-token"
            "#
    ));
    assert!(ok.is_ok());

    let err = parse(&format!(
        r#"{BASICS}
            state_db = "/tmp/ferrous-state.db"
            api_listen = "127.0.0.1:5301"
            api_token = "   "
            "#
    ))
    .expect_err("blank token");
    assert!(matches!(err, Error::Config(m) if m.contains("api_token")));
}

#[test]
fn rejects_ui_dir_without_api() {
    let dir = std::env::temp_dir().join(format!("ferrous-ui-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("index.html"), "<html></html>").expect("write");
    let err = parse(&format!("{BASICS}\nui_dir = \"{}\"", dir.to_string_lossy()))
        .expect_err("ui without api");
    assert!(matches!(err, Error::Config(m) if m.contains("api_listen")));
}

#[test]
fn guardian_defaults_and_webhook_validation() {
    let config = parse(BASICS).expect("valid config");
    assert_eq!(config.alert_webhook, None);
    assert_eq!(config.alert_categories, vec!["adult", "proxy"]);

    let ok = parse(&format!(
            "{BASICS}\nalert_webhook = \"https://hooks.example/ferrous\"\nalert_categories = [\"adult\", \"gambling\"]"
        ))
        .expect("valid webhook config");
    assert_eq!(ok.alert_categories, vec!["adult", "gambling"]);

    let err = parse(&format!(
        "{BASICS}\nalert_webhook = \"ftp://hooks.example\""
    ))
    .expect_err("bad webhook scheme");
    assert!(matches!(err, Error::Config(m) if m.contains("alert_webhook")));

    let err = parse(&format!("{BASICS}\nalert_categories = [\"bad category!\"]"))
        .expect_err("bad category");
    assert!(matches!(err, Error::Config(m) if m.contains("alert_categories")));
}
