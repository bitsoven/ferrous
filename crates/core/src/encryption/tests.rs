use std::path::PathBuf;

use ferrous_api::MAX_CERT_PEM_BYTES;

use super::*;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ferrous-enc-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn listener_settings_validate_and_normalize() {
    let base = EncryptionSettings {
        tls_listen: None,
        doh_listen: None,
        doh_path: "/dns-query".into(),
        cert_path: None,
        key_path: None,
        source: CertificateSource::None,
        fingerprint: None,
    };
    let next = base
        .with_listeners(Some(" 127.0.0.1:8853 "), Some(""), " /custom ")
        .expect("valid update");
    assert_eq!(next.tls_listen.as_deref(), Some("127.0.0.1:8853"));
    assert_eq!(next.doh_listen, None);
    assert_eq!(next.doh_path, "/custom");
    assert!(next.listeners_enabled());

    for (tls, doh, path) in [
        (Some("not-an-addr"), None, "/dns-query"),
        (Some("127.0.0.1:0"), None, "/dns-query"),
        (Some("127.0.0.1:9000"), Some("127.0.0.1:9000"), "/dns-query"),
        (None, None, "dns-query"),
        (None, None, "/dns-query/"),
        (None, None, "/bad path"),
        (None, None, "/"),
    ] {
        assert!(
            base.with_listeners(tls, doh, path).is_err(),
            "{tls:?} {doh:?} {path:?}"
        );
    }
}

#[test]
fn seeds_from_config_and_round_trips() {
    let store = Store::open(None).expect("store");
    let config = Config {
        tls_listen: Some("127.0.0.1:8853".parse().expect("addr")),
        doh_listen: Some("127.0.0.1:8443".parse().expect("addr")),
        doh_path: "/query".into(),
        tls_cert: Some(PathBuf::from("/etc/ferrous/cert.pem")),
        tls_key: Some(PathBuf::from("/etc/ferrous/key.pem")),
        ..Config::default()
    };

    let seeded = load_or_seed(&store, &config).expect("seed");
    assert_eq!(seeded.tls_listen.as_deref(), Some("127.0.0.1:8853"));
    assert_eq!(seeded.doh_listen.as_deref(), Some("127.0.0.1:8443"));
    assert_eq!(seeded.doh_path, "/query");
    assert_eq!(seeded.source, CertificateSource::File);
    assert_eq!(seeded.cert_path.as_deref(), Some("/etc/ferrous/cert.pem"));
    assert!(!seeded.certificate_configured(), "paths do not exist");

    let mut changed = seeded.clone();
    changed.tls_listen = None;
    changed.source = CertificateSource::Uploaded;
    changed.fingerprint = Some("ab".repeat(32));
    changed.save(&store).expect("save");
    let loaded = load_or_seed(&store, &config).expect("load");
    assert_eq!(loaded, changed);

    let empty_store = Store::open(None).expect("store");
    let empty = load_or_seed(&empty_store, &Config::default()).expect("seed empty");
    assert_eq!(empty.tls_listen, None);
    assert_eq!(empty.doh_listen, None);
    assert_eq!(empty.doh_path, "/dns-query");
    assert_eq!(empty.source, CertificateSource::None);
    assert_eq!(empty.fingerprint, None);
}

#[test]
fn self_signed_generates_usable_certificate() {
    let names = vec!["LocalHost".to_string(), "127.0.0.1".to_string()];
    let generated = generate_self_signed(&names).expect("generate");
    assert!(generated.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(generated.key_pem.contains("PRIVATE KEY"));
    assert_eq!(generated.fingerprint.len(), 64);
    assert!(generated.fingerprint.bytes().all(|b| b.is_ascii_hexdigit()));
    let validated = validate_upload(&generated.cert_pem, &generated.key_pem).expect("validate");
    assert_eq!(validated, generated.fingerprint);
    assert!(
        crate::tls::resolver_from_pem(generated.cert_pem.as_bytes(), generated.key_pem.as_bytes())
            .is_ok()
    );

    for invalid in [
        vec![],
        vec!["bad name".to_string()],
        vec!["-leading.example".to_string()],
        vec!["*.wildcard.example".to_string()],
        (0..33).map(|i| format!("h{i}.example")).collect::<Vec<_>>(),
    ] {
        assert!(generate_self_signed(&invalid).is_err(), "{invalid:?}");
    }
}

#[test]
fn upload_validation_rejects_bad_pem_mismatch_and_oversize() {
    let first = generate_self_signed(&["a.example".into()]).expect("first");
    let second = generate_self_signed(&["b.example".into()]).expect("second");

    let mismatch = validate_upload(&first.cert_pem, &second.key_pem).expect_err("mismatch");
    assert!(matches!(mismatch, Error::Tls(_)), "{mismatch}");
    assert!(!mismatch.to_string().contains("PRIVATE KEY"));

    assert!(validate_upload("not a cert", &first.key_pem).is_err());
    assert!(validate_upload(&first.cert_pem, "not a key").is_err());
    let oversized = "A".repeat(MAX_CERT_PEM_BYTES + 1);
    assert!(validate_upload(&oversized, &first.key_pem).is_err());
    assert!(validate_upload(&first.cert_pem, &oversized).is_err());
}

#[test]
fn managed_certificate_files_are_private_and_roll_back() {
    let dir = temp_dir("managed");
    let db = dir.join("state.db");
    let store = Store::open(Some(&db)).expect("store");
    let first = generate_self_signed(&["first.example".into()]).expect("first");
    let second = generate_self_signed(&["second.example".into()]).expect("second");

    let saved = save_managed(&store, first.cert_pem.as_bytes(), first.key_pem.as_bytes())
        .expect("save first");
    let cert_path = PathBuf::from(saved.cert_path());
    let key_path = PathBuf::from(saved.key_path());
    assert_eq!(cert_path, dir.join("tls/cert.pem"));
    assert_eq!(key_path, dir.join("tls/key.pem"));
    assert_eq!(
        std::fs::read(&cert_path).expect("read"),
        first.cert_pem.as_bytes()
    );
    assert_eq!(
        std::fs::read(&key_path).expect("read"),
        first.key_pem.as_bytes()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(dir.join("tls"))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        let cert_mode = std::fs::metadata(&cert_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        let key_mode = std::fs::metadata(&key_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(cert_mode, 0o600);
        assert_eq!(key_mode, 0o600);
    }

    let failed = save_managed(
        &store,
        second.cert_pem.as_bytes(),
        second.key_pem.as_bytes(),
    )
    .expect("save second");
    failed.rollback();
    assert_eq!(
        std::fs::read(&cert_path).expect("read"),
        first.cert_pem.as_bytes()
    );
    assert_eq!(
        std::fs::read(&key_path).expect("read"),
        first.key_pem.as_bytes()
    );

    let _ = std::fs::remove_dir_all(&dir);
}
