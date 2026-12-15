use super::*;

use crate::error::Error;
use crate::state::Store;

fn rewrite(domain: &str, answer: &str, kind: Option<&str>) -> Rewrite {
    let (domain, kind, answer) = normalize_new(domain, answer, kind).expect("valid rewrite");
    Rewrite {
        domain,
        kind,
        answer,
    }
}

#[test]
fn domain_normalization_and_validation() {
    assert_eq!(normalize_domain(" NAS.Home.LAN. ").unwrap(), "nas.home.lan");
    assert_eq!(normalize_domain("*.Home.Lan").unwrap(), "*.home.lan");
    for bad in [
        "",
        ".",
        "*.",
        "a.*.lan",
        "*.bad domain",
        "bad..lan",
        "-bad.lan",
        "bad-.lan",
        "192.168.1.1",
        "*.192.168.1.1",
        "under_score.lan",
        &format!("{}.lan", "a".repeat(64)),
    ] {
        assert!(
            normalize_domain(bad).is_err(),
            "domain `{bad}` should be rejected"
        );
    }
}

#[test]
fn answer_kind_inference_and_mismatch() {
    assert_eq!(
        normalize_answer(" 192.168.1.10 ", None).unwrap(),
        (RewriteKind::A, "192.168.1.10".into())
    );
    assert!(normalize_answer("192.168.001.010", Some("A")).is_err());
    assert_eq!(
        normalize_answer("FD00:0:0::1", None).unwrap(),
        (RewriteKind::Aaaa, "fd00::1".into())
    );
    assert_eq!(
        normalize_answer("Server.LAN.", None).unwrap(),
        (RewriteKind::Cname, "server.lan".into())
    );

    assert!(normalize_answer("192.168.1.10", Some("AAAA")).is_err());
    assert!(normalize_answer("192.168.1.10", Some("CNAME")).is_err());
    assert!(normalize_answer("fd00::1", Some("A")).is_err());
    assert!(normalize_answer("server.lan", Some("A")).is_err());
    assert!(normalize_answer("not a host", None).is_err());
    assert!(normalize_answer("*.lan", None).is_err());
    assert!(normalize_answer("server.lan", Some("MX")).is_err());
    assert!(normalize_answer("", None).is_err());
}

#[test]
fn exact_beats_wildcard_and_longest_wildcard_wins() {
    let rules = vec![
        rewrite("*.lan", "10.0.0.1", None),
        rewrite("*.home.lan", "10.0.0.2", None),
        rewrite("nas.home.lan", "10.0.0.3", None),
    ];
    let ip = |name: &str| match lookup(&rules, name, RecordType::A) {
        Some(Lookup::Answer(rule)) => rule.answer.clone(),
        other => panic!("expected rewrite for {name}, got {:?}", other.is_some()),
    };
    assert_eq!(ip("nas.home.lan"), "10.0.0.3");
    assert_eq!(ip("x.home.lan"), "10.0.0.2");
    assert_eq!(ip("a.b.home.lan"), "10.0.0.2");
    assert_eq!(ip("x.lan"), "10.0.0.1");
    // `*.home.lan` does not match its apex; the broader `*.lan` does.
    assert_eq!(ip("home.lan"), "10.0.0.1");
    assert!(lookup(&rules, "lan", RecordType::A).is_none());
    // Unrelated names do not match.
    assert!(lookup(&rules, "xhome.example", RecordType::A).is_none());

    let narrow = vec![rewrite("*.home.lan", "10.0.0.2", None)];
    assert!(lookup(&narrow, "home.lan", RecordType::A).is_none());
    assert!(lookup(&narrow, "a.home.lan", RecordType::A).is_some());
}

#[test]
fn wildcard_ties_break_lexicographically() {
    // Both suffixes match `x.a.lan`; same length, `*.a.lan` sorts first.
    let rules = vec![
        rewrite("*.b.lan", "10.0.0.2", None),
        rewrite("*.a.lan", "10.0.0.1", None),
    ];
    match lookup(&rules, "x.a.lan", RecordType::A) {
        Some(Lookup::Answer(rule)) => assert_eq!(rule.answer, "10.0.0.1"),
        _ => panic!("expected rewrite"),
    }
}

#[test]
fn query_type_selection_allows_dual_stack_and_cname_fallback() {
    let rules = vec![
        rewrite("dual.lan", "10.0.0.1", None),
        rewrite("dual.lan", "fd00::1", None),
        rewrite("v4.lan", "10.0.0.2", None),
        rewrite("alias.lan", "target.lan", None),
    ];
    let answer = |name: &str, qtype: RecordType| match lookup(&rules, name, qtype) {
        Some(Lookup::Answer(rule)) => Some((rule.kind, rule.answer.clone())),
        Some(Lookup::Forward) => Some((RewriteKind::A, "forward".into())),
        None => None,
    };
    assert_eq!(
        answer("dual.lan", RecordType::A),
        Some((RewriteKind::A, "10.0.0.1".into()))
    );
    assert_eq!(
        answer("dual.lan", RecordType::AAAA),
        Some((RewriteKind::Aaaa, "fd00::1".into()))
    );
    assert_eq!(
        answer("v4.lan", RecordType::AAAA),
        Some((RewriteKind::A, "forward".into()))
    );
    assert_eq!(
        answer("v4.lan", RecordType::A),
        Some((RewriteKind::A, "10.0.0.2".into()))
    );
    // A/AAAA queries fall back to a CNAME rewrite when no address record exists.
    assert_eq!(
        answer("alias.lan", RecordType::A),
        Some((RewriteKind::Cname, "target.lan".into()))
    );
    assert_eq!(
        answer("alias.lan", RecordType::AAAA),
        Some((RewriteKind::Cname, "target.lan".into()))
    );
    assert_eq!(
        answer("alias.lan", RecordType::TXT),
        Some((RewriteKind::Cname, "target.lan".into()))
    );
    assert_eq!(
        answer("v4.lan", RecordType::CNAME),
        Some((RewriteKind::A, "forward".into()))
    );
}

#[test]
fn store_crud_enforces_uniqueness_and_404s() {
    let store = Store::open(None).expect("in-memory store");
    let row = store
        .insert_rewrite("nas.home.lan", "A", "192.168.1.10")
        .expect("insert");
    assert_eq!(store.rewrites().expect("list"), vec![row.clone()]);
    assert_eq!(store.rewrite(row.id).expect("get"), Some(row.clone()));

    let duplicate = store.insert_rewrite("nas.home.lan", "A", "192.168.1.11");
    assert!(matches!(duplicate, Err(Error::Conflict(_))));
    // Same domain with another kind is allowed.
    store
        .insert_rewrite("nas.home.lan", "AAAA", "fd00::1")
        .expect("dual stack");

    let updated = store
        .update_rewrite(row.id, "nas.lan", "A", "192.168.1.12")
        .expect("update");
    assert_eq!(updated.domain, "nas.lan");
    assert_eq!(updated.created_unix, row.created_unix);
    let conflict = store.update_rewrite(row.id, "nas.home.lan", "AAAA", "fd00::2");
    assert!(matches!(conflict, Err(Error::Conflict(_))));
    assert!(matches!(
        store.update_rewrite(999, "x.lan", "A", "10.0.0.1"),
        Err(Error::NotFound)
    ));

    store.delete_rewrite(row.id).expect("delete");
    assert!(matches!(store.delete_rewrite(row.id), Err(Error::NotFound)));
}

#[test]
fn store_persistence_reloads_snapshot_at_startup() {
    let path = std::env::temp_dir().join(format!(
        "ferrous-safety-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos())
    ));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    {
        let store = Store::open(Some(&path)).expect("open");
        assert!(!store.safe_search_enabled().expect("default"));
        store.set_safe_search_enabled(true).expect("enable");
        store
            .insert_rewrite("nas.home.lan", "A", "192.168.1.10")
            .expect("insert");
        store.safety().reload(&store).expect("reload");
        assert_eq!(
            store
                .safety()
                .decide("nas.home.lan", RecordType::A)
                .map(|d| d.reason),
            Some(crate::safety::REWRITE_REASON)
        );
    }
    {
        let store = Store::open(Some(&path)).expect("reopen");
        assert!(store.safe_search_enabled().expect("persisted"));
        assert_eq!(store.rewrites().expect("rows").len(), 1);
        assert!(
            store
                .safety()
                .decide("www.bing.com", RecordType::A)
                .is_some()
        );
    }
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[test]
fn exact_domain_without_matching_type_does_not_fall_back_to_wildcard() {
    let rules = vec![
        rewrite("*.lan", "10.0.0.1", None),
        rewrite("v6.lan", "fd00::1", None),
        rewrite("alias.lan", "target.lan", None),
    ];
    assert!(matches!(
        lookup(&rules, "v6.lan", RecordType::A),
        Some(Lookup::Forward)
    ));
    assert!(matches!(
        lookup(&rules, "alias.lan", RecordType::CNAME),
        Some(Lookup::Answer(rule)) if rule.answer == "target.lan"
    ));
    assert!(matches!(
        lookup(&rules, "x.lan", RecordType::A),
        Some(Lookup::Answer(rule)) if rule.answer == "10.0.0.1"
    ));
}

#[test]
fn wildcards_require_a_subdomain_label_boundary() {
    let rules = vec![rewrite("*.home.lan", "10.0.0.2", None)];
    for name in ["home.lan", "xhome.lan", "home.lan.evil", "lan"] {
        assert!(lookup(&rules, name, RecordType::A).is_none(), "{name}");
    }
    assert!(matches!(
        lookup(&rules, "a.b.home.lan", RecordType::A),
        Some(Lookup::Answer(rule)) if rule.answer == "10.0.0.2"
    ));
}
