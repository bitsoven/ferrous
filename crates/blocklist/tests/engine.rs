//! Engine classification tests (trie + regex + allowlist interactions).

use ferrous_blocklist::{Engine, Error, Format, Verdict};

fn engine_from(text: &str) -> Engine {
    let mut engine = Engine::new();
    let report = engine.load(Format::AdblockPlus, text);
    assert_eq!(report.bad_regex, 0, "test rules must compile");
    engine
}

#[test]
fn blocks_exact_and_subdomains_only() {
    let engine = engine_from("||doubleclick.net^\n");

    assert_eq!(engine.classify("doubleclick.net"), Verdict::Blocked);
    assert_eq!(engine.classify("a.b.doubleclick.net"), Verdict::Blocked);
    assert_eq!(engine.classify("DOUBLECLICK.NET."), Verdict::Blocked);
    assert_eq!(engine.classify("notdoubleclick.net"), Verdict::Unlisted);
    assert_eq!(
        engine.classify("doubleclick.net.evil.com"),
        Verdict::Unlisted
    );
    assert_eq!(engine.classify(""), Verdict::Unlisted);
    assert_eq!(engine.classify("not a domain"), Verdict::Unlisted);
}

#[test]
fn allow_rules_win_over_block_rules() {
    let engine = engine_from("||example.com^\n@@||ok.example.com^\n");

    assert_eq!(engine.classify("example.com"), Verdict::Blocked);
    assert_eq!(engine.classify("bad.example.com"), Verdict::Blocked);
    assert_eq!(engine.classify("ok.example.com"), Verdict::Allowed);
    assert_eq!(engine.classify("deep.ok.example.com"), Verdict::Allowed);
}

#[test]
fn wildcard_and_regex_rules_classify() {
    let engine = engine_from(
        "||ad*.wild.example^\n/^tracker[0-9]+\\.example\\.net$/\n@@||safe.wild.example^\n",
    );

    assert_eq!(engine.classify("ad1.wild.example"), Verdict::Blocked);
    assert_eq!(engine.classify("x.ad1.wild.example"), Verdict::Blocked);
    assert_eq!(engine.classify("bad.wild.example"), Verdict::Unlisted);
    assert_eq!(engine.classify("tracker42.example.net"), Verdict::Blocked);
    assert_eq!(engine.classify("tracker.example.net"), Verdict::Unlisted);
    // An @@ prefix on a plain domain becomes an allow entry.
    assert_eq!(engine.classify("a.safe.wild.example"), Verdict::Allowed);
}

#[test]
fn upstream_allow_regex_exceptions_work() {
    let engine = engine_from("||ads.example^\n@@/^safe\\.ads\\.example$/\n");

    assert_eq!(engine.classify("other.ads.example"), Verdict::Blocked);
    assert_eq!(engine.classify("safe.ads.example"), Verdict::Allowed);
}

#[test]
fn config_allow_patterns_exact_and_wildcard() {
    let mut engine = engine_from("||example.com^\n||wild.example^\n");

    assert!(engine.add_allow_pattern("trusted.example.com"));
    assert!(engine.add_allow_pattern("*.wild.example"));
    assert!(!engine.add_allow_pattern("not a pattern"));

    assert_eq!(engine.classify("trusted.example.com"), Verdict::Allowed);
    assert_eq!(engine.classify("sub.trusted.example.com"), Verdict::Allowed);
    assert_eq!(engine.classify("a.wild.example"), Verdict::Allowed);
    assert_eq!(engine.classify("wild.example"), Verdict::Blocked);
}

#[test]
fn loads_each_format_into_one_representation() {
    let mut hosts = Engine::new();
    let report = hosts.load(
        Format::Hosts,
        "0.0.0.0 ads.example.com\n127.0.0.1 localhost\n",
    );
    assert_eq!(report.blocked, 1);
    assert_eq!(hosts.blocked_count(), 1);
    assert_eq!(hosts.classify("x.ads.example.com"), Verdict::Blocked);

    let mut plain = Engine::new();
    let report = plain.load(
        Format::PlainDomains,
        "# c\nads.example.com\ntrack.example.com\n",
    );
    assert_eq!(report.blocked, 2);
    assert_eq!(plain.classify("ads.example.com"), Verdict::Blocked);

    let mut abp = Engine::new();
    let report = abp.load(Format::AdblockPlus, "||ads.example.com^\n");
    assert_eq!(report.blocked, 1);
    assert_eq!(abp.classify("ads.example.com"), Verdict::Blocked);
}

#[test]
fn duplicates_are_counted_not_double_stored() {
    let mut engine = Engine::new();
    let report = engine.load(Format::PlainDomains, "ads.example.com\nADS.example.com.\n");
    assert_eq!(report.blocked, 1);
    assert_eq!(report.duplicates, 1);
    assert_eq!(engine.blocked_count(), 1);
}

#[test]
fn snapshot_round_trip_preserves_matching_and_counts() {
    let mut engine = Engine::new();
    engine.load(
        Format::Hosts,
        "0.0.0.0 hosts.example.com\n0.0.0.0 dup.example.com\n127.0.0.1 localhost\n",
    );
    let plain = engine.load(
        Format::PlainDomains,
        "# plain\nplain.example.com\nDUP.example.com.\ndup.example.com\n",
    );
    assert_eq!(plain.duplicates, 2);
    let abp = engine.load(
        Format::AdblockPlus,
        concat!(
            "||doubleclick.net^\n",
            "||ads.example.com^\n",
            "@@||safe.ads.example.com^\n",
            "||ad*.wild.example^\n",
            "/^tracker[0-9]+\\.example\\.net$/\n",
            "@@/^safe\\.tracker\\.example\\.net$/\n",
            "||dup.example.com^\n",
            "/[unclosed/\n",
        ),
    );
    assert_eq!(abp.bad_regex, 1);
    assert!(engine.add_allow_pattern("trusted.example"));
    assert!(engine.add_allow_pattern("*.wild.example"));

    let snapshot = engine.snapshot();
    let restored = Engine::from_snapshot(&snapshot).expect("snapshot should restore");

    assert_eq!(restored.blocked_count(), engine.blocked_count());
    assert_eq!(restored.allowed_count(), engine.allowed_count());
    assert_eq!(restored.bad_regex_count(), engine.bad_regex_count());
    assert_eq!(restored.bad_regex_count(), 1);

    let queries = [
        "hosts.example.com",
        "deep.hosts.example.com.",
        "HOSTS.EXAMPLE.COM",
        "plain.example.com",
        "notplain.example.com",
        "doubleclick.net",
        "a.b.doubleclick.net",
        "doubleclick.net.evil.com",
        "ads.example.com",
        "bad.ads.example.com",
        "safe.ads.example.com",
        "deep.safe.ads.example.com",
        "ad1.wild.example",
        "x.ad1.wild.example",
        "bad.wild.example",
        "tracker42.example.net",
        "tracker.example.net",
        "safe.tracker.example.net",
        "trusted.example",
        "a.trusted.example",
        "a.wild.example",
        "wild.example",
        "dup.example.com",
        "unlisted.example",
        "",
        "not a domain",
    ];
    for query in queries {
        assert_eq!(
            restored.classify(query),
            engine.classify(query),
            "verdict differs for {query:?}"
        );
    }
    assert_eq!(restored.classify("doubleclick.net"), Verdict::Blocked);
    assert_eq!(restored.classify("safe.ads.example.com"), Verdict::Allowed);
    assert_eq!(restored.classify("ad1.wild.example"), Verdict::Allowed);
    assert_eq!(restored.classify("tracker42.example.net"), Verdict::Blocked);

    // A restored engine keeps accepting new rules and compiling new snapshots.
    let mut restored = restored;
    let report = restored.load(Format::AdblockPlus, "||later.example^\n");
    assert_eq!(report.blocked, 1);
    assert_eq!(restored.classify("later.example"), Verdict::Blocked);
    let again = Engine::from_snapshot(&restored.snapshot()).expect("second restore");
    assert_eq!(again.blocked_count(), restored.blocked_count());
}

#[test]
fn empty_engine_snapshot_round_trips() {
    let engine = Engine::new();
    assert_eq!(engine.blocked_count(), 0);
    assert_eq!(engine.allowed_count(), 0);
    let restored = Engine::from_snapshot(&engine.snapshot()).expect("empty snapshot restores");
    assert_eq!(restored.blocked_count(), 0);
    assert_eq!(restored.allowed_count(), 0);
    assert_eq!(restored.bad_regex_count(), 0);
    assert_eq!(restored.classify("example.com"), Verdict::Unlisted);
}

fn assert_invalid_snapshot(bytes: &[u8]) {
    match Engine::from_snapshot(bytes) {
        Err(Error::InvalidSnapshot(_)) => {}
        Ok(_) => panic!("corrupt snapshot was accepted"),
        Err(other) => panic!("unexpected error variant: {other}"),
    }
}

const TEST_MAGIC: &[u8; 8] = b"FERSBLK\0";

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn test_header() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(TEST_MAGIC);
    out.push(1);
    push_u64(&mut out, 0);
    out
}

fn push_empty_trie(out: &mut Vec<u8>) {
    push_u32(out, 0);
    push_u32(out, 0);
    push_u32(out, 0);
}

fn push_empty_tail(out: &mut Vec<u8>) {
    push_empty_trie(out);
    push_u64(out, 0);
    push_u64(out, 0);
}

#[test]
fn corrupt_and_truncated_snapshots_are_rejected() {
    let mut engine = Engine::new();
    engine.load(
        Format::AdblockPlus,
        "||ads.example.com^\n/^tracker[0-9]+\\.example\\.net$/\n",
    );
    let snapshot = engine.snapshot();

    assert_invalid_snapshot(&[]);
    for prefix_len in 0..snapshot.len() {
        assert_invalid_snapshot(&snapshot[..prefix_len]);
    }

    let mut wrong_magic = snapshot.clone();
    wrong_magic[0] ^= 0xff;
    assert_invalid_snapshot(&wrong_magic);

    let mut wrong_version = snapshot.clone();
    wrong_version[8] = 99;
    assert_invalid_snapshot(&wrong_version);

    let mut trailing = snapshot.clone();
    trailing.push(0);
    assert_invalid_snapshot(&trailing);

    assert_invalid_snapshot(&[0u8; 64]);
    assert_invalid_snapshot(&[0xde; 512]);
    assert_invalid_snapshot(b"not a ferrous snapshot");
}

#[test]
fn malicious_lengths_and_invalid_trie_fields_are_rejected() {
    // Huge node count in the block trie.
    let mut bytes = test_header();
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, u32::MAX);
    push_u32(&mut bytes, 0);
    push_empty_tail(&mut bytes);
    assert_invalid_snapshot(&bytes);

    // Huge label arena length in the block trie.
    let mut bytes = test_header();
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, u32::MAX);
    push_empty_tail(&mut bytes);
    assert_invalid_snapshot(&bytes);

    // Huge child count in the root node.
    let mut bytes = test_header();
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 2);
    push_u32(&mut bytes, 3);
    bytes.extend_from_slice(b"com");
    bytes.push(0);
    push_u32(&mut bytes, u32::MAX);
    push_empty_tail(&mut bytes);
    assert_invalid_snapshot(&bytes);

    // Huge pattern count / source length.
    let mut bytes = test_header();
    push_empty_trie(&mut bytes);
    push_empty_trie(&mut bytes);
    push_u64(&mut bytes, u64::MAX);
    assert_invalid_snapshot(&bytes);

    let mut bytes = test_header();
    push_empty_trie(&mut bytes);
    push_empty_trie(&mut bytes);
    push_u64(&mut bytes, 1);
    push_u64(&mut bytes, u64::MAX);
    assert_invalid_snapshot(&bytes);

    // Child node index out of range.
    let mut bytes = test_header();
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 2);
    push_u32(&mut bytes, 3);
    bytes.extend_from_slice(b"com");
    bytes.push(0);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 5);
    bytes.push(3);
    bytes.push(1);
    push_u32(&mut bytes, 0);
    push_empty_tail(&mut bytes);
    assert_invalid_snapshot(&bytes);

    // Child label range out of bounds.
    let mut bytes = test_header();
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 2);
    push_u32(&mut bytes, 3);
    bytes.extend_from_slice(b"com");
    bytes.push(0);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 2);
    push_u32(&mut bytes, 1);
    bytes.push(2);
    bytes.push(1);
    push_u32(&mut bytes, 0);
    push_empty_tail(&mut bytes);
    assert_invalid_snapshot(&bytes);

    // Child label length over 63.
    let mut bytes = test_header();
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 2);
    push_u32(&mut bytes, 3);
    bytes.extend_from_slice(b"com");
    bytes.push(0);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 1);
    bytes.push(64);
    bytes.push(1);
    push_u32(&mut bytes, 0);
    push_empty_tail(&mut bytes);
    assert_invalid_snapshot(&bytes);

    // Invalid terminal flag.
    let mut bytes = test_header();
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 0);
    bytes.push(2);
    push_u32(&mut bytes, 0);
    push_empty_tail(&mut bytes);
    assert_invalid_snapshot(&bytes);

    // Pattern source that is not valid UTF-8.
    let mut bytes = test_header();
    push_empty_trie(&mut bytes);
    push_empty_trie(&mut bytes);
    push_u64(&mut bytes, 1);
    push_u64(&mut bytes, 1);
    bytes.push(0xff);
    push_u64(&mut bytes, 0);
    assert_invalid_snapshot(&bytes);

    // Pattern source that fails to compile.
    let mut bytes = test_header();
    push_empty_trie(&mut bytes);
    push_empty_trie(&mut bytes);
    push_u64(&mut bytes, 1);
    let source = b"/[unclosed/";
    push_u64(&mut bytes, source.len() as u64);
    bytes.extend_from_slice(source);
    push_u64(&mut bytes, 0);
    assert_invalid_snapshot(&bytes);
}

#[test]
fn multiple_wildcards_and_regexes_block_and_allow_across_snapshot() {
    let mut engine = Engine::new();
    let report = engine.load(
        Format::AdblockPlus,
        concat!(
            "||ad*.wild1.example^\n",
            "||ad*.wild2.example^\n",
            "/^tracker[0-9]+\\.example$/\n",
            "/^beacon[0-9]+\\.example$/\n",
            "@@||safe.wild1.example^\n",
            "@@||safe.wild2.example^\n",
            "@@||good*.wild2.example^\n",
            "@@/^allowed\\.[a-z]+\\.example$/\n",
            "/[unclosed/\n",
        ),
    );
    assert_eq!(report.blocked, 4);
    assert_eq!(report.allowed, 4);
    assert_eq!(report.bad_regex, 1);
    assert_eq!(engine.blocked_count(), 4);
    assert_eq!(engine.allowed_count(), 4);

    let blocked = [
        "ad1.wild1.example",
        "x.ad2.wild2.example",
        "tracker42.example",
        "beacon7.example",
    ];
    let allowed = [
        "safe.wild1.example",
        "deep.safe.wild1.example",
        "safe.wild2.example",
        "good1.wild2.example",
        "allowed.foo.example",
    ];
    for query in blocked {
        assert_eq!(engine.classify(query), Verdict::Blocked, "{query}");
    }
    for query in allowed {
        assert_eq!(engine.classify(query), Verdict::Allowed, "{query}");
    }
    for query in [
        "bad.wild1.example",
        "good.wild1.example",
        "tracker.example",
        "allowed.foo.bar.example",
    ] {
        assert_eq!(engine.classify(query), Verdict::Unlisted, "{query}");
    }

    let restored = Engine::from_snapshot(&engine.snapshot()).expect("snapshot restores");
    assert_eq!(restored.blocked_count(), engine.blocked_count());
    assert_eq!(restored.allowed_count(), engine.allowed_count());
    assert_eq!(restored.bad_regex_count(), 1);
    for query in blocked.into_iter().chain(allowed) {
        assert_eq!(restored.classify(query), engine.classify(query), "{query}");
    }
}

#[test]
fn classify_normalized_agrees_with_raw_classify_on_canonical_names() {
    let engine = engine_from("||ads.example^\n@@||ok.ads.example^\n/^tracker[0-9]+\\.example$/\n");
    let normalize = ferrous_blocklist::lines::normalize;
    for raw in [
        "ads.example",
        "ADS.EXAMPLE.",
        "ok.ads.example",
        "OK.ADS.EXAMPLE.",
        "tracker12.example",
        "TRACKER12.EXAMPLE.",
        "clean.example",
    ] {
        let canonical = normalize(raw).expect("valid name");
        assert_eq!(
            engine.classify_normalized(&canonical),
            engine.classify(raw),
            "{raw}"
        );
    }
    for bad in [
        "",
        ".",
        ".ads.example",
        "a..b",
        "not a domain",
        "münchen.de",
    ] {
        assert_eq!(engine.classify(bad), Verdict::Unlisted, "{bad}");
        assert!(normalize(bad).is_none(), "{bad}");
    }
}
