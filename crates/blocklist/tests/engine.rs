//! Engine classification tests (trie + regex + allowlist interactions).

use ferrous_blocklist::{Engine, Format, Verdict};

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
