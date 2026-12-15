use super::*;

fn row(id: i64, text: &str) -> RuleRow {
    RuleRow {
        id,
        text: text.to_string(),
        enabled: true,
        created_unix: 0,
    }
}

fn rows(texts: &[&str]) -> Vec<RuleRow> {
    texts
        .iter()
        .enumerate()
        .map(|(index, text)| row(index as i64 + 1, text))
        .collect()
}

fn set(texts: &[&str]) -> RuleSet {
    compile(&rows(texts))
}

const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9));

fn verdict(set: &RuleSet, domain: &str, qtype: RecordType) -> RuleVerdict {
    set.evaluate(CLIENT, domain, qtype)
}

#[test]
fn exact_domains_cover_subdomains() {
    let rules = set(&["example.com"]);
    assert_eq!(
        verdict(&rules, "example.com", RecordType::A),
        RuleVerdict::Block
    );
    assert_eq!(
        verdict(&rules, "x.example.com", RecordType::A),
        RuleVerdict::Block
    );
    assert_eq!(
        verdict(&rules, "notexample.com", RecordType::A),
        RuleVerdict::None
    );
}

#[test]
fn abp_host_and_wildcard_and_regex_patterns() {
    let rules = set(&[
        "||host.example^",
        "*.wild.example",
        "/^tracker[0-9]+\\.example$/",
    ]);
    assert_eq!(
        verdict(&rules, "host.example", RecordType::A),
        RuleVerdict::Block
    );
    assert_eq!(
        verdict(&rules, "a.wild.example", RecordType::A),
        RuleVerdict::Block
    );
    assert_eq!(
        verdict(&rules, "wild.example", RecordType::A),
        RuleVerdict::None,
        "a leading `*` needs a subdomain label"
    );
    assert_eq!(
        verdict(&rules, "tracker12.example", RecordType::A),
        RuleVerdict::Block
    );
    assert_eq!(
        verdict(&rules, "tracker.example", RecordType::A),
        RuleVerdict::None
    );
}

#[test]
fn allow_rules_beat_ordinary_blocks() {
    let rules = set(&["||ads.example^", "@@||ads.example^"]);
    assert_eq!(
        verdict(&rules, "ads.example", RecordType::A),
        RuleVerdict::Allow
    );

    let regex = set(&["/^ads\\./", "@@/^ads\\.ok\\./"]);
    assert_eq!(
        verdict(&regex, "ads.ok.example", RecordType::A),
        RuleVerdict::Allow
    );
    assert_eq!(
        verdict(&regex, "ads.other.example", RecordType::A),
        RuleVerdict::Block
    );
}

#[test]
fn important_blocks_beat_allow_rules_in_any_order() {
    for texts in [
        ["||ads.example^$important", "@@||ads.example^"],
        ["@@||ads.example^", "||ads.example^$important"],
    ] {
        assert_eq!(
            verdict(&set(&texts), "ads.example", RecordType::A),
            RuleVerdict::ImportantBlock
        );
    }
}

#[test]
fn dnstype_restricts_the_rule_to_listed_types() {
    let rules = set(&["||types.example^$dnstype=A|AAAA"]);
    assert_eq!(
        verdict(&rules, "types.example", RecordType::A),
        RuleVerdict::Block
    );
    assert_eq!(
        verdict(&rules, "types.example", RecordType::AAAA),
        RuleVerdict::Block
    );
    assert_eq!(
        verdict(&rules, "types.example", RecordType::TXT),
        RuleVerdict::None
    );
}

#[test]
fn client_ip_and_cidr_restrict_the_rule() {
    let rules = set(&["||cidr.example^$client=192.0.2.0/24"]);
    assert_eq!(
        verdict(&rules, "cidr.example", RecordType::A),
        RuleVerdict::Block
    );
    let other: IpAddr = "198.51.100.7".parse().expect("ip");
    assert_eq!(
        rules.evaluate(other, "cidr.example", RecordType::A),
        RuleVerdict::None
    );

    let exact = set(&["||exact.example^$client=192.0.2.9,2001:db8::/32"]);
    assert_eq!(
        verdict(&exact, "exact.example", RecordType::A),
        RuleVerdict::Block
    );
    let v6: IpAddr = "2001:db8::5".parse().expect("ip");
    assert_eq!(
        exact.evaluate(v6, "exact.example", RecordType::A),
        RuleVerdict::Block
    );
}

#[test]
fn denyallow_exempts_domains_and_subdomains() {
    let rules = set(&["||ads.example^$denyallow=ok.ads.example,other.example"]);
    assert_eq!(
        verdict(&rules, "ok.ads.example", RecordType::A),
        RuleVerdict::None
    );
    assert_eq!(
        verdict(&rules, "deep.ok.ads.example", RecordType::A),
        RuleVerdict::None
    );
    assert_eq!(
        verdict(&rules, "ads.example", RecordType::A),
        RuleVerdict::Block
    );
    assert_eq!(
        verdict(&rules, "other.example", RecordType::A),
        RuleVerdict::None
    );
}

#[test]
fn badfilter_cancels_only_the_equivalent_rule() {
    let cancelled = set(&["||bad.example^", "||bad.example^$badfilter"]);
    assert_eq!(
        verdict(&cancelled, "bad.example", RecordType::A),
        RuleVerdict::None
    );

    let differing = set(&[
        "||typed.example^$dnstype=A",
        "||typed.example^$dnstype=AAAA",
        "||typed.example^$dnstype=A,badfilter",
    ]);
    assert_eq!(
        verdict(&differing, "typed.example", RecordType::A),
        RuleVerdict::None
    );
    assert_eq!(
        verdict(&differing, "typed.example", RecordType::AAAA),
        RuleVerdict::Block
    );

    // Modifier order and duplicates do not change the identity.
    let reordered = set(&[
        "||order.example^$dnstype=AAAA|A,client=192.0.2.0/24",
        "||order.example^$client=192.0.2.0/24,dnstype=A|AAAA,badfilter",
    ]);
    assert_eq!(
        verdict(&reordered, "order.example", RecordType::A),
        RuleVerdict::None
    );
}

#[test]
fn disabled_rows_and_invalid_stored_rows_are_ignored() {
    let mut disabled = row(1, "||off.example^");
    disabled.enabled = false;
    let mut invalid = row(2, "not a hostname");
    invalid.enabled = true;
    let rules = compile(&[disabled, invalid, row(3, "||on.example^")]);
    assert_eq!(
        verdict(&rules, "off.example", RecordType::A),
        RuleVerdict::None
    );
    assert_eq!(
        verdict(&rules, "on.example", RecordType::A),
        RuleVerdict::Block
    );
}

#[test]
fn invalid_rules_are_rejected_with_a_reason() {
    let cases = [
        "",
        "   ",
        "not a hostname",
        "||bad host^",
        "/[unclosed/",
        "||x.example^$unknown",
        "||x.example^$dnstype=WAT",
        "||x.example^$client=nope",
        "||x.example^$client=10.0.0.0/99",
        "||x.example^$denyallow=bad host",
        "@@||x.example^$important",
        "@@||x.example^$denyallow=ok.example",
        "||x.example^$important=yes",
        "||x.example^$dnstype=A$dnstype=AAAA",
    ];
    for text in cases {
        assert!(
            validate_rule(text).is_err(),
            "`{text}` should have been rejected"
        );
    }
    assert!(validate_rule(&"a".repeat(1024)).is_err());
    assert!(validate_rule("||ok.example^$dnstype=A,AAAA,client=10.0.0.0/8").is_ok());
}

#[test]
fn query_names_are_normalized_and_invalid_names_match_nothing() {
    let rules = set(&[
        "||ads.example^$denyallow=ok.ads.example",
        "@@||allow.example^",
    ]);
    assert_eq!(
        verdict(&rules, "ADS.EXAMPLE.", RecordType::A),
        RuleVerdict::Block
    );
    assert_eq!(
        verdict(&rules, " OK.ADS.EXAMPLE. ", RecordType::A),
        RuleVerdict::None
    );
    assert_eq!(
        verdict(&rules, "ALLOW.EXAMPLE.", RecordType::A),
        RuleVerdict::Allow
    );
    assert_eq!(
        rules.evaluate_normalized(CLIENT, "ads.example", RecordType::A),
        RuleVerdict::Block
    );
    for bad in [
        "",
        ".",
        ".ads.example",
        "ads..example",
        "not a domain",
        "münchen.de",
    ] {
        assert_eq!(
            verdict(&rules, bad, RecordType::A),
            RuleVerdict::None,
            "{bad:?}"
        );
    }
}

#[test]
fn modifiers_apply_to_normalized_query_names() {
    let rules = set(&["||typed.example^$dnstype=A,client=192.0.2.0/24,denyallow=ok.typed.example"]);
    assert_eq!(
        verdict(&rules, "TYPED.EXAMPLE.", RecordType::A),
        RuleVerdict::Block
    );
    assert_eq!(
        verdict(&rules, "typed.example", RecordType::AAAA),
        RuleVerdict::None
    );
    assert_eq!(
        verdict(&rules, "OK.TYPED.EXAMPLE.", RecordType::A),
        RuleVerdict::None
    );
    let other: IpAddr = "198.51.100.7".parse().expect("ip");
    assert_eq!(
        rules.evaluate(other, "TYPED.EXAMPLE.", RecordType::A),
        RuleVerdict::None
    );
}
