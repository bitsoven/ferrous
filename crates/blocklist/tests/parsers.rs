//! Format parser tests (RULES §5): every parser covers a normal entry, a
//! comment line, a malformed line, an empty file, and a real-world sample
//! pulled verbatim from the live list (see tests/fixtures/PROVENANCE.md).

use ferrous_blocklist::{Entry, Format, detect, parse, parse_adlists_file};

fn fixture(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("fixture {name}: {err}"))
}

fn domains(entries: &[Entry]) -> Vec<&str> {
    entries
        .iter()
        .filter_map(|entry| match entry {
            Entry::Domain(domain) => Some(domain.as_str()),
            _ => None,
        })
        .collect()
}

// ----------------------------------------------------------------- hosts ----

#[test]
fn hosts_normal_comment_and_malformed_lines() {
    let input = "\
# comment line
0.0.0.0 ads.example.com
0.0.0.0 tracker.example.net extra.example.org # inline comment
127.0.0.1 localhost
not-an-ip broken.example
0.0.0.0 bad..host
0.0.0.0 0.0.0.0
";
    let parsed = parse(Format::Hosts, input);

    assert_eq!(
        domains(&parsed.blocked),
        [
            "ads.example.com",
            "tracker.example.net",
            "extra.example.org"
        ]
    );
    assert!(parsed.allowed.is_empty());
    // `not-an-ip ...` is a bad IP; `0.0.0.0 bad..host` is a bad hostname.
    assert_eq!(parsed.skipped, 2);
}

#[test]
fn hosts_empty_file_yields_nothing() {
    let parsed = parse(Format::Hosts, "   \n\n# only a comment\n");
    assert!(parsed.is_empty());
    assert_eq!(parsed.skipped, 0);
}

#[test]
fn hosts_real_world_stevenblack_sample() {
    let input = fixture("stevenblack.hosts.sample");
    assert_eq!(detect(&input), Format::Hosts);

    let parsed = parse(Format::Auto, &input);

    assert!(parsed.blocked.len() >= 20, "got {}", parsed.blocked.len());
    assert!(parsed.blocked.contains(&Entry::Domain("2no.co".into())));
    assert!(
        parsed
            .blocked
            .contains(&Entry::Domain("logitechlogitechglobal.112.2o7.net".into()))
    );
    // Special localhost/broadcast mappings must never become blocks.
    for local in [
        "localhost",
        "localhost.localdomain",
        "broadcasthost",
        "0.0.0.0",
    ] {
        assert!(
            !parsed.blocked.contains(&Entry::Domain(local.into())),
            "{local} leaked into the block set"
        );
    }
    // `fe80::1%lo0 localhost` has a zone id and is counted as skipped, not fatal.
    assert!(parsed.skipped <= 2, "skipped {}", parsed.skipped);
}

// ----------------------------------------------------------- Adblock Plus ----

#[test]
fn abp_normal_comment_and_malformed_lines() {
    let input = "\
! comment line
[Adblock Plus]
||ads.example.com^
||more.example.com^$important
@@||trusted.example^
/ad[s0-9]+\\.example\\.net$/
||ad*.wild.example^
.tracker.example^
||cancelled.example^$badfilter
example.org##.ad-banner
|http://url-anchor.example/
||bad domain with spaces^
";
    let parsed = parse(Format::AdblockPlus, input);

    assert!(
        parsed
            .blocked
            .contains(&Entry::Domain("ads.example.com".into()))
    );
    assert!(
        parsed
            .blocked
            .contains(&Entry::Domain("more.example.com".into()))
    );
    assert!(
        parsed
            .blocked
            .contains(&Entry::Domain("tracker.example".into()))
    );
    assert!(
        parsed
            .blocked
            .contains(&Entry::Wildcard("ad*.wild.example".into()))
    );
    assert!(
        parsed
            .blocked
            .contains(&Entry::Regex("ad[s0-9]+\\.example\\.net$".into()))
    );
    assert_eq!(parsed.allowed, [Entry::Domain("trusted.example".into())]);
    // badfilter, element hiding, URL anchor and junk are skipped.
    assert_eq!(parsed.skipped, 4, "skipped: {:?}", parsed.skipped);
    assert!(
        !parsed
            .blocked
            .contains(&Entry::Domain("cancelled.example".into()))
    );
}

#[test]
fn abp_empty_file_yields_nothing() {
    let parsed = parse(Format::AdblockPlus, "\n! only a comment\n[Adblock Plus]\n");
    assert!(parsed.is_empty());
    assert_eq!(parsed.skipped, 0);
}

#[test]
fn abp_real_world_adguard_sample() {
    let input = fixture("adguard-dns-filter.txt.sample");
    assert_eq!(detect(&input), Format::AdblockPlus);

    let parsed = parse(Format::Auto, &input);

    assert!(
        parsed
            .blocked
            .contains(&Entry::Domain("bitmedia.io".into()))
    );
    assert!(
        parsed
            .blocked
            .contains(&Entry::Domain("adsrvmedia.adk2.co".into()))
    );
    assert!(
        parsed
            .blocked
            .contains(&Entry::Domain("doublepimp.com".into()))
    );
    assert!(
        parsed
            .blocked
            .iter()
            .any(|e| matches!(e, Entry::Wildcard(_)))
    );
    assert!(parsed.blocked.iter().any(|e| matches!(e, Entry::Regex(_))));
    assert!(
        parsed
            .allowed
            .contains(&Entry::Domain("ad.10010.com".into()))
    );
    assert!(
        !parsed
            .blocked
            .contains(&Entry::Domain("tn.porngo.xxx".into()))
    );
}

#[test]
fn abp_real_world_oisd_sample() {
    let input = fixture("oisd-small.txt.sample");
    assert_eq!(detect(&input), Format::AdblockPlus);

    let parsed = parse(Format::Auto, &input);

    assert!(parsed.blocked.len() >= 30, "got {}", parsed.blocked.len());
    assert!(parsed.blocked.contains(&Entry::Domain("0-02.net".into())));
    assert!(parsed.allowed.is_empty());
    assert_eq!(parsed.skipped, 0);
    // `[Adblock Plus]` is a header, never a domain.
    assert!(
        !parsed
            .blocked
            .contains(&Entry::Domain("[adblock plus]".into()))
    );
    assert!(domains(&parsed.blocked).iter().all(|d| !d.starts_with('[')));
}

// ---------------------------------------------------------- plain domains ----

#[test]
fn plain_normal_comment_and_malformed_lines() {
    let input = "\
# comment line
ads.example.com
sub.example.com # inline comment
*.wild.example
bad domain.com
not_a_domain!
";
    let parsed = parse(Format::PlainDomains, input);

    assert_eq!(
        parsed.blocked,
        [
            Entry::Domain("ads.example.com".into()),
            Entry::Domain("sub.example.com".into()),
            Entry::Wildcard("*.wild.example".into()),
        ]
    );
    assert!(parsed.allowed.is_empty());
    assert_eq!(parsed.skipped, 2);
}

#[test]
fn plain_empty_file_yields_nothing() {
    let parsed = parse(Format::PlainDomains, "");
    assert!(parsed.is_empty());
    assert_eq!(parsed.skipped, 0);
}

#[test]
fn plain_is_detected_from_bare_domains() {
    assert_eq!(
        detect("example.com\nads.example.net\n"),
        Format::PlainDomains
    );
}

// ------------------------------------------------- mixed hosts + ABP ----

#[test]
fn abp_parser_accepts_hosts_lines_and_hash_comments() {
    let input = "\
! header
[Adblock Plus]
# [163.com]
127.0.0.1 analytics.163.com
0.0.0.0 ads.example.com # inline
||abp.example^
";
    let parsed = parse(Format::AdblockPlus, input);

    assert!(
        parsed
            .blocked
            .contains(&Entry::Domain("analytics.163.com".into()))
    );
    assert!(
        parsed
            .blocked
            .contains(&Entry::Domain("ads.example.com".into()))
    );
    assert!(
        parsed
            .blocked
            .contains(&Entry::Domain("abp.example".into()))
    );
    assert_eq!(parsed.skipped, 0);
}

#[test]
fn hosts_parser_ignores_abp_header_lines() {
    let input = "! Title: compiled list\n[Adblock Plus]\n127.0.0.1 ads.example.com\n";
    let parsed = parse(Format::Hosts, input);

    assert_eq!(parsed.blocked, [Entry::Domain("ads.example.com".into())]);
    assert_eq!(parsed.skipped, 0);
}

#[test]
fn real_world_compiled_hosts_sample_under_abp_header() {
    let input = fixture("adguard-hostlist-compiled.sample");
    assert_eq!(detect(&input), Format::AdblockPlus);

    let parsed = parse(Format::Auto, &input);

    assert!(
        parsed
            .blocked
            .contains(&Entry::Domain("analytics.163.com".into()))
    );
    assert!(parsed.blocked.len() >= 10, "got {}", parsed.blocked.len());
    assert_eq!(parsed.skipped, 0);
    assert!(parsed.allowed.is_empty());
}

// ------------------------------------------------------------- adlists ----

#[test]
fn parses_pihole_adlists_file() {
    let urls = parse_adlists_file(&fixture("pihole-adlists.list"));
    assert_eq!(urls.len(), 3);
    assert!(urls[0].starts_with("https://raw.githubusercontent.com/StevenBlack/hosts/"));
    assert_eq!(urls[2], "https://small.oisd.nl/");
}

#[test]
fn adlists_ignores_non_url_lines() {
    let urls = parse_adlists_file("# c\nnot a url\nftp://x\nhttps://ok.example/list.txt\n");
    assert_eq!(urls, ["https://ok.example/list.txt"]);
}
