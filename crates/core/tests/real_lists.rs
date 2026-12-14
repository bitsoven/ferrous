//! Exit-criterion harness against the live lists. Ignored by default because it
//! downloads ~14 MB from the network; run with:
//!
//!   cargo test -p ferrous-core --test real_lists -- --ignored --nocapture
//!
//! It reports classification of the committed 500 known-ad / 500 known-clean
//! sets (crates/blocklist/tests/fixtures). Matching Pi-hole's own result for
//! the same lists still needs a Pi-hole run; this test proves our side of it.

use std::path::PathBuf;
use std::time::Duration;

use ferrous_blocklist::{DEFAULT_BUNDLE, Engine, Verdict, detect, parse};

fn fixture_lines(name: &str) -> Vec<String> {
    let path: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../blocklist/tests/fixtures")
        .join(name);
    let text = std::fs::read_to_string(&path).expect("fixture readable");
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

#[tokio::test]
#[ignore = "downloads the live blocklists (~14 MB) and needs network"]
async fn real_lists_classify_known_ad_and_clean_sets() {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent(concat!("ferrous-test/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("http client");

    let mut engine = Engine::new();
    for list in DEFAULT_BUNDLE {
        let text = client
            .get(list.url)
            .send()
            .await
            .unwrap_or_else(|err| panic!("fetch {}: {err}", list.url))
            .text()
            .await
            .expect("body");
        let format = detect(&text);
        let parsed = parse(format, &text);
        println!(
            "{:<26} format={format:?} blocked={} allowed={} skipped={}",
            list.name,
            parsed.blocked.len(),
            parsed.allowed.len(),
            parsed.skipped
        );
        engine.add_parsed(parsed);
    }
    println!(
        "engine: blocked={} allowed={} bad_regex={}",
        engine.blocked_count(),
        engine.allowed_count(),
        engine.bad_regex_count()
    );

    let ads = fixture_lines("known_ad_500.txt");
    let clean = fixture_lines("known_clean_500.txt");
    assert_eq!(ads.len(), 500);
    assert_eq!(clean.len(), 500);

    let ads_blocked = ads
        .iter()
        .filter(|domain| engine.classify(domain) == Verdict::Blocked)
        .count();
    let ads_other: Vec<&String> = ads
        .iter()
        .filter(|domain| engine.classify(domain) != Verdict::Blocked)
        .collect();
    let clean_flagged: Vec<&String> = clean
        .iter()
        .filter(|domain| engine.classify(domain) == Verdict::Blocked)
        .collect();

    println!("known_ad_500 blocked: {ads_blocked}/500");
    println!("known_ad_500 not blocked: {ads_other:?}");
    println!(
        "known_clean_500 blocked (false positives): {}",
        clean_flagged.len()
    );
    println!("false positives: {clean_flagged:?}");

    // The ad set was drawn from the AdGuard filter, so the union must block them
    // unless a list's @@ exception allows them.
    assert!(
        ads_blocked >= 495,
        "expected the union to block nearly all known ads, got {ads_blocked}/500"
    );
    assert!(
        clean_flagged.is_empty(),
        "clean domains must not be blocked: {clean_flagged:?}"
    );
}
