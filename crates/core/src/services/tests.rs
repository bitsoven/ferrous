use std::collections::HashSet;

use ferrous_blocklist::Verdict;

use super::*;

#[test]
fn catalog_is_substantial_and_has_unique_ids() {
    let services = catalog();
    assert!(
        services.len() >= 70,
        "expected AdGuard Home sized catalog, got {}",
        services.len()
    );
    let ids: HashSet<&str> = services.iter().map(|service| service.id.as_str()).collect();
    assert_eq!(ids.len(), services.len(), "service ids must be unique");
    for id in [
        "tiktok",
        "youtube",
        "facebook",
        "instagram",
        "twitter",
        "snapchat",
        "discord",
        "telegram",
        "whatsapp",
        "signal",
        "reddit",
        "pinterest",
        "twitch",
        "netflix",
        "disneyplus",
        "amazon_streaming",
        "spotify",
        "roblox",
        "minecraft",
        "steam",
        "epic_games",
    ] {
        assert!(find(id).is_some(), "missing catalog service {id}");
    }
}

#[test]
fn catalog_entries_are_populated() {
    let categories: HashSet<&str> = catalog()
        .iter()
        .map(|service| service.category.as_str())
        .collect();
    assert!(categories.len() >= 8, "categories: {categories:?}");
    for service in catalog() {
        assert!(!service.id.trim().is_empty());
        assert!(!service.name.trim().is_empty());
        assert!(!service.category.trim().is_empty());
        assert!(
            service
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        );
        assert!(!service.rules.is_empty(), "{} has no rules", service.id);
        assert_eq!(service.domain_count, service.rules.len());
    }
}

#[test]
fn every_service_rule_compiles() {
    for service in catalog() {
        let mut engine = ferrous_blocklist::Engine::new();
        let report = engine.load(
            ferrous_blocklist::Format::AdblockPlus,
            &service.rules.join("\n"),
        );
        assert_eq!(report.bad_regex, 0, "{} has bad regex", service.id);
        assert_eq!(report.skipped, 0, "{} has skipped rules", service.id);
        assert!(report.duplicates == 0, "{} has duplicate rules", service.id);
        assert!(
            report.blocked + report.duplicates > 0,
            "{} compiled no rules",
            service.id
        );
        assert_eq!(engine.bad_regex_count(), 0, "{}", service.id);
    }
}

#[test]
fn catalog_is_sorted_by_category_name_and_id() {
    for pair in catalog().windows(2) {
        let left = (&pair[0].category, &pair[0].name, &pair[0].id);
        let right = (&pair[1].category, &pair[1].name, &pair[1].id);
        assert!(left < right, "catalog out of order: {left:?} >= {right:?}");
    }
}

#[test]
fn representative_domains_match() {
    let tiktok = find("tiktok").expect("tiktok").compile();
    assert_eq!(tiktok.classify("tiktok.com"), Verdict::Blocked);
    assert_eq!(tiktok.classify("www.tiktok.com"), Verdict::Blocked);
    assert_eq!(tiktok.classify("example.com"), Verdict::Unlisted);

    let youtube = find("youtube").expect("youtube").compile();
    assert_eq!(youtube.classify("youtube.com"), Verdict::Blocked);
    assert_eq!(youtube.classify("googlevideo.com"), Verdict::Blocked);

    let discord = find("discord").expect("discord").compile();
    assert_eq!(discord.classify("discord.com"), Verdict::Blocked);
    assert_eq!(discord.classify("discord.gg"), Verdict::Blocked);
}

#[test]
fn cached_catalog_engine_is_reused_and_matches_fresh_compile() {
    let service = find("tiktok").expect("tiktok");
    let first = service.compiled();
    let second = service.compiled();
    assert!(
        std::sync::Arc::ptr_eq(first, second),
        "catalog engine must compile once"
    );
    let fresh = service.compile();
    for query in ["tiktok.com", "www.tiktok.com", "example.com", "TRACKER.com"] {
        assert_eq!(first.classify(query), fresh.classify(query), "{query}");
    }
}

#[test]
fn snapshot_reuses_catalog_engines_across_syncs() {
    let store = Store::open(None).expect("in-memory store");
    store
        .add_service_block("tiktok", None)
        .expect("enable service");
    let first = snapshot(&store).expect("snapshot");
    let second = snapshot(&store).expect("snapshot");
    let cached = find("tiktok").expect("tiktok").compiled();

    assert_eq!(first.matchers.len(), 1);
    assert!(std::sync::Arc::ptr_eq(&first.matchers[0].engine, cached));
    assert!(std::sync::Arc::ptr_eq(
        &first.matchers[0].engine,
        &second.matchers[0].engine
    ));
    assert_eq!(
        first.matchers[0].engine.classify("tiktok.com"),
        Verdict::Blocked
    );
}
