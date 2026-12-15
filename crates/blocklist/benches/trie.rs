//! Criterion benchmark: domain-suffix lookup against 200k synthetic entries.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use ferrous_blocklist::{DomainTrie, Engine, Format};

const ENTRIES: usize = 200_000;
const HIT_INDEX: usize = 150_000;

fn synthetic_domain(i: usize) -> String {
    const TLDS: [&str; 4] = ["example", "test", "net", "org"];
    const SUBDOMAINS: [&str; 4] = ["ads", "track", "metrics", "cdn"];
    let tld = TLDS[i % TLDS.len()];
    let sub = SUBDOMAINS[(i / TLDS.len()) % SUBDOMAINS.len()];
    let shard = i % 997;
    match i % 3 {
        0 => format!("d{i}.{sub}{shard}.{tld}"),
        1 => format!("{sub}.d{i}.{shard}.{tld}"),
        _ => format!("d{i}.{shard}.{sub}.{tld}"),
    }
}

fn build_trie() -> DomainTrie {
    let mut trie = DomainTrie::new();
    for i in 0..ENTRIES {
        assert!(trie.insert(&synthetic_domain(i)), "duplicate at {i}");
    }
    trie
}

fn bench_lookup(c: &mut Criterion) {
    let trie = build_trie();
    let hit_apex = synthetic_domain(HIT_INDEX);
    let hit_deep = format!("a.b.c.{hit_apex}");
    let miss = String::from("clearly-absent.invalid");

    assert!(trie.contains(&hit_apex));
    assert!(trie.contains(&hit_deep));
    assert!(!trie.contains(&miss));

    c.bench_function("lookup/hit_apex", |b| {
        b.iter(|| black_box(&trie).contains(black_box(hit_apex.as_str())));
    });
    c.bench_function("lookup/hit_deep", |b| {
        b.iter(|| black_box(&trie).contains(black_box(hit_deep.as_str())));
    });
    c.bench_function("lookup/miss", |b| {
        b.iter(|| black_box(&trie).contains(black_box(miss.as_str())));
    });
}

fn pattern_engine() -> Engine {
    let mut engine = Engine::new();
    let rules: Vec<String> = (0..32)
        .map(|i| format!("/^tracker{i}\\.[a-z]+\\.example$/"))
        .collect();
    engine.load(Format::AdblockPlus, &rules.join("\n"));
    engine
}

fn bench_classify(c: &mut Criterion) {
    let engine = pattern_engine();
    let hit = String::from("tracker31.ads.example");
    let miss = String::from("unlisted.example");
    assert!(engine.is_blocked(&hit));
    assert!(!engine.is_blocked(&miss));

    c.bench_function("classify/regex_hit", |b| {
        b.iter(|| black_box(&engine).classify(black_box(hit.as_str())));
    });
    c.bench_function("classify/regex_miss", |b| {
        b.iter(|| black_box(&engine).classify(black_box(miss.as_str())));
    });
}

criterion_group!(benches, bench_lookup, bench_classify);
criterion_main!(benches);
