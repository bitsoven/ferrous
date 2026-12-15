use std::collections::HashSet;

use super::DomainTrie;

const BLOCKED: &str = "doubleclick.net";

fn trie_with(entries: &[&str]) -> DomainTrie {
    let mut trie = DomainTrie::new();
    for &entry in entries {
        assert!(trie.insert(entry), "should insert {entry}");
    }
    trie
}

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005);
        self.0 = self.0.wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() as usize) % bound
    }
}

fn random_label(rng: &mut Lcg) -> String {
    let word = ["ads", "track", "cdn", "metrics", "a-b", "x_y"][rng.below(6)];
    format!("{word}{}", rng.below(50))
}

fn random_domain(rng: &mut Lcg, index: usize) -> String {
    let tld = ["com", "net", "org", "example", "test"][rng.below(5)];
    let mut labels = vec![format!("d{index}"), tld.to_string()];
    for _ in 0..rng.below(3) {
        labels.push(random_label(rng));
    }
    labels.join(".")
}

fn reference_contains(reference: &HashSet<String>, query: &str) -> bool {
    let lowered = query.trim_end_matches('.').to_ascii_lowercase();
    let mut suffix = lowered.as_str();
    loop {
        if reference.contains(suffix) {
            return true;
        }
        match suffix.split_once('.') {
            Some((_, rest)) if !rest.is_empty() => suffix = rest,
            _ => return false,
        }
    }
}

#[test]
fn empty_trie_matches_nothing() {
    let trie = DomainTrie::new();
    assert!(trie.is_empty());
    assert_eq!(trie.len(), 0);
    assert_eq!(trie.memory_bytes(), 0);
    assert!(!trie.contains(BLOCKED));
    assert!(!trie.contains(""));
    assert!(!trie.contains("."));
    let default = DomainTrie::default();
    assert!(default.is_empty());
    assert!(!default.contains("example.com"));
}

#[test]
fn exact_subdomain_and_deep_subdomain_match() {
    let trie = trie_with(&[BLOCKED]);
    assert!(trie.contains(BLOCKED));
    assert_eq!(trie.len(), 1);
    assert!(!trie.is_empty());
    assert!(trie.contains("a.doubleclick.net"));
    assert!(trie.contains("a.b.c.doubleclick.net"));
    assert!(trie.contains("a.b.c.d.e.f.g.h.doubleclick.net"));
}

#[test]
fn partial_labels_and_false_prefixes_do_not_match() {
    let trie = trie_with(&[BLOCKED]);
    assert!(!trie.contains("notdoubleclick.net"));
    assert!(!trie.contains("doubleclick.net.evil.com"));
    assert!(!trie.contains("doubleclick.network"));
    assert!(!trie.contains("doubleclick.ne"));
    assert!(!trie.contains("xdoubleclick.net"));
}

#[test]
fn lookup_is_ascii_case_insensitive_with_one_trailing_dot() {
    let trie = trie_with(&[BLOCKED]);
    assert!(trie.contains("DOUBLECLICK.NET"));
    assert!(trie.contains("A.b.DoubleClick.Net."));
    assert!(trie.contains("a.b.doubleclick.net."));
    // A second trailing dot leaves an empty label and does not match.
    assert!(!trie.contains("doubleclick.net.."));
}

#[test]
fn insert_handles_duplicates_and_later_parents() {
    let mut trie = trie_with(&["a.b.example"]);
    assert!(!trie.insert("a.b.example"));
    assert_eq!(trie.len(), 1);
    assert!(!trie.contains("example"));
    assert!(trie.insert("b.example"));
    assert_eq!(trie.len(), 2);
    assert!(trie.contains("b.example"));
    assert!(trie.contains("x.b.example"));
    assert!(!trie.contains("example"));
}

#[test]
fn invalid_domains_are_rejected() {
    let mut trie = DomainTrie::new();
    for bad in [
        "",
        ".",
        "..",
        ".example.com",
        "example.com.",
        "a..b",
        "UPPER.example",
    ] {
        assert!(!trie.insert(bad), "should reject {bad:?}");
    }
    for bad in ["bad!char.example", "space here.example", "héllo.example"] {
        assert!(!trie.insert(bad), "should reject {bad:?}");
    }
    assert!(trie.is_empty());
    assert_eq!(trie.len(), 0);
    assert_eq!(trie.memory_bytes(), 0);
    assert!(!trie.contains("example.com"));
}

#[test]
fn allowed_characters_and_length_limits() {
    let mut trie = DomainTrie::new();
    assert!(trie.insert("a-b_c0.example"));
    assert!(trie.contains("A-B_C0.EXAMPLE."));
    let label63 = "a".repeat(63);
    let domain253 = format!("{label63}.{label63}.{label63}.{}", "b".repeat(61));
    assert_eq!(domain253.len(), 253);
    assert!(trie.insert(&domain253));
    assert!(trie.contains(&domain253));
    let label64 = "a".repeat(64);
    let domain254 = format!("{label63}.{label63}.{label63}.{}", "b".repeat(62));
    assert_eq!(domain254.len(), 254);
    assert!(!trie.insert(&label64));
    assert!(!trie.insert(&format!("{label64}.com")));
    assert!(!trie.insert(&domain254));
    assert_eq!(trie.len(), 2);
}

#[test]
fn malformed_lookups_never_panic() {
    let trie = trie_with(&[BLOCKED]);
    let long_label = "a".repeat(64);
    let deep = format!("{}a.b.{BLOCKED}", "a.".repeat(500));
    for query in ["", ".", "..", "münchen.example", "doubleclick.\0net"] {
        assert!(!trie.contains(query), "should not match {query:?}");
    }
    assert!(!trie.contains(&long_label));
    assert!(trie.contains("a\0b.doubleclick.net"));
    assert!(trie.contains(".doubleclick.net"));
    assert!(trie.contains(&deep));
    assert!(trie.contains(&format!("{long_label}.{BLOCKED}")));
}

#[test]
fn memory_bytes_grows_when_populated() {
    let mut trie = DomainTrie::new();
    assert_eq!(trie.memory_bytes(), 0);
    assert!(trie.insert(BLOCKED));
    let after_insert = trie.memory_bytes();
    assert!(after_insert > 0);
    assert!(!trie.insert(BLOCKED));
    assert_eq!(trie.memory_bytes(), after_insert);
}

#[test]
fn randomized_ten_thousand_entries_match_reference() {
    let mut rng = Lcg(0x5eed_cafe_f00d_1234);
    let mut trie = DomainTrie::new();
    let mut reference = HashSet::new();
    let mut domains = Vec::new();
    for i in 0..10_000 {
        let domain = random_domain(&mut rng, i);
        assert!(reference.insert(domain.clone()));
        assert!(trie.insert(&domain));
        assert!(!trie.insert(&domain));
        domains.push(domain);
    }
    assert_eq!(trie.len(), 10_000);
    assert_eq!(trie.len(), reference.len());
    assert!(trie.memory_bytes() > 0);
    for round in 0..2_000 {
        let stored = &domains[rng.below(domains.len())];
        let query = match round % 4 {
            0 => stored.clone(),
            1 => format!("a.b.c.{stored}."),
            2 => format!("NOT-{stored}"),
            _ => format!("{}.{stored}.evil.example", random_label(&mut rng)),
        };
        let query = if round % 8 == 1 {
            query.to_ascii_uppercase()
        } else {
            query
        };
        assert_eq!(
            trie.contains(&query),
            reference_contains(&reference, &query),
            "query {query}"
        );
        assert!(trie.contains(&format!("sub.{stored}")));
    }
}
