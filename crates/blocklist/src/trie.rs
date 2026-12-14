//! Domain-suffix trie: matches a name or any parent domain on a label boundary.
//! Labels sit reversed in a byte arena; children are sorted for allocation-free binary search.

/// Maximum DNS name length in presentation form, without the trailing dot.
const MAX_DOMAIN_LEN: usize = 253;
/// Maximum length of a single DNS label.
const MAX_LABEL_LEN: usize = 63;

#[derive(Debug, Default)]
pub struct DomainTrie {
    nodes: Vec<Node>,
    labels: Vec<u8>,
    len: usize,
}

#[derive(Debug, Default)]
struct Node {
    terminal: bool,
    children: Vec<Child>,
}

#[derive(Debug)]
struct Child {
    label_start: u32,
    node: u32,
    label_len: u8,
}

impl DomainTrie {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a normalized lowercase ASCII domain.
    /// Returns true if newly inserted, false if duplicate or invalid (empty label, label > 63,
    /// total > 253, chars outside `a-z 0-9 - _`).
    pub fn insert(&mut self, domain: &str) -> bool {
        if !is_valid_domain(domain) {
            return false;
        }
        let nodes_needed = self
            .nodes
            .len()
            .saturating_add(domain.split('.').count() + 1);
        let fits = nodes_needed <= u32::MAX as usize
            && self.labels.len().saturating_add(domain.len()) <= u32::MAX as usize;
        if !fits {
            return false;
        }
        if self.nodes.is_empty() {
            self.nodes.push(Node::default());
        }

        let mut node_idx = 0u32;
        for label in domain.rsplit('.') {
            node_idx = match self.find_child(node_idx, label.as_bytes()) {
                Some(next) => next,
                None => self.add_child(node_idx, label.as_bytes()),
            };
        }
        let Some(node) = self.nodes.get_mut(node_idx as usize) else {
            return false;
        };
        if node.terminal {
            return false;
        }
        node.terminal = true;
        self.len += 1;
        true
    }

    /// True if `domain` or any parent suffix at a label boundary is in the trie.
    /// ASCII case-insensitive; tolerates one trailing dot; never allocates.
    pub fn contains(&self, domain: &str) -> bool {
        let domain = match domain.strip_suffix('.') {
            Some(stripped) => stripped,
            None => domain,
        };
        let mut node_idx = 0u32;
        for label in domain.rsplit('.') {
            let Some(next) = self.find_child(node_idx, label.as_bytes()) else {
                return false;
            };
            node_idx = next;
            if self
                .nodes
                .get(node_idx as usize)
                .is_some_and(|n| n.terminal)
            {
                return true;
            }
        }
        false
    }

    /// Number of unique stored domains.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Approximate heap bytes: node arena, child buffers and label arena.
    pub fn memory_bytes(&self) -> usize {
        let nodes = self.nodes.capacity() * size_of::<Node>();
        let children: usize = self
            .nodes
            .iter()
            .map(|node| node.children.capacity() * size_of::<Child>())
            .sum();
        nodes + children + self.labels.capacity()
    }

    /// Appends a new leaf node for `label` under `parent` and returns its index.
    fn add_child(&mut self, parent: u32, label: &[u8]) -> u32 {
        let label_start = self.labels.len() as u32;
        let label_len = label.len() as u8; // validated: 1..=MAX_LABEL_LEN
        self.labels.extend_from_slice(label);

        let new_idx = self.nodes.len() as u32;
        self.nodes.push(Node::default());

        let labels = &self.labels;
        let children = &mut self.nodes[parent as usize].children;
        let pos = children.partition_point(|child| child_label(labels, child) < label);
        children.insert(
            pos,
            Child {
                label_start,
                node: new_idx,
                label_len,
            },
        );
        new_idx
    }

    /// Finds a child by label, comparing ASCII case-insensitively without allocating.
    fn find_child(&self, node_idx: u32, label: &[u8]) -> Option<u32> {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return None;
        }
        let mut lowered = [0u8; MAX_LABEL_LEN];
        for (dst, src) in lowered.iter_mut().zip(label) {
            *dst = src.to_ascii_lowercase();
        }
        let needle = lowered.get(..label.len())?;
        let children = &self.nodes.get(node_idx as usize)?.children;
        let pos = children
            .binary_search_by(|child| child_label(&self.labels, child).cmp(needle))
            .ok()?;
        children.get(pos).map(|child| child.node)
    }
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_LEN {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_LEN
            && label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
    })
}

fn child_label<'a>(labels: &'a [u8], child: &Child) -> &'a [u8] {
    let start = child.label_start as usize;
    let end = start + usize::from(child.label_len);
    &labels[start..end]
}

#[cfg(test)]
mod tests {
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
}
