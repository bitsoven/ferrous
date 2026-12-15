//! The matcher: compiled block/allow rules and the classification verdict.

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

use crate::format::{Entry, Format, Parsed, parse};
use crate::lines::normalize;
use crate::trie::DomainTrie;

pub(crate) mod snapshot;

/// Cap on the compiled size of a single rule regex. The `regex` crate is
/// linear-time, so this only bounds memory against a hostile pattern.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Result of classifying one domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Matches no list; forward it.
    Unlisted,
    /// Matches the allowlist, even if a block rule also matches.
    Allowed,
    /// Matches a block rule.
    Blocked,
}

/// What one list load added to the [`Engine`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LoadReport {
    pub blocked: usize,
    pub allowed: usize,
    /// Malformed or unsupported lines.
    pub skipped: usize,
    /// Rules that duplicated an existing entry.
    pub duplicates: usize,
    /// Regex rules that failed to compile and were dropped.
    pub bad_regex: usize,
}

/// Regex pattern sources plus their compiled set, rebuilt after bulk loads.
#[derive(Debug, Default)]
struct PatternSet {
    sources: Vec<String>,
    compiled: RegexSet,
}

impl PatternSet {
    fn len(&self) -> usize {
        self.sources.len()
    }

    fn is_match(&self, domain: &str) -> bool {
        !self.sources.is_empty() && self.compiled.is_match(domain)
    }

    fn rebuild(&mut self) -> std::result::Result<(), regex::Error> {
        if self.sources.is_empty() {
            self.compiled = RegexSet::empty();
            return Ok(());
        }
        // Individual patterns are validated with `compile` at REGEX_SIZE_LIMIT;
        // the set's budget covers their sum so combining cannot reject them.
        let limit = REGEX_SIZE_LIMIT
            .saturating_mul(self.sources.len())
            .saturating_add(REGEX_SIZE_LIMIT);
        self.compiled = RegexSetBuilder::new(&self.sources)
            .case_insensitive(true)
            .size_limit(limit)
            .build()?;
        Ok(())
    }
}

/// The compiled blocklist and allowlist.
#[derive(Debug, Default)]
pub struct Engine {
    block: DomainTrie,
    allow: DomainTrie,
    block_patterns: PatternSet,
    allow_patterns: PatternSet,
    bad_regex: usize,
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Serializes this compiled engine into a versioned binary snapshot.
    pub fn snapshot(&self) -> Vec<u8> {
        snapshot::encode(self)
    }

    /// Restores an engine from bytes produced by [`Engine::snapshot`].
    pub fn from_snapshot(bytes: &[u8]) -> crate::error::Result<Engine> {
        snapshot::decode(bytes)
    }

    /// Parses `input` and adds its rules.
    pub fn load(&mut self, format: Format, input: &str) -> LoadReport {
        let parsed = parse(format, input);
        self.add_parsed(parsed)
    }

    pub fn add_parsed(&mut self, parsed: Parsed) -> LoadReport {
        let mut report = LoadReport {
            skipped: parsed.skipped,
            ..LoadReport::default()
        };

        for entry in parsed.blocked {
            self.add_entry(entry, false, &mut report);
        }
        for entry in parsed.allowed {
            self.add_entry(entry, true, &mut report);
        }
        self.bad_regex = self.bad_regex.saturating_add(report.bad_regex);
        self.rebuild_patterns();
        report
    }

    /// Adds one allowlist pattern (config `allowlist`): an exact domain, which
    /// also covers its subdomains, or a `*` wildcard hostname.
    pub fn add_allow_pattern(&mut self, pattern: &str) -> bool {
        let cleaned = pattern
            .trim()
            .trim_start_matches("||")
            .trim_end_matches('^');
        let entry = if cleaned.contains('*') {
            match crate::format::normalize_wildcard(cleaned) {
                Some(wildcard) => Entry::Wildcard(wildcard),
                None => return false,
            }
        } else {
            match normalize(cleaned) {
                Some(domain) => Entry::Domain(domain.into_owned()),
                None => return false,
            }
        };

        let mut report = LoadReport::default();
        self.add_entry(entry, true, &mut report);
        self.rebuild_patterns();
        report.allowed > 0
    }

    /// Classifies a domain. Allowlist matches always win over block matches.
    pub fn classify(&self, domain: &str) -> Verdict {
        let Some(domain) = normalize(domain) else {
            return Verdict::Unlisted;
        };
        self.classify_normalized(&domain)
    }

    /// Classifies a canonical domain (lowercase, no trailing dot, as returned
    /// by [`crate::lines::normalize`]) without normalizing or validating again.
    /// Allowlist matches always win over block matches.
    pub fn classify_normalized(&self, domain: &str) -> Verdict {
        if self.allow.contains(domain) || self.allow_patterns.is_match(domain) {
            return Verdict::Allowed;
        }
        if self.block.contains(domain) || self.block_patterns.is_match(domain) {
            return Verdict::Blocked;
        }
        Verdict::Unlisted
    }

    pub fn is_blocked(&self, domain: &str) -> bool {
        self.classify(domain) == Verdict::Blocked
    }

    pub fn blocked_count(&self) -> usize {
        self.block.len() + self.block_patterns.len()
    }

    pub fn allowed_count(&self) -> usize {
        self.allow.len() + self.allow_patterns.len()
    }

    pub fn bad_regex_count(&self) -> usize {
        self.bad_regex
    }

    // Kept in one place because both mutating entry points must rebuild the
    // sets after their bulk additions. Every source already passed `compile`
    // with the same syntax/size limits, and the set budget covers their sum,
    // so a rebuild failure is unreachable for validated sources.
    fn rebuild_patterns(&mut self) {
        self.block_patterns
            .rebuild()
            .expect("validated block patterns compile as a set");
        self.allow_patterns
            .rebuild()
            .expect("validated allow patterns compile as a set");
    }

    fn add_entry(&mut self, entry: Entry, allow: bool, report: &mut LoadReport) {
        match entry {
            Entry::Domain(domain) => {
                let trie = if allow {
                    &mut self.allow
                } else {
                    &mut self.block
                };
                if trie.insert(&domain) {
                    bump(report, allow);
                } else {
                    report.duplicates += 1;
                }
            }
            Entry::Wildcard(pattern) => {
                let source = format!("^(?:.+\\.)?{}", glob_body(&pattern));
                self.add_regex(&source, allow, report);
            }
            Entry::Regex(source) => self.add_regex(&source, allow, report),
        }
    }

    fn add_regex(&mut self, source: &str, allow: bool, report: &mut LoadReport) {
        if compile(source).is_none() {
            report.bad_regex += 1;
            return;
        }
        let patterns = if allow {
            &mut self.allow_patterns
        } else {
            &mut self.block_patterns
        };
        patterns.sources.push(source.to_string());
        bump(report, allow);
    }
}

fn bump(report: &mut LoadReport, allow: bool) {
    if allow {
        report.allowed += 1;
    } else {
        report.blocked += 1;
    }
}

fn compile(source: &str) -> Option<Regex> {
    RegexBuilder::new(source)
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
}

/// Converts a validated `*` hostname pattern into a regex body (without anchors).
fn glob_body(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() * 2);
    for ch in pattern.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '.' => out.push_str("\\."),
            c => out.push(c),
        }
    }
    out.push('$');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_escapes_dots_and_expands_star() {
        assert_eq!(glob_body("ad*.example.com"), "ad.*\\.example\\.com$");
        assert_eq!(glob_body("*.trusted.org"), ".*\\.trusted\\.org$");
    }

    #[test]
    fn invalid_regex_is_counted_not_panicked() {
        let mut engine = Engine::new();
        let report = engine.load(Format::AdblockPlus, "/[unclosed/\n");
        assert_eq!(report.bad_regex, 1);
        assert_eq!(engine.bad_regex_count(), 1);
    }

    #[test]
    fn validated_patterns_survive_a_bad_regex_neighbour() {
        let mut engine = Engine::new();
        let report = engine.load(
            Format::AdblockPlus,
            concat!(
                "/^one\\.example$/\n",
                "/[unclosed/\n",
                "/^two\\.example$/\n",
                "@@/^ok\\.example$/\n",
            ),
        );
        assert_eq!(report.blocked, 2);
        assert_eq!(report.allowed, 1);
        assert_eq!(report.bad_regex, 1);
        assert_eq!(engine.blocked_count(), 2);
        assert_eq!(engine.allowed_count(), 1);
        assert_eq!(engine.classify("one.example"), Verdict::Blocked);
        assert_eq!(engine.classify("two.example"), Verdict::Blocked);
        assert_eq!(engine.classify("ok.example"), Verdict::Allowed);
        assert_eq!(engine.classify("nope.example"), Verdict::Unlisted);
    }

    #[test]
    fn classify_normalized_matches_classify() {
        let mut engine = Engine::new();
        engine.load(
            Format::AdblockPlus,
            "||example.com^\n||ad*.wild.example^\n@@||ok.example.com^\n",
        );
        for raw in [
            "example.com",
            "EXAMPLE.COM.",
            "ok.example.com",
            "OK.EXAMPLE.COM.",
            "ad1.wild.example",
            "AD1.WILD.EXAMPLE.",
            "clean.example",
        ] {
            let canonical = normalize(raw).expect("valid query");
            assert_eq!(engine.classify(raw), engine.classify_normalized(&canonical));
        }
        for bad in [
            "",
            ".",
            ".example.com",
            "a..b",
            "not a domain",
            "münchen.de",
        ] {
            assert_eq!(engine.classify(bad), Verdict::Unlisted);
            assert!(normalize(bad).is_none());
        }
    }
}
