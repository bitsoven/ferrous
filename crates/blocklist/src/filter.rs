//! The matcher: compiled block/allow rules and the classification verdict.

use regex::{Regex, RegexBuilder};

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

/// A compiled regex plus the source needed to rebuild it from a snapshot.
#[derive(Debug)]
struct Pattern {
    source: String,
    regex: Regex,
}

/// The compiled blocklist and allowlist.
#[derive(Debug, Default)]
pub struct Engine {
    block: DomainTrie,
    allow: DomainTrie,
    block_patterns: Vec<Pattern>,
    allow_patterns: Vec<Pattern>,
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
        report.allowed > 0
    }

    /// Classifies a domain. Allowlist matches always win over block matches.
    pub fn classify(&self, domain: &str) -> Verdict {
        let Some(domain) = normalize(domain) else {
            return Verdict::Unlisted;
        };
        let domain: &str = &domain;

        if self.allow.contains(domain) || self.matches(&self.allow_patterns, domain) {
            return Verdict::Allowed;
        }
        if self.block.contains(domain) || self.matches(&self.block_patterns, domain) {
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

    fn matches(&self, patterns: &[Pattern], domain: &str) -> bool {
        patterns
            .iter()
            .any(|pattern| pattern.regex.is_match(domain))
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
        let Some(compiled) = compile(source) else {
            report.bad_regex += 1;
            return;
        };
        let patterns = if allow {
            &mut self.allow_patterns
        } else {
            &mut self.block_patterns
        };
        patterns.push(Pattern {
            source: source.to_string(),
            regex: compiled,
        });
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
}
