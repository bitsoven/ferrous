//! Blocklist format parsers: hosts-file, Adblock-Plus syntax, plain domain list.
//!
//! All three share [`crate::lines::Lines`] for reading and tokenizing. Only the
//! interpretation of a line differs. A bad line is counted in `skipped` and
//! never fails the whole list (RULES §3, §10).

use crate::error::{Error, Result};
use crate::lines::{Lines, normalize_domain};

/// Recognised list formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    /// Sniff the format from the file contents.
    #[default]
    Auto,
    /// `/etc/hosts` style: `0.0.0.0 domain` (optional inline `# comment`).
    Hosts,
    /// Adblock Plus syntax: `||domain^`, `@@||domain^`, `/regex/`, `*` wildcards.
    AdblockPlus,
    /// One bare domain per line, `#` comments.
    PlainDomains,
}

impl Format {
    pub fn parse_name(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "hosts" => Ok(Self::Hosts),
            "abp" | "adblock" | "adblockplus" => Ok(Self::AdblockPlus),
            "plain" | "domains" => Ok(Self::PlainDomains),
            other => Err(Error::UnknownFormat(other.to_string())),
        }
    }
}

/// One parsed rule, before it is compiled or inserted into the matcher.
///
/// This is the "one internal representation" every format lowers into: an exact
/// domain (matched with all subdomains via the trie), a `*` hostname wildcard,
/// or a regular expression for ABP-syntax edge cases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Domain(String),
    Wildcard(String),
    Regex(String),
}

/// Result of parsing one list.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub blocked: Vec<Entry>,
    pub allowed: Vec<Entry>,
    /// Malformed or unsupported lines (element-hiding rules, bad hostnames, ...).
    pub skipped: usize,
}

impl Parsed {
    pub fn is_empty(&self) -> bool {
        self.blocked.is_empty() && self.allowed.is_empty()
    }
}

/// Parses `input` in the given format. `Format::Auto` sniffs first.
pub fn parse(format: Format, input: &str) -> Parsed {
    let resolved = if format == Format::Auto {
        detect(input)
    } else {
        format
    };

    match resolved {
        Format::Hosts => parse_hosts(input),
        Format::AdblockPlus => parse_abp(input),
        Format::PlainDomains | Format::Auto => parse_plain(input),
    }
}

/// Sniffs the format from the first meaningful line.
pub fn detect(input: &str) -> Format {
    for line in Lines::new(input) {
        let text = line.text;
        if text.starts_with('#') {
            continue;
        }
        if text.starts_with('!')
            || text.starts_with('[')
            || text.starts_with('|')
            || text.starts_with("@@")
            || text.starts_with('/')
        {
            return Format::AdblockPlus;
        }
        let mut words = text.split_whitespace();
        if let (Some(first), Some(_second)) = (words.next(), words.next())
            && first.parse::<std::net::IpAddr>().is_ok()
        {
            return Format::Hosts;
        }
        return Format::PlainDomains;
    }
    Format::PlainDomains
}

/// Parses a Pi-hole `adlists.list`: one URL per line, `#` comments and blank
/// lines allowed. Anything that is not an http(s) URL is ignored.
pub fn parse_adlists_file(input: &str) -> Vec<String> {
    Lines::new(input)
        .filter_map(|line| {
            let url = line.before('#');
            (url.starts_with("http://") || url.starts_with("https://")).then(|| url.to_string())
        })
        .collect()
}

// ---------------------------------------------------------------- hosts ----

/// Hostnames that appear in every hosts file and must never become blocks.
const LOCAL_NAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "loopback",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
];

fn parse_hosts(input: &str) -> Parsed {
    let mut parsed = Parsed::default();

    for line in Lines::new(input) {
        // Hosts lists compiled under an ABP header keep `!` / `[Adblock Plus]`
        // lines; they are headers, never entries.
        if line.text.starts_with('!') || line.text.starts_with('[') {
            continue;
        }
        let content = line.before('#');
        if content.is_empty() {
            continue;
        }
        parse_hosts_line(content, &mut parsed);
    }

    parsed
}

fn parse_hosts_line(content: &str, parsed: &mut Parsed) {
    let mut words = content.split_whitespace();
    let Some(ip_text) = words.next() else {
        return;
    };
    let Ok(ip) = ip_text.parse::<std::net::IpAddr>() else {
        parsed.skipped += 1;
        return;
    };

    let hosts: Vec<&str> = words.collect();
    if hosts.is_empty() {
        parsed.skipped += 1;
        return;
    }

    let canonical_ip = ip.to_string();
    let mut bad = false;
    for host in hosts {
        if LOCAL_NAMES.contains(&host.to_ascii_lowercase().as_str()) {
            continue;
        }
        if host == canonical_ip.as_str() {
            // `0.0.0.0 0.0.0.0` self-mapping in StevenBlack-style files.
            continue;
        }
        match normalize_domain(host) {
            Some(domain) if domain.contains('.') => parsed.blocked.push(Entry::Domain(domain)),
            Some(_) => {}
            None => bad = true,
        }
    }
    if bad {
        parsed.skipped += 1;
    }
}

// ------------------------------------------------------- Adblock Plus ----

fn parse_abp(input: &str) -> Parsed {
    let mut parsed = Parsed::default();

    for line in Lines::new(input) {
        let text = line.text;
        if text.starts_with('!') || text.starts_with('[') || text.starts_with('#') {
            continue;
        }
        // HostlistsRegistry ships hosts lists under an ABP `!` header
        // (`127.0.0.1 domain` lines): interpret those lines as hosts entries.
        if looks_like_hosts_line(text) {
            parse_hosts_line(line.before('#'), &mut parsed);
            continue;
        }
        if is_element_hiding(text) {
            parsed.skipped += 1;
            continue;
        }

        let (allow, rule) = match text.strip_prefix("@@") {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        match parse_abp_rule(rule) {
            Some(entry) if allow => parsed.allowed.push(entry),
            Some(entry) => parsed.blocked.push(entry),
            None => parsed.skipped += 1,
        }
    }

    parsed
}

/// True for `<ip> <hostname>...` lines regardless of the file's header format.
fn looks_like_hosts_line(text: &str) -> bool {
    let mut words = text.split_whitespace();
    match (words.next(), words.next()) {
        (Some(ip), Some(_)) => ip.parse::<std::net::IpAddr>().is_ok(),
        _ => false,
    }
}

fn is_element_hiding(text: &str) -> bool {
    ["##", "#@#", "#$#", "#?#", "#%#"]
        .iter()
        .any(|marker| text.contains(*marker))
}

fn parse_abp_rule(rule: &str) -> Option<Entry> {
    if let Some(regex) = rule.strip_prefix('/').and_then(|r| r.strip_suffix('/')) {
        return (!regex.is_empty()).then(|| Entry::Regex(regex.to_string()));
    }

    let (pattern, options) = match rule.split_once('$') {
        Some((pattern, options)) => (pattern, options),
        None => (rule, ""),
    };
    // `$badfilter` cancels another rule; treating it as a block would be wrong.
    if options
        .split(',')
        .any(|opt| opt.eq_ignore_ascii_case("badfilter"))
    {
        return None;
    }

    let host = abp_host(pattern)?;
    if host.contains('*') {
        normalize_wildcard(host).map(Entry::Wildcard)
    } else {
        normalize_domain(host).map(Entry::Domain)
    }
}

/// Extracts the hostname part of an ABP pattern, or `None` for URL-anchored
/// and otherwise unsupported rules.
fn abp_host(pattern: &str) -> Option<&str> {
    let host = if let Some(rest) = pattern.strip_prefix("||") {
        rest
    } else if let Some(rest) = pattern.strip_prefix('.') {
        rest
    } else if pattern.starts_with('|') {
        return None;
    } else {
        pattern
    };

    let host = host
        .split(['^', '|', '/'])
        .next()
        .unwrap_or_default()
        .trim();
    (!host.is_empty()).then_some(host)
}

// ------------------------------------------------------- plain domains ----

fn parse_plain(input: &str) -> Parsed {
    let mut parsed = Parsed::default();

    for line in Lines::new(input) {
        let text = line.before('#');
        if text.is_empty() {
            continue;
        }
        let mut words = text.split_whitespace();
        let (Some(token), None) = (words.next(), words.next()) else {
            parsed.skipped += 1;
            continue;
        };
        match parse_plain_entry(token) {
            Some(entry) => parsed.blocked.push(entry),
            None => parsed.skipped += 1,
        }
    }

    parsed
}

fn parse_plain_entry(token: &str) -> Option<Entry> {
    if let Some(rest) = token.strip_prefix("*.") {
        return Some(Entry::Wildcard(format!("*.{}", normalize_domain(rest)?)));
    }
    if token.contains('*') {
        return normalize_wildcard(token).map(Entry::Wildcard);
    }
    normalize_domain(token).map(Entry::Domain)
}

/// Lowercases and validates a hostname pattern that may contain `*` wildcards.
pub(crate) fn normalize_wildcard(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let raw = raw.strip_suffix('.').unwrap_or(raw);
    if raw.is_empty() || raw.len() > 253 || raw.starts_with('.') {
        return None;
    }

    let lowered = raw.to_ascii_lowercase();
    let valid = lowered.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'*'
            })
    });
    valid.then_some(lowered)
}
