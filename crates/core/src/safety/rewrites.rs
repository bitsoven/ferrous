//! Rewrite validation, normalization and lookup.
//!
//! Stored domains and CNAME targets are lowercase hostnames without a trailing
//! dot; wildcard domains keep their leftmost `*.` label. Answers are `A` /
//! `AAAA` canonical IP text or a lowercase CNAME hostname.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hickory_server::proto::rr::RecordType;

use crate::state::RewriteRow;

/// TTL for locally synthesized rewrite and Safe Search answers.
pub(crate) const REWRITE_TTL: u32 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RewriteKind {
    A,
    Aaaa,
    Cname,
}

impl RewriteKind {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "A" => Ok(Self::A),
            "AAAA" => Ok(Self::Aaaa),
            "CNAME" => Ok(Self::Cname),
            other => Err(format!("invalid kind `{other}`: expected A, AAAA or CNAME")),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rewrite {
    pub domain: String,
    pub kind: RewriteKind,
    pub answer: String,
}

impl Rewrite {
    /// Converts a stored row; malformed kinds (corrupt DB) are skipped.
    pub(crate) fn from_row(row: RewriteRow) -> Option<Self> {
        Some(Self {
            domain: row.domain,
            kind: RewriteKind::parse(&row.kind).ok()?,
            answer: row.answer,
        })
    }
}

/// Validates and normalizes one rewrite. `kind` is inferred from `answer` when
/// omitted (`IPv4` -> `A`, `IPv6` -> `AAAA`, hostname -> `CNAME`).
pub(crate) fn normalize_new(
    domain: &str,
    answer: &str,
    kind: Option<&str>,
) -> Result<(String, RewriteKind, String), String> {
    let domain = normalize_domain(domain)?;
    let (kind, answer) = normalize_answer(answer, kind)?;
    Ok((domain, kind, answer))
}

pub(crate) fn normalize_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return Err("domain must not be empty".into());
    }
    let (wildcard, base) = match trimmed.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };
    if wildcard && base.is_empty() {
        return Err("wildcard domain needs a suffix after `*.`".into());
    }
    let base = base.to_ascii_lowercase();
    if base.parse::<IpAddr>().is_ok() {
        return Err(format!("invalid domain `{raw}`: expected a hostname"));
    }
    validate_hostname(&base).map_err(|err| format!("invalid domain `{raw}`: {err}"))?;
    Ok(if wildcard { format!("*.{base}") } else { base })
}

pub(crate) fn normalize_answer(
    answer: &str,
    kind: Option<&str>,
) -> Result<(RewriteKind, String), String> {
    let raw = answer.trim();
    if raw.is_empty() {
        return Err("answer must not be empty".into());
    }
    let explicit = kind.map(RewriteKind::parse).transpose()?;
    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
        let kind = explicit.unwrap_or(RewriteKind::A);
        if kind != RewriteKind::A {
            return Err(format!(
                "kind {} does not match IPv4 answer `{raw}`",
                kind.as_str()
            ));
        }
        return Ok((RewriteKind::A, ip.to_string()));
    }
    if let Ok(ip) = raw.parse::<Ipv6Addr>() {
        let kind = explicit.unwrap_or(RewriteKind::Aaaa);
        if kind != RewriteKind::Aaaa {
            return Err(format!(
                "kind {} does not match IPv6 answer `{raw}`",
                kind.as_str()
            ));
        }
        return Ok((RewriteKind::Aaaa, ip.to_string()));
    }
    let target = raw.strip_suffix('.').unwrap_or(raw);
    if target.starts_with("*.") || target.contains('*') {
        return Err(format!("invalid answer `{answer}`: wildcard not allowed"));
    }
    let target = target.to_ascii_lowercase();
    if target.parse::<IpAddr>().is_ok() {
        return Err(format!("invalid answer `{answer}`: expected a hostname"));
    }
    validate_hostname(&target).map_err(|err| format!("invalid answer `{answer}`: {err}"))?;
    let kind = explicit.unwrap_or(RewriteKind::Cname);
    if kind != RewriteKind::Cname {
        return Err(format!(
            "kind {} does not match hostname answer `{answer}`",
            kind.as_str()
        ));
    }
    Ok((RewriteKind::Cname, target))
}

fn validate_hostname(name: &str) -> Result<(), String> {
    if name.len() > 253 {
        return Err("hostname is longer than 253 bytes".into());
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Err("hostname has an empty label".into());
        }
        if label.len() > 63 {
            return Err("hostname label is longer than 63 bytes".into());
        }
        let bytes = label.as_bytes();
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err("hostname label must not start or end with '-'".into());
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err("hostname contains invalid characters".into());
        }
    }
    Ok(())
}

/// Result of checking the rewrite table for one query.
pub(crate) enum Lookup<'a> {
    /// An applicable rewrite for this query type.
    Answer(&'a Rewrite),
    /// The domain matched, but no record applies to this query type.
    Forward,
}

/// Finds the rewrite for `name`/`qtype`. Exact domains win over wildcards;
/// wildcards match one or more subdomain labels (never the apex) and the
/// longest suffix wins, ties broken by the lexicographically smallest domain.
pub(crate) fn lookup<'a>(
    rules: &'a [Rewrite],
    name: &str,
    qtype: RecordType,
) -> Option<Lookup<'a>> {
    let domain = match_domain(rules, name)?;
    let candidates: Vec<&Rewrite> = rules.iter().filter(|rule| rule.domain == domain).collect();
    let find = |kind: RewriteKind| candidates.iter().find(|rule| rule.kind == kind).copied();
    let chosen = match qtype {
        RecordType::A => find(RewriteKind::A).or_else(|| find(RewriteKind::Cname)),
        RecordType::AAAA => find(RewriteKind::Aaaa).or_else(|| find(RewriteKind::Cname)),
        RecordType::CNAME => find(RewriteKind::Cname),
        _ => find(RewriteKind::Cname),
    };
    Some(chosen.map_or(Lookup::Forward, Lookup::Answer))
}

fn match_domain<'a>(rules: &'a [Rewrite], name: &str) -> Option<&'a str> {
    if let Some(exact) = rules
        .iter()
        .find(|rule| !rule.domain.starts_with("*.") && rule.domain == name)
    {
        return Some(exact.domain.as_str());
    }
    rules
        .iter()
        .filter_map(|rule| {
            rule.domain
                .strip_prefix("*.")
                .map(|suffix| (suffix, &rule.domain))
        })
        .filter(|(suffix, _)| {
            name.strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
        })
        .map(|(_, domain)| domain.as_str())
        .max_by(|a, b| a.len().cmp(&b.len()).then_with(|| b.cmp(a)))
}

#[cfg(test)]
mod tests;
