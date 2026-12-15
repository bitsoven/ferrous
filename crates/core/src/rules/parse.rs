//! Parsing and validation for user-supplied filtering rules.
//!
//! One rule is a match pattern plus optional AdGuard-style `$` modifiers. The
//! pattern is lowered into a one-entry [`ferrous_blocklist::Engine`] so exact
//! domains, `*` wildcards and regexes share the blocklist matcher instead of a
//! second implementation.

use std::str::FromStr;

use ferrous_blocklist::{
    Engine, Entry, Parsed, format::normalize_wildcard, lines::normalize_domain,
};
use hickory_proto::rr::RecordType;
use ipnet::IpNet;

/// Longest accepted rule text. Real rules are far shorter; this only stops
/// accidental megabyte rows from reaching the parser.
pub(crate) const MAX_RULE_LEN: usize = 512;

/// A validated rule, ready to be compiled into the live rule set.
#[derive(Debug)]
pub(crate) struct ParsedRule {
    pub allow: bool,
    pub important: bool,
    pub badfilter: bool,
    pub qtypes: Option<Vec<RecordType>>,
    pub clients: Option<Vec<IpNet>>,
    pub denyallow: Option<Engine>,
    pub engine: Engine,
    /// Identity used to pair `$badfilter` with the rule it cancels.
    pub signature: String,
}

// Kept as one function: the split order and `$` handling must stay in sync.
pub(crate) fn parse_rule(raw: &str) -> Result<ParsedRule, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("rule must not be empty".into());
    }
    if text.len() > MAX_RULE_LEN {
        return Err(format!("rule exceeds {MAX_RULE_LEN} characters"));
    }
    if text.chars().any(|ch| ch.is_control()) {
        return Err("rule must be a single line without control characters".into());
    }

    let (allow, rest) = match text.strip_prefix("@@") {
        Some(rest) => (true, rest.trim_start()),
        None => (false, text),
    };
    let (pattern, option_text) = if rest.starts_with('/') {
        // A regex may legitimately contain `$` anchors, so modifiers are not
        // split off regex rules; they must stand alone.
        (rest, "")
    } else {
        rest.split_once('$').unwrap_or((rest, ""))
    };
    if pattern.is_empty() {
        return Err("rule has no pattern before `$`".into());
    }

    let options = parse_options(option_text)?;
    if allow && options.important {
        return Err("`$important` is only valid on block rules".into());
    }
    if allow && options.denyallow.is_some() {
        return Err("`$denyallow` is only valid on block rules".into());
    }

    let entry = parse_entry(pattern)?;
    let engine = compile_entry(&entry, allow)?;
    let signature = signature(allow, options.important, &entry, &options);

    Ok(ParsedRule {
        allow,
        important: options.important,
        badfilter: options.badfilter,
        qtypes: options.qtypes,
        clients: options.clients,
        denyallow: options.denyallow,
        engine,
        signature,
    })
}

#[derive(Debug, Default)]
struct Options {
    important: bool,
    badfilter: bool,
    qtypes: Option<Vec<RecordType>>,
    clients: Option<Vec<IpNet>>,
    denyallow: Option<Engine>,
    denyallow_domains: Vec<String>,
}

// Kept in one pass because comma-separated value continuation depends on the
// previous modifier name.
fn parse_options(raw: &str) -> Result<Options, String> {
    let mut options = Options::default();
    if raw.trim().is_empty() {
        return Ok(options);
    }

    // Values may themselves contain commas (`$client=1.2.3.4,10.0.0.0/8`), so
    // a bare segment continues the previous value-taking modifier.
    let mut pairs: Vec<(String, String)> = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("empty `$` modifier".into());
        }
        let lower = part.to_ascii_lowercase();
        if let Some((name, value)) = part.split_once('=') {
            pairs.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        } else if let Some((name, value)) = pairs.last_mut()
            && !value.is_empty()
            && matches!(name.as_str(), "dnstype" | "client" | "denyallow")
            && !matches!(
                lower.as_str(),
                "important" | "badfilter" | "dnstype" | "client" | "denyallow"
            )
        {
            value.push(',');
            value.push_str(part);
        } else {
            pairs.push((lower, String::new()));
        }
    }

    for (name, value) in pairs {
        match name.as_str() {
            "important" => {
                require_no_value(&name, &value)?;
                options.important = true;
            }
            "badfilter" => {
                require_no_value(&name, &value)?;
                options.badfilter = true;
            }
            "dnstype" => {
                if options.qtypes.is_some() {
                    return Err("duplicate `$dnstype` modifier".into());
                }
                options.qtypes = Some(parse_qtypes(&value)?);
            }
            "client" => {
                if options.clients.is_some() {
                    return Err("duplicate `$client` modifier".into());
                }
                options.clients = Some(parse_clients(&value)?);
            }
            "denyallow" => {
                if options.denyallow.is_some() {
                    return Err("duplicate `$denyallow` modifier".into());
                }
                options.denyallow = Some(parse_denyallow(&value, &mut options.denyallow_domains)?);
            }
            other => {
                return Err(format!(
                    "unsupported modifier `${other}` (supported: important, badfilter, dnstype, client, denyallow)"
                ));
            }
        }
    }
    Ok(options)
}

fn require_no_value(name: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        Ok(())
    } else {
        Err(format!("`${name}` does not take a value"))
    }
}

fn parse_qtypes(raw: &str) -> Result<Vec<RecordType>, String> {
    let mut types = Vec::new();
    for token in split_values(raw) {
        let upper = token.to_ascii_uppercase();
        let record_type = RecordType::from_str(&upper)
            .map_err(|_| format!("invalid DNS type `{token}` in `$dnstype`"))?;
        if !types.contains(&record_type) {
            types.push(record_type);
        }
    }
    if types.is_empty() {
        return Err("`$dnstype` needs at least one DNS type".into());
    }
    Ok(types)
}

fn parse_clients(raw: &str) -> Result<Vec<IpNet>, String> {
    let mut clients = Vec::new();
    for token in split_values(raw) {
        let network: IpNet = if token.contains('/') {
            token
                .parse()
                .map_err(|_| format!("invalid CIDR `{token}` in `$client`"))?
        } else {
            let ip: std::net::IpAddr = token
                .parse()
                .map_err(|_| format!("invalid IP address `{token}` in `$client`"))?;
            IpNet::from(ip)
        };
        if !clients.contains(&network) {
            clients.push(network);
        }
    }
    if clients.is_empty() {
        return Err("`$client` needs at least one IP or CIDR".into());
    }
    Ok(clients)
}

fn parse_denyallow(raw: &str, domains: &mut Vec<String>) -> Result<Engine, String> {
    let mut engine = Engine::new();
    for token in split_values(raw) {
        let Some(domain) = normalize_domain(token) else {
            return Err(format!("invalid domain `{token}` in `$denyallow`"));
        };
        if !engine.add_allow_pattern(&domain) {
            return Err(format!("invalid domain `{token}` in `$denyallow`"));
        }
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    if domains.is_empty() {
        return Err("`$denyallow` needs at least one domain".into());
    }
    Ok(engine)
}

fn split_values(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(['|', ','])
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn parse_entry(pattern: &str) -> Result<Entry, String> {
    if pattern.starts_with('/') {
        let inner = pattern
            .strip_prefix('/')
            .and_then(|rest| rest.strip_suffix('/'))
            .ok_or_else(|| "regex rules must be wrapped in `/.../`".to_string())?;
        if inner.is_empty() {
            return Err("regex rule must not be empty".into());
        }
        return Ok(Entry::Regex(inner.to_string()));
    }

    let host = if let Some(rest) = pattern.strip_prefix("||") {
        rest.strip_suffix('^').unwrap_or(rest)
    } else if pattern.starts_with('|') || pattern.starts_with('.') {
        return Err(
            "unsupported pattern: use a domain, a `*` hostname, `||domain^` or `/regex/`".into(),
        );
    } else {
        if pattern.contains('^') || pattern.contains('|') || pattern.contains('/') {
            return Err(
                "unsupported pattern: use a domain, a `*` hostname, `||domain^` or `/regex/`"
                    .into(),
            );
        }
        pattern.strip_suffix('^').unwrap_or(pattern)
    };
    if host.is_empty() || host.contains(['^', '|', '/', '$', '#']) {
        return Err("invalid hostname in rule".into());
    }

    if host.contains('*') {
        let wildcard = normalize_wildcard(host)
            .ok_or_else(|| format!("invalid wildcard hostname `{host}`"))?;
        Ok(Entry::Wildcard(wildcard))
    } else {
        let domain = normalize_domain(host).ok_or_else(|| format!("invalid domain `{host}`"))?;
        Ok(Entry::Domain(domain))
    }
}

fn compile_entry(entry: &Entry, allow: bool) -> Result<Engine, String> {
    let parsed = if allow {
        Parsed {
            allowed: vec![entry.clone()],
            ..Parsed::default()
        }
    } else {
        Parsed {
            blocked: vec![entry.clone()],
            ..Parsed::default()
        }
    };
    let mut engine = Engine::new();
    let report = engine.add_parsed(parsed);
    if report.bad_regex > 0 {
        return Err("invalid regular expression in rule".into());
    }
    if report.blocked + report.allowed != 1 {
        return Err("rule does not describe a matchable domain".into());
    }
    Ok(engine)
}

fn signature(allow: bool, important: bool, entry: &Entry, options: &Options) -> String {
    let pattern = match entry {
        Entry::Domain(domain) => format!("d:{domain}"),
        Entry::Wildcard(wildcard) => format!("w:{wildcard}"),
        Entry::Regex(regex) => format!("r:{regex}"),
    };
    let mut types: Vec<String> = options
        .qtypes
        .iter()
        .flatten()
        .map(|record_type| u16::from(*record_type).to_string())
        .collect();
    types.sort_unstable();
    let mut clients: Vec<String> = options
        .clients
        .iter()
        .flatten()
        .map(ToString::to_string)
        .collect();
    clients.sort_unstable();
    let mut denyallow = options.denyallow_domains.clone();
    denyallow.sort_unstable();
    format!(
        "{allow}|{important}|{pattern}|{}|{}|{}",
        types.join(","),
        clients.join(","),
        denyallow.join(",")
    )
}
