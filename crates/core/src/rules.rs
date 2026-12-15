//! Custom filtering rules: allow (`@@`) and block rules with AdGuard-style
//! modifiers, compiled once per mutation and consulted on the query path.
//!
//! Precedence on a query (pause is decided earlier in `server.rs`):
//!
//! 1. `$important` custom blocks — beat every allow exception and list/service.
//! 2. Custom `@@` allow rules and the global config allowlist — beat ordinary
//!    custom blocks, services and lists (so allowed traffic is never quota'd).
//! 3. Ordinary custom blocks — beat list matches and service blocks.
//! 4. Service blocks, then list blocks/trackers, as before.
//!
//! `$badfilter` never matches itself; it cancels the stored rule with the same
//! pattern and modifiers. `$client`, `$dnstype` and `$denyallow` only restrict
//! when their rule applies; non-matching queries behave as if it were absent.

use std::collections::HashSet;
use std::net::IpAddr;

use ferrous_blocklist::{Engine, Verdict};
use hickory_proto::rr::RecordType;
use ipnet::IpNet;

use crate::error::Result;
use crate::filter::Filter;
use crate::state::{RuleRow, Store};

mod parse;

use parse::{ParsedRule, parse_rule};

/// Outcome of evaluating only the custom rule set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleVerdict {
    /// No rule applies to this client/type/name.
    None,
    Allow,
    Block,
    /// An `$important` block matched; allow exceptions must not override it.
    ImportantBlock,
}

#[derive(Debug, Default)]
pub(crate) struct RuleSet {
    rules: Vec<CompiledRule>,
}

#[derive(Debug)]
struct CompiledRule {
    allow: bool,
    important: bool,
    qtypes: Option<Vec<RecordType>>,
    clients: Option<Vec<IpNet>>,
    denyallow: Option<Engine>,
    engine: Engine,
}

impl RuleSet {
    /// Applies every enabled rule and reports the strongest verdict.
    #[cfg(test)]
    pub(crate) fn evaluate(&self, client: IpAddr, domain: &str, qtype: RecordType) -> RuleVerdict {
        let Some(domain) = ferrous_blocklist::lines::normalize(domain) else {
            return RuleVerdict::None;
        };
        self.evaluate_normalized(client, domain.as_ref(), qtype)
    }

    /// Evaluates an already-normalized domain (lowercase, no trailing dot).
    pub(crate) fn evaluate_normalized(
        &self,
        client: IpAddr,
        domain: &str,
        qtype: RecordType,
    ) -> RuleVerdict {
        let mut allow = false;
        let mut block = false;
        for rule in &self.rules {
            if !rule.matches_normalized(client, domain, qtype) {
                continue;
            }
            if rule.important {
                return RuleVerdict::ImportantBlock;
            }
            if rule.allow {
                allow = true;
            } else {
                block = true;
            }
        }
        if allow {
            RuleVerdict::Allow
        } else if block {
            RuleVerdict::Block
        } else {
            RuleVerdict::None
        }
    }
}

impl CompiledRule {
    fn matches_normalized(&self, client: IpAddr, domain: &str, qtype: RecordType) -> bool {
        if let Some(types) = &self.qtypes
            && !types.contains(&qtype)
        {
            return false;
        }
        if let Some(networks) = &self.clients
            && !networks.iter().any(|network| network.contains(&client))
        {
            return false;
        }
        if let Some(exempt) = &self.denyallow
            && exempt.classify_normalized(domain) == Verdict::Allowed
        {
            return false;
        }
        let verdict = self.engine.classify_normalized(domain);
        if self.allow {
            verdict == Verdict::Allowed
        } else {
            verdict == Verdict::Blocked
        }
    }

    fn from_parsed(parsed: ParsedRule) -> Self {
        Self {
            allow: parsed.allow,
            important: parsed.important,
            qtypes: parsed.qtypes,
            clients: parsed.clients,
            denyallow: parsed.denyallow,
            engine: parsed.engine,
        }
    }
}

/// Parses every enabled row, drops `$badfilter` rules and the rules they
/// cancel, and skips invalid stored rows with a warning. A corrupt row must not
/// take down DNS (RULES §3).
pub(crate) fn compile(rows: &[RuleRow]) -> RuleSet {
    let mut parsed = Vec::new();
    let mut cancelled = HashSet::new();
    for row in rows.iter().filter(|row| row.enabled) {
        match parse_rule(&row.text) {
            Ok(rule) => {
                if rule.badfilter {
                    cancelled.insert(rule.signature.clone());
                }
                parsed.push(rule);
            }
            Err(err) => {
                tracing::warn!(id = row.id, error = %err, "ignoring invalid stored filter rule");
            }
        }
    }

    RuleSet {
        rules: parsed
            .into_iter()
            .filter(|rule| !rule.badfilter && !cancelled.contains(&rule.signature))
            .map(CompiledRule::from_parsed)
            .collect(),
    }
}

/// Builds the live rule set for the current database contents.
pub(crate) fn snapshot(store: &Store) -> RuleSet {
    match store.rules() {
        Ok(rows) => compile(&rows),
        Err(err) => {
            tracing::warn!(error = %err, "could not load custom filter rules");
            RuleSet::default()
        }
    }
}

/// Rebuilds and installs the live rules after an API mutation.
pub(crate) fn sync_filter(store: &Store, filter: &Filter) -> Result<()> {
    let rules = compile(&store.rules()?);
    filter.with_mut(|state| state.rules = rules);
    Ok(())
}

/// Validation used by the API before a row is written.
pub(crate) fn validate_rule(text: &str) -> std::result::Result<(), String> {
    parse_rule(text).map(|_| ())
}

#[cfg(test)]
mod tests;
