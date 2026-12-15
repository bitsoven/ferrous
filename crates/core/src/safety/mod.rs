//! Rewrite and Safe Search runtime: in-memory settings snapshot, Safe Search
//! host mappings and the per-query decision shared by the DNS path.

use std::net::IpAddr;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use hickory_server::proto::rr::RecordType;

use crate::error::Result;
use crate::state::Store;

mod answer;
pub(crate) mod rewrites;

use rewrites::{Rewrite, RewriteKind};

pub(crate) const REWRITE_REASON: &str = "rewrite";
pub(crate) const SAFESEARCH_REASON: &str = "safesearch";

/// How a rewritten query is answered.
pub(crate) enum Plan {
    /// Synthesize an authoritative A/AAAA answer.
    Address { ip: IpAddr },
    /// Synthesize a CNAME and resolve the target upstream for A/AAAA.
    Alias { target: String },
}

/// A rewrite or Safe Search hit for one query.
pub(crate) struct Decision {
    pub(crate) plan: Plan,
    pub(crate) reason: &'static str,
}

#[derive(Default)]
struct Snapshot {
    rewrites: Vec<Rewrite>,
    safe_search: bool,
}

/// Shared between the `Store` (mutations) and the DNS `Forwarder` (reads).
#[derive(Default)]
pub(crate) struct Runtime {
    inner: RwLock<Snapshot>,
}

impl Runtime {
    /// Reloads the snapshot from the state DB; called at startup and after
    /// every API mutation so changes apply without a restart.
    pub(crate) fn reload(&self, store: &Store) -> Result<()> {
        let mut rewrites = Vec::new();
        for row in store.rewrites()? {
            match Rewrite::from_row(row) {
                Some(rule) => rewrites.push(rule),
                None => tracing::warn!("skipping rewrite with invalid stored kind"),
            }
        }
        let safe_search = store.safe_search_enabled()?;
        *self.write() = Snapshot {
            rewrites,
            safe_search,
        };
        Ok(())
    }

    pub(crate) fn decide(&self, name: &str, qtype: RecordType) -> Option<Decision> {
        let snapshot = self.read();
        if let Some(hit) = rewrites::lookup(&snapshot.rewrites, name, qtype) {
            return match hit {
                rewrites::Lookup::Forward => None,
                rewrites::Lookup::Answer(rule) => plan_for_rewrite(rule).map(|plan| Decision {
                    plan,
                    reason: REWRITE_REASON,
                }),
            };
        }
        if !snapshot.safe_search
            || !matches!(qtype, RecordType::A | RecordType::AAAA | RecordType::CNAME)
        {
            return None;
        }
        safe_search_target(name).map(|target| Decision {
            plan: Plan::Alias {
                target: target.to_string(),
            },
            reason: SAFESEARCH_REASON,
        })
    }

    fn read(&self) -> RwLockReadGuard<'_, Snapshot> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, Snapshot> {
        self.inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn plan_for_rewrite(rule: &Rewrite) -> Option<Plan> {
    match rule.kind {
        RewriteKind::A => rule
            .answer
            .parse::<std::net::Ipv4Addr>()
            .ok()
            .map(|ip| Plan::Address { ip: IpAddr::V4(ip) }),
        RewriteKind::Aaaa => rule
            .answer
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|ip| Plan::Address { ip: IpAddr::V6(ip) }),
        RewriteKind::Cname => Some(Plan::Alias {
            target: rule.answer.clone(),
        }),
    }
}

/// Safe Search alias target for a lower-case query name, if the service is
/// supported. Explicit user rewrites are checked before this.
pub(crate) fn safe_search_target(name: &str) -> Option<&'static str> {
    match name {
        "bing.com" | "www.bing.com" => Some("strict.bing.com"),
        "duckduckgo.com" | "www.duckduckgo.com" => Some("safe.duckduckgo.com"),
        "ecosia.org" | "www.ecosia.org" => Some("safe.ecosia.org"),
        "pixabay.com" | "www.pixabay.com" => Some("safe.pixabay.com"),
        "youtube.com"
        | "www.youtube.com"
        | "m.youtube.com"
        | "music.youtube.com"
        | "youtubekids.com"
        | "www.youtubekids.com"
        | "youtube-nocookie.com"
        | "www.youtube-nocookie.com"
        | "youtu.be"
        | "youtubei.googleapis.com"
        | "youtube.googleapis.com" => Some("restrict.youtube.com"),
        _ if has_country_suffix(name, "google") => Some("forcesafesearch.google.com"),
        _ if has_country_suffix(name, "yandex") => Some("family.yandex.com.tr"),
        _ => None,
    }
}

/// Matches `service.<tld>` and `www.service.<tld>` where `<tld>` is one or two
/// labels (e.g. `com`, `de`, `co.uk`).
fn has_country_suffix(name: &str, service: &str) -> bool {
    let rest = name
        .strip_prefix(service)
        .and_then(|rest| rest.strip_prefix('.'))
        .or_else(|| {
            name.strip_prefix("www.")
                .and_then(|rest| rest.strip_prefix(service))
                .and_then(|rest| rest.strip_prefix('.'))
        });
    let Some(rest) = rest else {
        return false;
    };
    let labels: Vec<&str> = rest.split('.').collect();
    (1..=2).contains(&labels.len())
        && labels.iter().all(|label| {
            (2..=24).contains(&label.len())
                && label.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        })
}

#[cfg(test)]
mod tests;
