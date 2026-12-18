//! Compiled DNS settings shared with the query path. Rebuilt only when
//! settings change through `PUT /api/dns`, never per query.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use ferrous_blocklist::DomainTrie;
use hickory_proto::op::Message;
use hickory_proto::rr::rdata::svcb::SvcParamValue;
use hickory_proto::rr::rdata::{A, AAAA, SVCB};
use hickory_proto::rr::{RData, Record, RecordType};

use super::net::{IpNet, is_private_ip, reverse_lookup_name};
use super::{DnsSettings, LoadBalance};
use crate::endpoint::Upstream;
use crate::error::{Error, Result};

/// Idle clients are dropped from the rate-limit bucket map after this long.
const RATE_IDLE: Duration = Duration::from_secs(60);
/// Hard cap on tracked clients so a spoofed-source flood cannot grow memory.
const MAX_RATE_CLIENTS: usize = 4096;

pub(crate) type SharedDns = Arc<RwLock<Arc<RuntimeDns>>>;

/// Compiles validated settings and wraps them for sharing with the API.
pub(crate) fn shared(settings: &DnsSettings) -> Result<SharedDns> {
    let compiled = RuntimeDns::compile(settings)?;
    Ok(Arc::new(RwLock::new(Arc::new(compiled))))
}

/// Reads the current compiled settings. The lock is held only for the clone.
pub(crate) fn current(shared: &SharedDns) -> Arc<RuntimeDns> {
    shared
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// Swaps in already-compiled settings.
pub(crate) fn replace(shared: &SharedDns, compiled: Arc<RuntimeDns>) {
    *shared
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = compiled;
}

pub(crate) struct RuntimeDns {
    upstreams: Vec<Upstream>,
    fallback: Vec<Upstream>,
    per_domain: Vec<(String, Vec<Upstream>)>,
    private_reverse: Vec<Upstream>,
    load_balance: LoadBalance,
    enable_ipv6: bool,
    allowed_clients: Vec<IpNet>,
    disallowed_clients: Vec<IpNet>,
    disallowed_domains: DomainTrie,
    rate_limit: Option<RateLimiter>,
    rebinding: Option<Rebinding>,
}

struct Rebinding {
    allowed_domains: DomainTrie,
}

struct RateLimiter {
    rate: f64,
    burst: f64,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl RuntimeDns {
    pub(crate) fn compile(settings: &DnsSettings) -> Result<Self> {
        let upstreams = parse_upstreams("upstreams", &settings.upstreams)?;
        if upstreams.is_empty() {
            return Err(Error::Config("upstreams must not be empty".into()));
        }
        let fallback = parse_upstreams("fallbackUpstreams", &settings.fallback_upstreams)?;
        let private_reverse =
            parse_upstreams("privateReverseServers", &settings.private_reverse_servers)?;

        let mut per_domain = Vec::with_capacity(settings.per_domain_upstreams.len());
        for entry in &settings.per_domain_upstreams {
            let domain =
                ferrous_blocklist::lines::normalize_domain(&entry.domain).ok_or_else(|| {
                    Error::Config(format!(
                        "perDomainUpstreams: invalid domain `{}`",
                        entry.domain
                    ))
                })?;
            let list = parse_upstreams("perDomainUpstreams.upstreams", &entry.upstreams)?;
            if list.is_empty() {
                return Err(Error::Config(format!(
                    "perDomainUpstreams for `{domain}` must not be empty"
                )));
            }
            per_domain.push((domain, list));
        }
        // Longest matching suffix wins; a longer suffix has more characters.
        per_domain.sort_by_key(|entry| std::cmp::Reverse(entry.0.len()));

        let allowed_clients = parse_nets("allowedClients", &settings.allowed_clients)?;
        let disallowed_clients = parse_nets("disallowedClients", &settings.disallowed_clients)?;
        let mut disallowed_domains = DomainTrie::new();
        for domain in &settings.disallowed_domains {
            if !disallowed_domains.insert(domain) {
                return Err(Error::Config(format!(
                    "disallowedDomains: invalid domain `{domain}`"
                )));
            }
        }
        let rebinding = settings
            .rebinding_protection
            .enabled
            .then(|| build_allowed(&settings.rebinding_protection.allowed_domains))
            .transpose()?
            .map(|allowed_domains| Rebinding { allowed_domains });
        let rate_limit = settings.rate_limit.enabled.then(|| {
            RateLimiter::new(
                settings.rate_limit.requests_per_second,
                settings.rate_limit.burst,
            )
        });

        Ok(Self {
            upstreams,
            fallback,
            per_domain,
            private_reverse,
            load_balance: settings.load_balance,
            enable_ipv6: settings.enable_ipv6,
            allowed_clients,
            disallowed_clients,
            disallowed_domains,
            rate_limit,
            rebinding,
        })
    }

    pub(crate) fn load_balance(&self) -> LoadBalance {
        self.load_balance
    }

    pub(crate) fn enable_ipv6(&self) -> bool {
        self.enable_ipv6
    }

    pub(crate) fn has_private_reverse(&self) -> bool {
        !self.private_reverse.is_empty()
    }

    /// Disallowed wins over allowed; an empty allowed list allows everyone.
    pub(crate) fn permits_client(&self, client: IpAddr) -> bool {
        if self
            .disallowed_clients
            .iter()
            .any(|net| net.contains(client))
        {
            return false;
        }
        self.allowed_clients.is_empty()
            || self.allowed_clients.iter().any(|net| net.contains(client))
    }

    pub(crate) fn disallows_domain(&self, name: &str) -> bool {
        self.disallowed_domains.contains(name)
    }

    pub(crate) fn allows_rate(&self, client: IpAddr, now: Instant) -> bool {
        self.rate_limit
            .as_ref()
            .is_none_or(|limiter| limiter.allow(client, now))
    }

    /// True when an answer carries a private/local A, AAAA or SVCB/HTTPS IP
    /// hint for a name not exempted by `rebindingProtection.allowedDomains`.
    /// Inspects answers, authorities and additionals alike.
    pub(crate) fn rebinding_blocks(&self, name: &str, message: &Message) -> bool {
        let Some(policy) = &self.rebinding else {
            return false;
        };
        if policy.allowed_domains.contains(name) {
            return false;
        }
        message
            .answers
            .iter()
            .chain(message.authorities.iter())
            .chain(message.additionals.iter())
            .any(record_has_private_ip)
    }

    /// Rebinding check for a synthesized answer address.
    pub(crate) fn rebinding_blocks_ip(&self, name: &str, ip: IpAddr) -> bool {
        let Some(policy) = &self.rebinding else {
            return false;
        };
        !policy.allowed_domains.contains(name) && is_private_ip(ip)
    }

    /// Uses the global list and shared fallback (for multi-question or
    /// non-IN queries that bypass per-name routing).
    pub(crate) fn default_upstreams(&self) -> (&[Upstream], &[Upstream]) {
        (&self.upstreams, &self.fallback)
    }

    /// Picks the primary upstream list and the shared fallback list. Precedence:
    /// private-target PTR servers, then the longest matching per-domain entry,
    /// then the global list. The fallback list applies after whichever primary
    /// list was selected fails; the global list is not tried for matched
    /// per-domain or private-reverse queries.
    pub(crate) fn upstreams_for(
        &self,
        name: &str,
        qtype: RecordType,
    ) -> (&[Upstream], &[Upstream]) {
        let fallback = &self.fallback;
        if qtype == RecordType::PTR
            && !self.private_reverse.is_empty()
            && let Some(ip) = reverse_lookup_name(name)
            && is_private_ip(ip)
        {
            return (&self.private_reverse, fallback);
        }
        if let Some(list) = self.per_domain_for(name) {
            return (list, fallback);
        }
        (&self.upstreams, fallback)
    }

    fn per_domain_for(&self, name: &str) -> Option<&[Upstream]> {
        self.per_domain
            .iter()
            .find(|(domain, _)| {
                name == domain
                    || name
                        .strip_suffix(domain.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
            .map(|(_, list)| list.as_slice())
    }
}

impl RateLimiter {
    fn new(requests_per_second: u32, burst: u32) -> Self {
        Self {
            rate: f64::from(requests_per_second),
            burst: f64::from(burst),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, client: IpAddr, now: Instant) -> bool {
        let rate = self.rate;
        let burst = self.burst;
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if buckets.len() >= MAX_RATE_CLIENTS && !buckets.contains_key(&client) {
            buckets.retain(|_, bucket| now.saturating_duration_since(bucket.last) < RATE_IDLE);
            if buckets.len() >= MAX_RATE_CLIENTS
                && let Some(oldest) = buckets
                    .iter()
                    .min_by_key(|(_, bucket)| bucket.last)
                    .map(|(ip, _)| *ip)
            {
                buckets.remove(&oldest);
            }
        }
        let bucket = buckets.entry(client).or_insert(Bucket {
            tokens: burst,
            last: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn record_has_private_ip(record: &Record) -> bool {
    match &record.data {
        RData::A(A(ip)) => is_private_ip(IpAddr::V4(*ip)),
        RData::AAAA(AAAA(ip)) => is_private_ip(IpAddr::V6(*ip)),
        RData::SVCB(svcb) => svcb_has_private_hint(svcb),
        RData::HTTPS(https) => svcb_has_private_hint(&https.0),
        _ => false,
    }
}

fn svcb_has_private_hint(svcb: &SVCB) -> bool {
    svcb.svc_params.iter().any(|(_, value)| match value {
        SvcParamValue::Ipv4Hint(hints) => {
            hints.0.iter().any(|A(ip)| is_private_ip(IpAddr::V4(*ip)))
        }
        SvcParamValue::Ipv6Hint(hints) => hints
            .0
            .iter()
            .any(|AAAA(ip)| is_private_ip(IpAddr::V6(*ip))),
        _ => false,
    })
}

fn parse_upstreams(label: &str, raw: &[String]) -> Result<Vec<Upstream>> {
    raw.iter()
        .map(|entry| Upstream::parse(entry).map_err(|err| Error::Config(format!("{label}: {err}"))))
        .collect()
}

fn parse_nets(label: &str, raw: &[String]) -> Result<Vec<IpNet>> {
    raw.iter()
        .map(|entry| {
            IpNet::parse(entry)
                .ok_or_else(|| Error::Config(format!("{label}: invalid IP or CIDR `{entry}`")))
        })
        .collect()
}

fn build_allowed(domains: &[String]) -> Result<DomainTrie> {
    let mut trie = DomainTrie::new();
    for domain in domains {
        if !trie.insert(domain) {
            return Err(Error::Config(format!(
                "rebindingProtection.allowedDomains: invalid domain `{domain}`"
            )));
        }
    }
    Ok(trie)
}
