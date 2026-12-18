//! Passive device discovery: merges the kernel neighbor table, DHCP lease
//! files, configured clients, WireGuard peers and query-log client IPs into an
//! in-memory inventory, plus cached reverse-DNS lookups for private client IPs.
//!
//! Snapshots refresh in the background every 60 s and lazily on API reads when
//! older than 2 s. User overrides (label, device type) live in the state DB.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ferrous_api::DeviceView;

use crate::error::Error;
use crate::logquery::LogReader;
use crate::state::Store;

mod leases;
mod merge;
mod neighbor;
mod oui;
mod types;
mod views;

#[cfg(test)]
mod tests;

pub(crate) use types::normalize_mac;
use types::{ClientRecord, DeviceRecord, DnsActivity, Observations, WgPeer};

const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const LAZY_REFRESH_AFTER: Duration = Duration::from_secs(2);
const QUERY_WINDOW_SECS: i64 = 24 * 60 * 60;
const PTR_NEGATIVE_TTL: Duration = Duration::from_secs(300);
const PTR_POSITIVE_TTL: Duration = Duration::from_secs(1800);
const MAX_PTR_LOOKUPS: usize = 32;

#[async_trait::async_trait]
pub(crate) trait HostnameResolver: Send + Sync {
    fn is_configured(&self) -> bool {
        true
    }

    async fn lookup_hostname(&self, ip: IpAddr) -> Option<String>;
}

#[derive(Debug)]
struct PtrEntry {
    name: Option<String>,
    checked: Instant,
}

struct State {
    devices: HashMap<String, DeviceRecord>,
    last_refresh: Option<Instant>,
    ptr: HashMap<IpAddr, PtrEntry>,
}

pub(crate) struct Devices {
    store: Arc<Store>,
    lease_files: Vec<PathBuf>,
    log: Option<LogReader>,
    resolver: Option<Arc<dyn HostnameResolver>>,
    state: Mutex<State>,
}

impl Devices {
    #[cfg(test)]
    pub(crate) fn new(
        store: Arc<Store>,
        lease_files: Vec<PathBuf>,
        query_log: Option<PathBuf>,
    ) -> Arc<Self> {
        Self::with_resolver(store, lease_files, query_log, None)
    }

    pub(crate) fn with_resolver(
        store: Arc<Store>,
        lease_files: Vec<PathBuf>,
        query_log: Option<PathBuf>,
        resolver: Option<Arc<dyn HostnameResolver>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            lease_files,
            log: query_log.map(LogReader::new),
            resolver,
            state: Mutex::new(State {
                devices: HashMap::new(),
                last_refresh: None,
                ptr: HashMap::new(),
            }),
        })
    }

    /// Spawns the background collector; first tick refreshes immediately.
    pub(crate) fn start_collector(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let devices = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(REFRESH_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let worker = Arc::clone(&devices);
                match tokio::task::spawn_blocking(move || worker.refresh()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        tracing::warn!(error = %err, "device discovery refresh failed");
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "device discovery refresh task failed");
                    }
                }
                devices.resolve_hostnames().await;
            }
        })
    }

    async fn resolve_hostnames(self: &Arc<Self>) {
        let Some(resolver) = self.resolver.clone() else {
            return;
        };
        if !resolver.is_configured() {
            return;
        }
        let ips = self.ptr_candidates();
        if ips.is_empty() {
            return;
        }
        let mut tasks = tokio::task::JoinSet::new();
        for ip in ips {
            let resolver = Arc::clone(&resolver);
            tasks.spawn(async move { (ip, resolver.lookup_hostname(ip).await) });
        }
        let mut resolved = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            if let Ok((ip, name)) = joined {
                resolved.push((ip, name.filter(|value| !value.trim().is_empty())));
            }
        }
        if resolved.is_empty() {
            return;
        }
        let mut state = self.lock();
        for (ip, name) in resolved {
            state.ptr.insert(
                ip,
                PtrEntry {
                    name: name.clone(),
                    checked: Instant::now(),
                },
            );
            if let Some(host) = name {
                for record in state.devices.values_mut() {
                    if record.ip == Some(ip) && record.hostname.is_none() {
                        record.hostname = Some(host.clone());
                    }
                }
            }
        }
    }

    fn ptr_candidates(&self) -> Vec<IpAddr> {
        let state = self.lock();
        let now = Instant::now();
        let mut ips = BTreeSet::new();
        for record in state.devices.values() {
            let Some(ip) = record.ip else {
                continue;
            };
            let has_client_source = record.sources.iter().any(|source| source != "neighbor");
            if record.hostname.is_some() || !has_client_source || !Self::is_ptr_target(ip) {
                continue;
            }
            let fresh = state.ptr.get(&ip).is_some_and(|entry| {
                let ttl = if entry.name.is_some() {
                    PTR_POSITIVE_TTL
                } else {
                    PTR_NEGATIVE_TTL
                };
                now.saturating_duration_since(entry.checked) < ttl
            });
            if !fresh {
                ips.insert(ip);
            }
        }
        ips.into_iter().take(MAX_PTR_LOOKUPS).collect()
    }

    fn is_ptr_target(ip: IpAddr) -> bool {
        let unicast = match ip {
            IpAddr::V4(v4) => {
                !v4.is_unspecified()
                    && !v4.is_loopback()
                    && !v4.is_broadcast()
                    && !v4.is_multicast()
            }
            IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_loopback() && !v6.is_multicast(),
        };
        unicast && crate::dns_settings::is_private_ip(ip)
    }

    /// Best display name for each discovered client IP, for query-log/stat
    /// labels. User labels and configured client names beat DNS hostnames.
    pub(crate) fn names_by_ip(&self) -> Result<HashMap<IpAddr, String>, Error> {
        let metas = self.store.device_metas()?;
        let state = self.lock();
        let mut names = HashMap::new();
        for record in state.devices.values() {
            let Some(ip) = record.ip else {
                continue;
            };
            let label = metas
                .get(&record.key)
                .and_then(|meta| meta.label.as_deref());
            let name = [
                label,
                record.client_name.as_deref(),
                record.wireguard_peer_name.as_deref(),
                record.hostname.as_deref(),
            ]
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|name| !name.is_empty());
            if let Some(name) = name {
                names.entry(ip).or_insert_with(|| name.to_string());
            }
        }
        Ok(names)
    }

    /// Refreshes the snapshot when it is missing or older than 2 s.
    pub(crate) async fn ensure_fresh(self: &Arc<Self>) -> Result<(), Error> {
        let stale = {
            let state = self.lock();
            state
                .last_refresh
                .is_none_or(|at| at.elapsed() >= LAZY_REFRESH_AFTER)
        };
        if !stale {
            return Ok(());
        }
        let worker = Arc::clone(self);
        tokio::task::spawn_blocking(move || worker.refresh())
            .await
            .map_err(|err| Error::State(format!("device refresh task failed: {err}")))?
    }

    pub(crate) async fn list(self: &Arc<Self>) -> Result<Vec<DeviceView>, Error> {
        self.ensure_fresh().await?;
        let overrides = self.store.device_metas()?;
        let state = self.lock();
        Ok(views::views(&state.devices, &overrides))
    }

    pub(crate) async fn view(self: &Arc<Self>, key: &str) -> Result<Option<DeviceView>, Error> {
        self.ensure_fresh().await?;
        let meta = self.store.device_meta(key)?;
        let state = self.lock();
        Ok(state
            .devices
            .get(key)
            .map(|record| views::view(record, meta.as_ref())))
    }

    pub(crate) async fn contains(self: &Arc<Self>, key: &str) -> Result<bool, Error> {
        self.ensure_fresh().await?;
        Ok(self.lock().devices.contains_key(key))
    }

    fn refresh(&self) -> Result<(), Error> {
        let now = crate::state::unix_now();
        let observations = self.collect(now)?;
        let mut state = self.lock();
        merge::apply(&mut state.devices, &observations, now);
        state.last_refresh = Some(Instant::now());
        Ok(())
    }

    fn collect(&self, now: i64) -> Result<Observations, Error> {
        let paths = self.lease_paths();
        let clients = self
            .store
            .clients()?
            .into_iter()
            .map(|row| ClientRecord {
                id: row.id,
                name: row.name,
                ip: row.ip,
            })
            .collect();
        let wg_peers = self
            .store
            .wireguard_peers()?
            .into_iter()
            .map(|peer| WgPeer {
                name: if peer.name.trim().is_empty() {
                    peer.tunnel_ip.to_string()
                } else {
                    peer.name
                },
                ip: IpAddr::V4(peer.tunnel_ip),
            })
            .collect();
        let mut lease_observations = leases::read_leases(&paths, now);
        lease_observations.extend(self.dhcp_leases(now)?);
        Ok(Observations {
            neighbors: neighbor::neighbors(),
            leases: lease_observations,
            clients,
            wg_peers,
            dns: self.dns_activity(now),
        })
    }

    /// Active leases from the built-in DHCP server plus static reservations
    /// (infinite expiry) that are not currently assigned.
    fn dhcp_leases(&self, now: i64) -> Result<Vec<types::Lease>, Error> {
        let active = self.store.dhcp_active_leases(now)?;
        let statics = self.store.dhcp_static_leases()?;
        let mut leases: Vec<types::Lease> = active
            .into_iter()
            .map(|row| types::Lease {
                ip: IpAddr::V4(row.ip),
                mac: Some(row.mac),
                hostname: row.hostname,
                expires_unix: row.expires_unix,
            })
            .collect();
        for reservation in statics {
            let ip = IpAddr::V4(reservation.ip);
            let seen = leases.iter().any(|lease| {
                lease.mac.as_deref() == Some(reservation.mac.as_str()) || lease.ip == ip
            });
            if !seen {
                leases.push(types::Lease {
                    ip,
                    mac: Some(reservation.mac),
                    hostname: reservation.hostname,
                    expires_unix: None,
                });
            }
        }
        Ok(leases)
    }

    fn lease_paths(&self) -> Vec<PathBuf> {
        if !self.lease_files.is_empty() {
            return self.lease_files.clone();
        }
        leases::default_paths()
            .into_iter()
            .filter(|path| path.is_file())
            .collect()
    }

    fn dns_activity(&self, now: i64) -> Vec<DnsActivity> {
        let Some(log) = &self.log else {
            return Vec::new();
        };
        let rows = match log.client_activity(now - QUERY_WINDOW_SECS) {
            Ok(rows) => rows,
            // A missing or unreadable query log means no DNS-derived devices.
            Err(_) => return Vec::new(),
        };
        rows.into_iter()
            .filter_map(|row| {
                let ip = row.client.trim().parse::<IpAddr>().ok()?;
                Some(DnsActivity {
                    ip,
                    queries_24h: row.queries,
                    last_seen_unix: row.last_seen_unix,
                })
            })
            .collect()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
