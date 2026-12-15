//! Owns the running DHCPv4 UDP endpoint: binds the configured listen address
//! when enabled, answers datagrams through [`DhcpCore`], persists lease changes
//! and stops/rebinds when settings change.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;

use super::core::{DhcpCore, LeaseChange, ReplyTarget};
use super::settings::{DECLINE_COOLDOWN_SECS, DhcpSettings};
use crate::error::Result;
use crate::state::{DhcpLeaseRow, DhcpStaticLeaseRow, Store};

const CLIENT_PORT: u16 = 68;
const SERVER_PORT: u16 = 67;
const MAX_DATAGRAM: usize = 2048;
const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

struct Running {
    control: mpsc::UnboundedSender<()>,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

pub(crate) struct DhcpManager {
    store: Arc<Store>,
    running: Mutex<Option<Running>>,
}

impl DhcpManager {
    pub(crate) fn new(store: Arc<Store>) -> Arc<Self> {
        Arc::new(Self {
            store,
            running: Mutex::new(None),
        })
    }

    pub(crate) fn settings(&self) -> Result<DhcpSettings> {
        let row = self.store.dhcp_settings_row()?;
        DhcpSettings::from_row(&row)
    }

    pub(crate) async fn is_running(&self) -> bool {
        self.running.lock().await.is_some()
    }

    /// Loads saved settings and applies them live.
    pub(crate) async fn reload(&self) -> std::result::Result<(), String> {
        let settings = self.settings().map_err(|err| err.to_string())?;
        self.apply(&settings).await
    }

    /// Stops the current socket (if any) and starts from `settings` when enabled.
    pub(crate) async fn apply(&self, settings: &DhcpSettings) -> std::result::Result<(), String> {
        let mut running = self.running.lock().await;
        stop_running(running.take()).await;
        if !settings.enabled {
            return Ok(());
        }

        let socket = UdpSocket::bind(settings.listen)
            .await
            .map_err(|err| format!("cannot bind {}: {err}", settings.listen))?;
        socket
            .set_broadcast(true)
            .map_err(|err| format!("cannot enable broadcast on {}: {err}", settings.listen))?;
        let server_id = detect_server_id(settings);
        let core = load_core(&self.store, settings.clone(), server_id)?;

        let (shutdown, wait) = oneshot::channel();
        let (control, control_rx) = mpsc::unbounded_channel();
        let store = Arc::clone(&self.store);
        let task = tokio::spawn(async move {
            run(socket, store, core, wait, control_rx).await;
        });
        tracing::info!(
            listen = %settings.listen,
            %server_id,
            range = ?(settings.range_start, settings.range_end),
            "DHCP server running"
        );
        *running = Some(Running {
            control,
            shutdown,
            task,
        });
        Ok(())
    }

    /// Asks a running endpoint to reload static reservations and lease state
    /// from the store; no-op when DHCP is stopped.
    pub(crate) async fn notify_changed(&self) {
        let running = self.running.lock().await;
        if let Some(current) = running.as_ref() {
            let _ = current.control.send(());
        }
    }

    pub(crate) async fn stop(&self) {
        let mut running = self.running.lock().await;
        stop_running(running.take()).await;
    }
}

async fn stop_running(current: Option<Running>) {
    let Some(current) = current else {
        return;
    };
    let _ = current.shutdown.send(());
    if tokio::time::timeout(Duration::from_secs(2), current.task)
        .await
        .is_err()
    {
        tracing::warn!("DHCP task did not stop within 2s");
    }
}

async fn run(
    socket: UdpSocket,
    store: Arc<Store>,
    mut core: DhcpCore,
    mut shutdown: oneshot::Receiver<()>,
    mut control: mpsc::UnboundedReceiver<()>,
) {
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let mut ticker = tokio::time::interval(PRUNE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            changed = control.recv() => {
                if changed.is_none() {
                    break;
                }
                reload_core(&store, &mut core);
            }
            _ = ticker.tick() => prune_tick(&store, &mut core),
            result = socket.recv_from(&mut buffer) => match result {
                Ok((len, src)) => {
                    handle_datagram(&socket, &store, &mut core, buffer.get(..len).unwrap_or(&[]), src).await;
                }
                Err(err) => tracing::warn!(error = %err, "DHCP socket receive failed"),
            },
        }
    }
}

async fn handle_datagram(
    socket: &UdpSocket,
    store: &Store,
    core: &mut DhcpCore,
    bytes: &[u8],
    src: SocketAddr,
) {
    if !src.is_ipv4() {
        return;
    }
    let now = crate::state::unix_now();
    let outcome = core.handle(bytes, src, now);
    if let Some(change) = &outcome.change {
        persist_change(store, change);
    }
    let Some(reply) = outcome.reply else {
        return;
    };
    let dst = reply_destination(&reply.target, src);
    if let Err(err) = socket.send_to(&reply.bytes, dst).await {
        tracing::warn!(%dst, error = %err, "DHCP reply send failed");
    }
}

/// RFC 2131 destinations; a client sending from a non-standard source port
/// (custom clients, unprivileged tests) gets the reply on that socket instead.
fn reply_destination(target: &ReplyTarget, src: SocketAddr) -> SocketAddr {
    if src.port() != CLIENT_PORT {
        return src;
    }
    match target {
        ReplyTarget::Relay(ip) => SocketAddr::from((*ip, SERVER_PORT)),
        ReplyTarget::Unicast(ip) => SocketAddr::from((*ip, CLIENT_PORT)),
        ReplyTarget::Broadcast => SocketAddr::from((Ipv4Addr::BROADCAST, CLIENT_PORT)),
    }
}

fn persist_change(store: &Store, change: &LeaseChange) {
    let result = match change {
        LeaseChange::Upsert(lease) => store
            .prune_dhcp_leases(lease.updated_unix)
            .and_then(|_| store.upsert_dhcp_lease(lease)),
        LeaseChange::DeleteMac(mac) => store.delete_dhcp_lease(mac),
        LeaseChange::Decline { ip, at } => store.decline_dhcp_ip(*ip, *at),
    };
    if let Err(err) = result {
        tracing::warn!(error = %err, "DHCP lease persistence failed");
    }
}

fn prune_tick(store: &Store, core: &mut DhcpCore) {
    let now = crate::state::unix_now();
    core.prune(now);
    if let Err(err) = store.prune_dhcp_leases(now) {
        tracing::warn!(error = %err, "DHCP lease prune failed");
    }
    if let Err(err) = store.prune_dhcp_declined(now - DECLINE_COOLDOWN_SECS) {
        tracing::warn!(error = %err, "DHCP decline prune failed");
    }
}

fn load_core(
    store: &Store,
    settings: DhcpSettings,
    server_id: Ipv4Addr,
) -> std::result::Result<DhcpCore, String> {
    let now = crate::state::unix_now();
    let (leases, static_leases, declined) = load_parts(store, now)?;
    Ok(DhcpCore::new(
        settings,
        server_id,
        leases,
        static_leases,
        declined,
    ))
}

type Loaded = (
    Vec<DhcpLeaseRow>,
    Vec<DhcpStaticLeaseRow>,
    Vec<(Ipv4Addr, i64)>,
);

fn load_parts(store: &Store, now: i64) -> std::result::Result<Loaded, String> {
    let leases = store
        .dhcp_active_leases(now)
        .map_err(|err| err.to_string())?;
    let static_leases = store.dhcp_static_leases().map_err(|err| err.to_string())?;
    let declined = store
        .dhcp_declined_ips(now - DECLINE_COOLDOWN_SECS)
        .map_err(|err| err.to_string())?
        .into_iter()
        .map(|ip| (ip, now))
        .collect();
    Ok((leases, static_leases, declined))
}

fn reload_core(store: &Store, core: &mut DhcpCore) {
    let now = crate::state::unix_now();
    match load_parts(store, now) {
        Ok((leases, static_leases, declined)) => {
            core.leases = leases;
            core.static_leases = static_leases;
            core.declined = declined;
            core.prune(now);
        }
        Err(err) => tracing::warn!(error = %err, "DHCP state reload failed"),
    }
}

/// Server identifier: the specific listen IP, else the local IP used to reach
/// the gateway, else the gateway itself.
fn detect_server_id(settings: &DhcpSettings) -> Ipv4Addr {
    match settings.listen.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => return ip,
        _ => {}
    }
    if let Some(gateway) = settings.gateway
        && let Some(local) = local_ip_toward(gateway)
    {
        return local;
    }
    settings.gateway.unwrap_or(Ipv4Addr::LOCALHOST)
}

fn local_ip_toward(target: Ipv4Addr) -> Option<Ipv4Addr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((target, 53)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}
