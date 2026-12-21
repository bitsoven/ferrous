//! Backend construction and shared dependencies.

use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::cache::Cache;
use crate::devices::Devices;
use crate::dhcp::DhcpManager;
use crate::dns_settings::SharedDns;
use crate::error::Error;
use crate::filter::Filter;
use crate::guardian::Guardian;
use crate::logquery::LogReader;
use crate::source;
use crate::state::Store;
use crate::wg_manager::WireguardManager;

pub(crate) struct ApiBackend {
    pub(super) store: Arc<Store>,
    pub(super) filter: Filter,
    pub(super) cache: Arc<Mutex<Cache>>,
    pub(super) log: Option<LogReader>,
    pub(super) http: reqwest::Client,
    pub(super) guardian: Arc<Guardian>,
    pub(super) alert_categories: Vec<String>,
    pub(super) alert_webhook_configured: bool,
    pub(super) wireguard: Arc<WireguardManager>,
    pub(super) dhcp: Arc<DhcpManager>,
    pub(super) devices: Arc<Devices>,
    pub(super) dns: SharedDns,
    pub(super) encryption: Arc<crate::encryption::EncryptionManager>,
    pub(super) started: Instant,
    pub(super) querylog_retention: Arc<AtomicU32>,
}

/// Everything the API backend needs, bundled to keep `new` readable.
pub(crate) struct ApiBackendDeps {
    pub store: Arc<Store>,
    pub filter: Filter,
    pub cache: Arc<Mutex<Cache>>,
    pub log_path: Option<std::path::PathBuf>,
    pub log_totals: Option<Arc<crate::querylog::LogTotals>>,
    pub guardian: Arc<Guardian>,
    pub alert_categories: Vec<String>,
    pub alert_webhook_configured: bool,
    pub wireguard: Arc<WireguardManager>,
    pub dhcp: Arc<DhcpManager>,
    pub devices: Arc<Devices>,
    pub dns: SharedDns,
    pub querylog_retention: Arc<AtomicU32>,
    pub encryption: Arc<crate::encryption::EncryptionManager>,
}

impl ApiBackend {
    pub(crate) fn new(deps: ApiBackendDeps) -> Result<Self, Error> {
        Ok(Self {
            store: deps.store,
            filter: deps.filter,
            cache: deps.cache,
            log: deps.log_path.map(|path| match deps.log_totals {
                Some(totals) => LogReader::with_totals(path, totals),
                None => LogReader::new(path),
            }),
            http: source::http_client()?,
            guardian: deps.guardian,
            alert_categories: deps.alert_categories,
            alert_webhook_configured: deps.alert_webhook_configured,
            wireguard: deps.wireguard,
            dhcp: deps.dhcp,
            devices: deps.devices,
            dns: deps.dns,
            encryption: deps.encryption,
            started: Instant::now(),
            querylog_retention: deps.querylog_retention,
        })
    }
}
