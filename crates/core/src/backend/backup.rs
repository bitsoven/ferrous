//! Configuration backup/restore API methods and the live resync after a
//! restore commit.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use ferrous_api::{ApiError, BackupDocument, RestoreSummary};

use super::{ApiBackend, api};
use crate::dhcp::DhcpSettings;
use crate::dns_settings::{DnsSettings, RuntimeDns, runtime};
use crate::error::Error;

impl ApiBackend {
    pub(super) fn effective_alert_categories(&self) -> Vec<String> {
        self.store
            .alert_categories()
            .ok()
            .flatten()
            .unwrap_or_else(|| self.alert_categories.clone())
    }

    pub(super) async fn backup_api(&self) -> Result<BackupDocument, ApiError> {
        let retention = self.querylog_retention.load(Ordering::Relaxed);
        crate::backup::export(&self.store, self.effective_alert_categories(), retention)
            .map_err(api)
    }

    pub(super) async fn restore_backup_api(
        &self,
        document: BackupDocument,
    ) -> Result<RestoreSummary, ApiError> {
        document.validate_envelope()?;
        let old_list_ids: Vec<i64> = self
            .store
            .lists()
            .map_err(api)?
            .into_iter()
            .map(|row| row.id)
            .collect();
        let mut summary = crate::backup::restore(&self.store, document).map_err(api)?;

        // Old list matchers and cache snapshots belong to the replaced rows.
        for id in old_list_ids {
            crate::lists::uninstall_list(&self.store, &self.filter, id);
        }
        let mut restart_required = self.resync_lists();
        restart_required |= self.resync_runtime();
        restart_required |= self.resync_dns();
        restart_required |= self.resync_dhcp().await;
        summary.restart_required = restart_required;
        Ok(summary)
    }

    /// Restored list rows are reset, so their compiled matchers are reloaded in
    /// the background; the refresh supervisor retries any failed fetch.
    fn resync_lists(&self) -> bool {
        let lists = match self.store.enabled_lists() {
            Ok(lists) => lists,
            Err(err) => {
                tracing::warn!(error = %err, "could not read restored lists");
                return true;
            }
        };
        for row in lists {
            crate::list_cache::remove(&self.store, row.id);
            let client = self.http.clone();
            let store = Arc::clone(&self.store);
            let filter = self.filter.clone();
            tokio::spawn(async move {
                if let Err(err) = crate::lists::install_list(&client, &store, &filter, row.id).await
                {
                    tracing::warn!(
                        url = %row.url,
                        error = %err,
                        "restored list failed to load; supervisor will retry"
                    );
                }
            });
        }
        false
    }

    /// Rebuilds the in-memory rule, service, scope, blocking, safety, Guardian
    /// and query-log settings from the committed rows.
    fn resync_runtime(&self) -> bool {
        let mut restart_required = false;
        if let Err(err) = self.store.safety().reload(&self.store) {
            tracing::warn!(error = %err, "could not reload rewrites/safety after restore");
            restart_required = true;
        }
        if let Err(err) = crate::rules::sync_filter(&self.store, &self.filter) {
            tracing::warn!(error = %err, "could not reload rules after restore");
            restart_required = true;
        }
        if let Err(err) = crate::services::sync_filter(&self.store, &self.filter) {
            tracing::warn!(error = %err, "could not reload services after restore");
            restart_required = true;
        }
        if let Err(err) = crate::lists::sync_clients(&self.store, &self.filter) {
            tracing::warn!(error = %err, "could not reload client scopes after restore");
            restart_required = true;
        }
        match self.store.blocking_settings() {
            Ok(settings) => self.filter.with_mut(|state| state.blocking = settings),
            Err(err) => {
                tracing::warn!(error = %err, "could not reload blocking mode after restore");
                restart_required = true;
            }
        }
        if let Err(err) = self.guardian.reload() {
            tracing::warn!(error = %err, "could not reload Guardian state after restore");
            restart_required = true;
        }
        let fallback = self.querylog_retention.load(Ordering::Relaxed);
        match self.store.querylog_settings(fallback) {
            Ok(saved) => self
                .querylog_retention
                .store(saved.retention_days, Ordering::Relaxed),
            Err(err) => {
                tracing::warn!(error = %err, "could not reload query-log settings after restore");
                restart_required = true;
            }
        }
        restart_required
    }

    /// Applies the restored DNS settings and cache policy to the running
    /// resolver. A compile/apply failure keeps the committed row and asks for a
    /// restart instead of pretending the live runtime changed.
    fn resync_dns(&self) -> bool {
        let result = (|| -> crate::Result<()> {
            let text = self
                .store
                .dns_settings()?
                .ok_or_else(|| Error::State("dns settings are not seeded".into()))?;
            let settings = DnsSettings::from_db_json(&text)?;
            let compiled = Arc::new(RuntimeDns::compile(&settings)?);
            {
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                cache.apply(
                    settings.cache.enabled,
                    settings.cache.capacity,
                    settings.cache.min_ttl,
                    settings.cache.max_ttl,
                );
            }
            runtime::replace(&self.dns, compiled);
            Ok(())
        })();
        match result {
            Ok(()) => false,
            Err(err) => {
                tracing::warn!(error = %err, "restored DNS settings could not be applied live");
                true
            }
        }
    }

    /// Restarts or stops the DHCP server with the restored settings. The
    /// committed row stays even if the live apply fails.
    async fn resync_dhcp(&self) -> bool {
        let settings = match self.store.dhcp_settings_row() {
            Ok(row) => match DhcpSettings::from_row(&row) {
                Ok(settings) => settings,
                Err(err) => {
                    tracing::warn!(error = %err, "could not load restored DHCP settings");
                    return true;
                }
            },
            Err(err) => {
                tracing::warn!(error = %err, "could not load restored DHCP settings");
                return true;
            }
        };
        match self.dhcp.apply(&settings).await {
            Ok(()) => false,
            Err(err) => {
                tracing::warn!(error = %err, "restored DHCP settings could not be applied live");
                true
            }
        }
    }
}
