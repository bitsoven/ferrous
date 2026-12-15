//! DHCPv4 settings, live leases and static reservations API methods.

use ferrous_api::{
    ApiError, DhcpLeaseView, DhcpSettingsInput, DhcpStaticLeaseInput, DhcpStaticLeaseView, DhcpView,
};

use super::{ApiBackend, api};
use crate::dhcp::{DhcpSettings, validate_static_lease};
use crate::state::{DhcpLeaseRow, DhcpStaticLeaseRow};

impl ApiBackend {
    pub(super) async fn dhcp_api(&self) -> Result<DhcpView, ApiError> {
        self.dhcp_view().await
    }

    pub(super) async fn update_dhcp_settings_api(
        &self,
        input: DhcpSettingsInput,
    ) -> Result<DhcpView, ApiError> {
        let next = DhcpSettings::from_input(&input).map_err(api)?;
        let previous = self.dhcp.settings().map_err(api)?;
        self.store
            .save_dhcp_settings_row(&next.to_row())
            .map_err(api)?;
        if let Err(err) = self.dhcp.apply(&next).await {
            // Keep saved settings and the running server consistent with the
            // configuration the UI can actually use.
            let _ = self.store.save_dhcp_settings_row(&previous.to_row());
            let _ = self.dhcp.apply(&previous).await;
            return Err(ApiError::Invalid(format!(
                "cannot apply DHCP settings: {err}"
            )));
        }
        self.dhcp_view().await
    }

    pub(super) async fn dhcp_leases_api(&self) -> Result<Vec<DhcpLeaseView>, ApiError> {
        let now = crate::state::unix_now();
        let rows = self.store.dhcp_active_leases(now).map_err(api)?;
        Ok(rows.into_iter().map(lease_view).collect())
    }

    pub(super) async fn dhcp_static_leases_api(
        &self,
    ) -> Result<Vec<DhcpStaticLeaseView>, ApiError> {
        let rows = self.store.dhcp_static_leases().map_err(api)?;
        Ok(rows.into_iter().map(static_view).collect())
    }

    pub(super) async fn add_dhcp_static_lease_api(
        &self,
        input: DhcpStaticLeaseInput,
    ) -> Result<DhcpStaticLeaseView, ApiError> {
        let settings = self.dhcp.settings().map_err(api)?;
        let (mac, ip, hostname) = parse_static(&input, &settings)?;
        let row = self
            .store
            .insert_dhcp_static_lease(&mac, ip, hostname.as_deref())
            .map_err(api)?;
        self.dhcp.notify_changed().await;
        Ok(static_view(row))
    }

    pub(super) async fn patch_dhcp_static_lease_api(
        &self,
        id: i64,
        input: DhcpStaticLeaseInput,
    ) -> Result<DhcpStaticLeaseView, ApiError> {
        let settings = self.dhcp.settings().map_err(api)?;
        let (mac, ip, hostname) = parse_static(&input, &settings)?;
        let row = self
            .store
            .update_dhcp_static_lease(id, &mac, ip, hostname.as_deref())
            .map_err(api)?;
        self.dhcp.notify_changed().await;
        Ok(static_view(row))
    }

    pub(super) async fn delete_dhcp_static_lease_api(&self, id: i64) -> Result<(), ApiError> {
        self.store.delete_dhcp_static_lease(id).map_err(api)?;
        self.dhcp.notify_changed().await;
        Ok(())
    }

    async fn dhcp_view(&self) -> Result<DhcpView, ApiError> {
        let settings = self.dhcp.settings().map_err(api)?;
        let running = self.dhcp.is_running().await;
        let now = crate::state::unix_now();
        let active_leases = self.store.dhcp_active_leases(now).map_err(api)?.len();
        Ok(DhcpView {
            enabled: settings.enabled,
            running,
            listen: settings.listen.to_string(),
            range_start: optional_ip(settings.range_start),
            range_end: optional_ip(settings.range_end),
            subnet_mask: settings.subnet_mask.to_string(),
            gateway: optional_ip(settings.gateway),
            lease_time_secs: settings.lease_time_secs,
            dns_servers: settings
                .dns_servers
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            active_leases,
        })
    }
}

fn parse_static(
    input: &DhcpStaticLeaseInput,
    settings: &DhcpSettings,
) -> Result<(String, std::net::Ipv4Addr, Option<String>), ApiError> {
    let (mac, ip, hostname) =
        validate_static_lease(&input.mac, &input.ip, input.hostname.as_deref())
            .map_err(ApiError::Invalid)?;
    settings.validate_static_ip(ip).map_err(ApiError::Invalid)?;
    Ok((mac, ip, hostname))
}

fn optional_ip(ip: Option<std::net::Ipv4Addr>) -> String {
    ip.map(|ip| ip.to_string()).unwrap_or_default()
}

fn lease_view(row: DhcpLeaseRow) -> DhcpLeaseView {
    DhcpLeaseView {
        mac: row.mac,
        ip: row.ip.to_string(),
        hostname: row.hostname,
        expires_unix: row.expires_unix,
        is_static: row.is_static,
    }
}

fn static_view(row: DhcpStaticLeaseRow) -> DhcpStaticLeaseView {
    DhcpStaticLeaseView {
        id: row.id,
        mac: row.mac,
        ip: row.ip.to_string(),
        hostname: row.hostname,
    }
}
