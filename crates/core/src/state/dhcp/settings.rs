//! DHCP server settings persistence.

use crate::error::Result;
use crate::state::{Store, sql_error};
use rusqlite::{OptionalExtension, params};

use super::DhcpSettingsRow;

impl Store {
    // ----------------------------------------------------------- settings ----

    /// Saved DHCP settings, or the disabled defaults when none were saved.
    pub fn dhcp_settings_row(&self) -> Result<DhcpSettingsRow> {
        let conn = self.conn();
        let row = conn
            .query_row(
                "SELECT enabled, listen, range_start, range_end, subnet_mask, gateway, \
                 lease_time_secs, dns_servers FROM dhcp_settings WHERE id = 1",
                [],
                |row| {
                    Ok(DhcpSettingsRow {
                        enabled: row.get::<_, i64>(0)? != 0,
                        listen: row.get(1)?,
                        range_start: row.get(2)?,
                        range_end: row.get(3)?,
                        subnet_mask: row.get(4)?,
                        gateway: row.get(5)?,
                        lease_time_secs: row.get::<_, i64>(6)?.max(0) as u32,
                        dns_servers: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(sql_error)?;
        Ok(row.unwrap_or_default())
    }

    pub fn save_dhcp_settings_row(&self, settings: &DhcpSettingsRow) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO dhcp_settings \
             (id, enabled, listen, range_start, range_end, subnet_mask, gateway, lease_time_secs, dns_servers) \
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, listen = excluded.listen, \
             range_start = excluded.range_start, range_end = excluded.range_end, \
             subnet_mask = excluded.subnet_mask, gateway = excluded.gateway, \
             lease_time_secs = excluded.lease_time_secs, dns_servers = excluded.dns_servers",
            params![
                i64::from(settings.enabled),
                settings.listen,
                settings.range_start,
                settings.range_end,
                settings.subnet_mask,
                settings.gateway,
                i64::from(settings.lease_time_secs),
                settings.dns_servers,
            ],
        )
        .map_err(sql_error)?;
        Ok(())
    }
}
