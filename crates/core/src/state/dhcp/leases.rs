//! Static reservations, active leases and declined addresses.

use std::net::Ipv4Addr;

use rusqlite::{OptionalExtension, params};

use crate::error::{Error, Result};
use crate::state::{Store, conflict_or, sql_error};

use super::{DhcpLeaseRow, DhcpStaticLeaseRow, parse_ip};

const LEASE_COLUMNS: &str = "mac, ip, hostname, expires_unix, static, updated_unix";

fn static_lease_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DhcpStaticLeaseRow> {
    Ok(DhcpStaticLeaseRow {
        id: row.get(0)?,
        mac: row.get(1)?,
        ip: parse_ip(row.get(2)?)?,
        hostname: row.get(3)?,
    })
}

fn lease_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DhcpLeaseRow> {
    Ok(DhcpLeaseRow {
        mac: row.get(0)?,
        ip: parse_ip(row.get(1)?)?,
        hostname: row.get(2)?,
        expires_unix: row.get(3)?,
        is_static: row.get::<_, i64>(4)? != 0,
        updated_unix: row.get(5)?,
    })
}

impl Store {
    // ----------------------------------------------------- static leases ----

    pub fn dhcp_static_leases(&self) -> Result<Vec<DhcpStaticLeaseRow>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare("SELECT id, mac, ip, hostname FROM dhcp_static_leases ORDER BY ip, id")
            .map_err(sql_error)?;
        let rows = statement
            .query_map([], static_lease_row)
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        Ok(rows)
    }

    pub fn dhcp_static_lease(&self, id: i64) -> Result<Option<DhcpStaticLeaseRow>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, mac, ip, hostname FROM dhcp_static_leases WHERE id = ?1",
            params![id],
            static_lease_row,
        )
        .optional()
        .map_err(sql_error)
    }

    /// Inserts a reservation and drops any active lease the reservation
    /// supersedes (same MAC or same IP).
    pub fn insert_dhcp_static_lease(
        &self,
        mac: &str,
        ip: Ipv4Addr,
        hostname: Option<&str>,
    ) -> Result<DhcpStaticLeaseRow> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        tx.execute(
            "INSERT INTO dhcp_static_leases (mac, ip, hostname) VALUES (?1, ?2, ?3)",
            params![mac, ip.to_string(), hostname],
        )
        .map_err(|err| {
            conflict_or(
                err,
                format!("static lease already exists for {mac} or {ip}"),
            )
        })?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "DELETE FROM dhcp_leases WHERE mac = ?1 OR ip = ?2",
            params![mac, ip.to_string()],
        )
        .map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        Ok(DhcpStaticLeaseRow {
            id,
            mac: mac.to_string(),
            ip,
            hostname: hostname.map(str::to_string),
        })
    }

    /// Replaces every field of a reservation; returns `NotFound` for a missing id.
    pub fn update_dhcp_static_lease(
        &self,
        id: i64,
        mac: &str,
        ip: Ipv4Addr,
        hostname: Option<&str>,
    ) -> Result<DhcpStaticLeaseRow> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        let old: Option<(String, String)> = tx
            .query_row(
                "SELECT mac, ip FROM dhcp_static_leases WHERE id = ?1",
                params![id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_error)?;
        let Some((old_mac, old_ip)) = old else {
            return Err(Error::NotFound);
        };
        tx.execute(
            "UPDATE dhcp_static_leases SET mac = ?2, ip = ?3, hostname = ?4 WHERE id = ?1",
            params![id, mac, ip.to_string(), hostname],
        )
        .map_err(|err| {
            conflict_or(
                err,
                format!("static lease already exists for {mac} or {ip}"),
            )
        })?;
        let ip_text = ip.to_string();
        tx.execute(
            "DELETE FROM dhcp_leases WHERE mac IN (?1, ?2) OR ip IN (?3, ?4)",
            params![old_mac, mac, old_ip, ip_text],
        )
        .map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        Ok(DhcpStaticLeaseRow {
            id,
            mac: mac.to_string(),
            ip,
            hostname: hostname.map(str::to_string),
        })
    }

    /// Deletes a reservation and any active lease for its MAC or IP.
    pub fn delete_dhcp_static_lease(&self, id: i64) -> Result<()> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        let old: Option<(String, String)> = tx
            .query_row(
                "SELECT mac, ip FROM dhcp_static_leases WHERE id = ?1",
                params![id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_error)?;
        let Some((mac, ip)) = old else {
            return Err(Error::NotFound);
        };
        tx.execute("DELETE FROM dhcp_static_leases WHERE id = ?1", params![id])
            .map_err(sql_error)?;
        tx.execute(
            "DELETE FROM dhcp_leases WHERE mac = ?1 OR ip = ?2",
            params![mac, ip],
        )
        .map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        Ok(())
    }

    // ----------------------------------------------------- active leases ----

    pub fn dhcp_leases(&self) -> Result<Vec<DhcpLeaseRow>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare(&format!(
                "SELECT {LEASE_COLUMNS} FROM dhcp_leases ORDER BY ip"
            ))
            .map_err(sql_error)?;
        let rows = statement
            .query_map([], lease_row)
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        Ok(rows)
    }

    /// Active leases: unexpired dynamic rows plus static reservations with no expiry.
    pub fn dhcp_active_leases(&self, now: i64) -> Result<Vec<DhcpLeaseRow>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare(&format!(
                "SELECT {LEASE_COLUMNS} FROM dhcp_leases \
                 WHERE expires_unix IS NULL OR expires_unix > ?1 ORDER BY ip"
            ))
            .map_err(sql_error)?;
        let rows = statement
            .query_map(params![now], lease_row)
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        Ok(rows)
    }

    /// Inserts or replaces the lease held by `lease.mac`. A lease for the same
    /// IP but a different MAC is a conflict.
    pub fn upsert_dhcp_lease(&self, lease: &DhcpLeaseRow) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO dhcp_leases (mac, ip, hostname, expires_unix, static, updated_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT(mac) DO UPDATE SET ip = excluded.ip, hostname = excluded.hostname, \
             expires_unix = excluded.expires_unix, static = excluded.static, \
             updated_unix = excluded.updated_unix",
            params![
                lease.mac,
                lease.ip.to_string(),
                lease.hostname,
                lease.expires_unix,
                i64::from(lease.is_static),
                lease.updated_unix,
            ],
        )
        .map_err(|err| conflict_or(err, format!("address {} is already leased", lease.ip)))?;
        Ok(())
    }

    pub fn delete_dhcp_lease(&self, mac: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute("DELETE FROM dhcp_leases WHERE mac = ?1", params![mac])
            .map_err(sql_error)?;
        Ok(())
    }

    /// Removes expired dynamic leases; returns how many rows were deleted.
    pub fn prune_dhcp_leases(&self, now: i64) -> Result<usize> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM dhcp_leases WHERE expires_unix IS NOT NULL AND expires_unix <= ?1",
            params![now],
        )
        .map_err(sql_error)
    }

    // ---------------------------------------------------------- declined ----

    /// Records a DHCPDECLINE: frees any lease on `ip` and blocks it until `now + cooldown`.
    pub fn decline_dhcp_ip(&self, ip: Ipv4Addr, now: i64) -> Result<()> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        let ip_text = ip.to_string();
        tx.execute("DELETE FROM dhcp_leases WHERE ip = ?1", params![ip_text])
            .map_err(sql_error)?;
        tx.execute(
            "INSERT INTO dhcp_declined (ip, declined_unix) VALUES (?1, ?2) \
             ON CONFLICT(ip) DO UPDATE SET declined_unix = excluded.declined_unix",
            params![ip_text, now],
        )
        .map_err(sql_error)?;
        tx.commit().map_err(sql_error)?;
        Ok(())
    }

    /// Declined addresses recorded strictly after `since`.
    pub fn dhcp_declined_ips(&self, since: i64) -> Result<Vec<Ipv4Addr>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare("SELECT ip FROM dhcp_declined WHERE declined_unix > ?1 ORDER BY ip")
            .map_err(sql_error)?;
        let rows = statement
            .query_map(params![since], |row| row.get::<_, String>(0))
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        Ok(rows
            .into_iter()
            .filter_map(|text| text.parse::<Ipv4Addr>().ok())
            .collect())
    }

    pub fn prune_dhcp_declined(&self, before: i64) -> Result<usize> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM dhcp_declined WHERE declined_unix <= ?1",
            params![before],
        )
        .map_err(sql_error)
    }
}
