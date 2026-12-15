//! WireGuard peer persistence: peers live in the state DB so the UI can manage
//! them; `[wireguard].peers` only seeds an empty table.

use std::net::Ipv4Addr;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::{Error, Result};
use crate::state::{Store, conflict_or, sql_error, unix_now};

const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS wg_peers (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT NOT NULL DEFAULT '',
    tunnel_ip      TEXT NOT NULL UNIQUE,
    public_key     TEXT NOT NULL UNIQUE,
    enabled        INTEGER NOT NULL DEFAULT 1,
    keepalive_secs INTEGER,
    created_unix   INTEGER NOT NULL
);";

const COLUMNS: &str = "id, name, tunnel_ip, enabled, public_key, keepalive_secs, created_unix";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPeer {
    pub id: i64,
    pub name: String,
    pub tunnel_ip: Ipv4Addr,
    pub public_key: String,
    pub enabled: bool,
    pub keepalive_secs: Option<u16>,
    pub created_unix: i64,
}

/// A peer from config, used only to seed an empty table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedPeer {
    pub name: String,
    pub tunnel_ip: Ipv4Addr,
    pub public_key: String,
    pub keepalive_secs: Option<u16>,
}

pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SCHEMA)
}

impl Store {
    pub fn wireguard_peers(&self) -> Result<Vec<StoredPeer>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare(&format!("SELECT {COLUMNS} FROM wg_peers ORDER BY id"))
            .map_err(sql_error)?;
        let rows = statement
            .query_map([], peer_row)
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        Ok(rows)
    }

    pub fn wireguard_peer(&self, id: i64) -> Result<Option<StoredPeer>> {
        let conn = self.conn();
        conn.query_row(
            &format!("SELECT {COLUMNS} FROM wg_peers WHERE id = ?1"),
            params![id],
            peer_row,
        )
        .optional()
        .map_err(sql_error)
    }

    pub fn insert_wireguard_peer(
        &self,
        name: &str,
        tunnel_ip: Ipv4Addr,
        public_key: &str,
        keepalive_secs: Option<u16>,
    ) -> Result<StoredPeer> {
        let name = name.trim();
        if name.len() > 64 {
            return Err(Error::Config(
                "peer name must be at most 64 characters".into(),
            ));
        }
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        tx.execute(
            "INSERT INTO wg_peers (name, tunnel_ip, public_key, keepalive_secs, created_unix) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                name,
                tunnel_ip.to_string(),
                public_key,
                keepalive_secs.map(i64::from),
                unix_now()
            ],
        )
        .map_err(|err| {
            conflict_or(
                err,
                format!("peer already exists for {tunnel_ip} or that public key"),
            )
        })?;
        let id = tx.last_insert_rowid();
        let row = tx
            .query_row(
                &format!("SELECT {COLUMNS} FROM wg_peers WHERE id = ?1"),
                params![id],
                peer_row,
            )
            .optional()
            .map_err(sql_error)?
            .ok_or_else(|| Error::State("peer disappeared after insert".into()))?;
        tx.commit().map_err(sql_error)?;
        Ok(row)
    }

    pub fn set_wireguard_peer_name(&self, id: i64, name: &str) -> Result<()> {
        let name = name.trim();
        if name.len() > 64 {
            return Err(Error::Config(
                "peer name must be at most 64 characters".into(),
            ));
        }
        self.execute(
            "UPDATE wg_peers SET name = ?2 WHERE id = ?1",
            params![id, name],
        )
    }

    pub fn set_wireguard_peer_enabled(&self, id: i64, enabled: bool) -> Result<()> {
        self.execute(
            "UPDATE wg_peers SET enabled = ?2 WHERE id = ?1",
            params![id, enabled],
        )
    }

    pub fn set_wireguard_peer_keepalive(&self, id: i64, keepalive: Option<u16>) -> Result<()> {
        self.execute(
            "UPDATE wg_peers SET keepalive_secs = ?2 WHERE id = ?1",
            params![id, keepalive.map(i64::from)],
        )
    }

    pub fn delete_wireguard_peer(&self, id: i64) -> Result<()> {
        self.execute("DELETE FROM wg_peers WHERE id = ?1", params![id])
    }

    /// Inserts config peers when the table is still empty. Returns how many were
    /// added; an existing table is never modified.
    pub fn seed_wireguard_peers(&self, seeds: &[SeedPeer]) -> Result<usize> {
        if !self.wireguard_peers()?.is_empty() {
            return Ok(0);
        }
        let mut added = 0;
        for seed in seeds {
            self.insert_wireguard_peer(
                &seed.name,
                seed.tunnel_ip,
                &seed.public_key,
                seed.keepalive_secs,
            )?;
            added += 1;
        }
        Ok(added)
    }
}

fn peer_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredPeer> {
    let ip_text: String = row.get(2)?;
    let tunnel_ip = ip_text
        .parse::<Ipv4Addr>()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(StoredPeer {
        id: row.get(0)?,
        name: row.get(1)?,
        tunnel_ip,
        public_key: row.get(4)?,
        enabled: row.get::<_, i64>(3)? != 0,
        keepalive_secs: row
            .get::<_, Option<i64>>(5)?
            .and_then(|value| u16::try_from(value).ok()),
        created_unix: row.get(6)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open(None).expect("store")
    }

    #[test]
    fn peer_crud_and_conflicts() {
        let store = store();
        let peer = store
            .insert_wireguard_peer("Phone", "10.64.0.2".parse().expect("ip"), "pk-1", Some(25))
            .expect("insert");
        assert_eq!(peer.name, "Phone");
        assert_eq!(peer.tunnel_ip, "10.64.0.2".parse::<Ipv4Addr>().expect("ip"));
        assert!(peer.enabled);

        let duplicate_ip =
            store.insert_wireguard_peer("Other", "10.64.0.2".parse().expect("ip"), "pk-2", None);
        assert!(matches!(duplicate_ip, Err(Error::Conflict(_))));
        let duplicate_key =
            store.insert_wireguard_peer("Other", "10.64.0.3".parse().expect("ip"), "pk-1", None);
        assert!(matches!(duplicate_key, Err(Error::Conflict(_))));

        store
            .set_wireguard_peer_name(peer.id, "Kid")
            .expect("rename");
        store
            .set_wireguard_peer_keepalive(peer.id, Some(15))
            .expect("keepalive");
        store
            .set_wireguard_peer_enabled(peer.id, false)
            .expect("disable");
        let updated = store.wireguard_peer(peer.id).expect("get").expect("row");
        assert_eq!(updated.name, "Kid");
        assert_eq!(updated.keepalive_secs, Some(15));
        assert!(!updated.enabled);

        store.delete_wireguard_peer(peer.id).expect("delete");
        assert!(matches!(
            store.delete_wireguard_peer(peer.id),
            Err(Error::NotFound)
        ));
        assert!(store.wireguard_peers().expect("list").is_empty());
    }

    #[test]
    fn seeds_only_an_empty_table() {
        let store = store();
        let seeds = vec![SeedPeer {
            name: "Phone".into(),
            tunnel_ip: "10.64.0.2".parse().expect("ip"),
            public_key: "pk-1".into(),
            keepalive_secs: Some(25),
        }];
        assert_eq!(store.seed_wireguard_peers(&seeds).expect("seed"), 1);
        assert_eq!(store.seed_wireguard_peers(&seeds).expect("reseed"), 0);
        assert_eq!(store.wireguard_peers().expect("list").len(), 1);
    }

    #[test]
    fn rejects_overlong_names() {
        let store = store();
        let name = "x".repeat(65);
        let err =
            store.insert_wireguard_peer(&name, "10.64.0.4".parse().expect("ip"), "pk-4", None);
        assert!(matches!(err, Err(Error::Config(_))));
    }
}
