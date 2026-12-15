//! Persistence for the block-response mode (see [`crate::blocking`]).

use rusqlite::{Connection, OptionalExtension, params};

use super::{Store, sql_error};
use crate::blocking::BlockingSettings;
use crate::error::Result;

const BLOCKING_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS blocking_settings (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    mode   TEXT NOT NULL DEFAULT 'default',
    ipv4   TEXT,
    ipv6   TEXT
);
INSERT OR IGNORE INTO blocking_settings (id, mode) VALUES (1, 'default');";

pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(BLOCKING_SCHEMA)
}

impl Store {
    /// Current settings; a missing row or corrupt value means the default.
    pub fn blocking_settings(&self) -> Result<BlockingSettings> {
        let conn = self.conn();
        let row = conn
            .query_row(
                "SELECT mode, ipv4, ipv6 FROM blocking_settings WHERE id = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(sql_error)?;
        Ok(match row {
            Some((mode, ipv4, ipv6)) => {
                BlockingSettings::from_stored(&mode, ipv4.as_deref(), ipv6.as_deref())
            }
            None => BlockingSettings::default(),
        })
    }

    /// Replaces the single settings row. Addresses are already parsed and
    /// validated by [`BlockingSettings::from_parts`].
    pub fn set_blocking_settings(&self, settings: &BlockingSettings) -> Result<()> {
        settings.validate().map_err(crate::error::Error::Config)?;
        let conn = self.conn();
        conn.execute(
            "INSERT OR REPLACE INTO blocking_settings (id, mode, ipv4, ipv6) VALUES (1, ?1, ?2, ?3)",
            params![
                settings.mode.as_str(),
                settings.ipv4.map(|ip| ip.to_string()),
                settings.ipv6.map(|ip| ip.to_string())
            ],
        )
        .map_err(sql_error)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking::BlockingMode;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn blocking_settings_round_trip_and_default() {
        let store = Store::open(None).expect("store");
        assert_eq!(
            store.blocking_settings().expect("default"),
            BlockingSettings::default()
        );

        let custom = BlockingSettings {
            mode: BlockingMode::Custom,
            ipv4: Some(Ipv4Addr::new(192, 0, 2, 7)),
            ipv6: Some("2001:db8::7".parse::<Ipv6Addr>().expect("v6")),
        };
        store.set_blocking_settings(&custom).expect("set");
        assert_eq!(store.blocking_settings().expect("get"), custom);

        store
            .set_blocking_settings(&BlockingSettings {
                mode: BlockingMode::NxDomain,
                ipv4: None,
                ipv6: None,
            })
            .expect("set nxdomain");
        assert_eq!(
            store.blocking_settings().expect("get").mode,
            BlockingMode::NxDomain
        );

        // Corrupt stored values must never break reads.
        store
            .conn()
            .execute(
                "UPDATE blocking_settings SET mode = 'bogus', ipv4 = 'nope' WHERE id = 1",
                [],
            )
            .expect("corrupt");
        assert_eq!(
            store.blocking_settings().expect("fallback"),
            BlockingSettings::default()
        );
    }
}
