//! Client rows: CRUD, list assignments, pause flags and scopes.

use std::collections::HashMap;
use std::net::IpAddr;

use rusqlite::{Connection, OptionalExtension, params};

use super::{ClientRow, Store, conflict_or, sql_error};
use crate::error::{Error, Result};

impl Store {
    // ----------------------------------------------------------- clients ----

    pub fn clients(&self) -> Result<Vec<ClientRow>> {
        struct ClientBase {
            id: i64,
            name: String,
            ip_text: String,
            enabled: bool,
            paused: bool,
            paused_until: Option<i64>,
            services_override: bool,
        }

        let base: Vec<ClientBase> = {
            let conn = self.conn();
            let mut statement = conn
                .prepare(
                    "SELECT id, name, ip, enabled, paused, paused_until, services_override FROM clients ORDER BY id",
                )
                .map_err(sql_error)?;
            statement
                .query_map([], |row| {
                    Ok(ClientBase {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        ip_text: row.get(2)?,
                        enabled: row.get::<_, i64>(3)? != 0,
                        paused: row.get::<_, i64>(4)? != 0,
                        paused_until: row.get(5)?,
                        services_override: row.get::<_, i64>(6)? != 0,
                    })
                })
                .map_err(sql_error)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(sql_error)?
        };

        base.into_iter()
            .map(|base| {
                let ClientBase {
                    id,
                    name,
                    ip_text,
                    enabled,
                    paused,
                    paused_until,
                    services_override,
                } = base;
                let ip = ip_text
                    .parse::<IpAddr>()
                    .map_err(|_| Error::State(format!("client {id} has invalid IP `{ip_text}`")))?;
                let service_ids = if services_override {
                    self.client_service_ids(id)?
                } else {
                    Vec::new()
                };
                Ok(ClientRow {
                    id,
                    name,
                    ip,
                    enabled,
                    paused,
                    paused_until,
                    list_ids: self.client_list_ids(id)?,
                    services_override,
                    service_ids,
                })
            })
            .collect()
    }

    pub fn client(&self, id: i64) -> Result<Option<ClientRow>> {
        let conn = self.conn();
        client_on(&conn, id)
    }

    pub fn insert_client(&self, name: &str, ip: IpAddr, list_ids: &[i64]) -> Result<ClientRow> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        require_lists_on(&tx, list_ids)?;
        tx.execute(
            "INSERT INTO clients (name, ip) VALUES (?1, ?2)",
            params![name, ip.to_string()],
        )
        .map_err(|err| conflict_or(err, format!("client already exists for {ip}")))?;
        let id = tx.last_insert_rowid();
        for list_id in list_ids {
            tx.execute(
                "INSERT OR IGNORE INTO client_lists (client_id, list_id) VALUES (?1, ?2)",
                params![id, list_id],
            )
            .map_err(sql_error)?;
        }
        let row = client_on(&tx, id)?
            .ok_or_else(|| Error::State("client disappeared after insert".into()))?;
        tx.commit().map_err(sql_error)?;
        Ok(row)
    }

    pub fn set_client_name(&self, id: i64, name: &str) -> Result<()> {
        self.execute(
            "UPDATE clients SET name = ?2 WHERE id = ?1",
            params![id, name],
        )
    }

    pub fn set_client_enabled(&self, id: i64, enabled: bool) -> Result<()> {
        self.execute(
            "UPDATE clients SET enabled = ?2 WHERE id = ?1",
            params![id, enabled],
        )
    }

    /// Indefinite pause (`true`) or resume (`false`); both clear any timer.
    pub fn set_client_paused(&self, id: i64, paused: bool) -> Result<()> {
        self.execute(
            "UPDATE clients SET paused = ?2, paused_until = NULL WHERE id = ?1",
            params![id, paused],
        )
    }

    /// Pauses until `until` (unix seconds); the pause lifts automatically once
    /// the timestamp has passed.
    pub fn pause_client_until(&self, id: i64, until: i64) -> Result<()> {
        self.execute(
            "UPDATE clients SET paused = 1, paused_until = ?2 WHERE id = ?1",
            params![id, until],
        )
    }

    pub fn resume_client(&self, id: i64) -> Result<()> {
        self.execute(
            "UPDATE clients SET paused = 0, paused_until = NULL WHERE id = ?1",
            params![id],
        )
    }

    pub fn client_by_ip(&self, ip: IpAddr) -> Result<Option<ClientRow>> {
        Ok(self.clients()?.into_iter().find(|client| client.ip == ip))
    }

    pub fn set_client_lists(&self, id: i64, list_ids: &[i64]) -> Result<()> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        require_lists_on(&tx, list_ids)?;
        tx.execute("DELETE FROM client_lists WHERE client_id = ?1", params![id])
            .map_err(sql_error)?;
        for list_id in list_ids {
            tx.execute(
                "INSERT OR IGNORE INTO client_lists (client_id, list_id) VALUES (?1, ?2)",
                params![id, list_id],
            )
            .map_err(sql_error)?;
        }
        tx.commit().map_err(sql_error)
    }

    pub fn delete_client(&self, id: i64) -> Result<()> {
        self.execute("DELETE FROM clients WHERE id = ?1", params![id])
    }

    /// Enabled clients that have at least one assigned list, by IP.
    pub fn client_scopes(&self) -> Result<HashMap<IpAddr, Vec<i64>>> {
        let mut scopes = HashMap::new();
        for client in self.clients()? {
            if client.enabled && !client.list_ids.is_empty() {
                scopes.insert(client.ip, client.list_ids);
            }
        }
        Ok(scopes)
    }

    pub fn count_clients(&self) -> Result<usize> {
        let conn = self.conn();
        conn.query_row("SELECT count(*) FROM clients", [], |row| {
            row.get::<_, i64>(0)
        })
        .map(|count| count as usize)
        .map_err(sql_error)
    }

    fn client_list_ids(&self, client_id: i64) -> Result<Vec<i64>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare("SELECT list_id FROM client_lists WHERE client_id = ?1 ORDER BY list_id")
            .map_err(sql_error)?;
        statement
            .query_map(params![client_id], |row| row.get::<_, i64>(0))
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)
    }
}

fn require_lists_on(conn: &Connection, list_ids: &[i64]) -> Result<()> {
    for list_id in list_ids {
        let found = conn
            .query_row(
                "SELECT 1 FROM lists WHERE id = ?1",
                params![list_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(sql_error)?;
        if found.is_none() {
            return Err(Error::Config(format!(
                "client references unknown list {list_id}"
            )));
        }
    }
    Ok(())
}

fn client_on(conn: &Connection, id: i64) -> Result<Option<ClientRow>> {
    let base = conn
        .query_row(
            "SELECT id, name, ip, enabled, paused, paused_until, services_override \
             FROM clients WHERE id = ?1",
            params![id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)? != 0,
                    row.get::<_, i64>(4)? != 0,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, i64>(6)? != 0,
                ))
            },
        )
        .optional()
        .map_err(sql_error)?;
    let Some((id, name, ip_text, enabled, paused, paused_until, services_override)) = base else {
        return Ok(None);
    };
    let ip = ip_text
        .parse::<IpAddr>()
        .map_err(|_| Error::State(format!("client {id} has invalid IP `{ip_text}`")))?;
    let mut statement = conn
        .prepare("SELECT list_id FROM client_lists WHERE client_id = ?1 ORDER BY list_id")
        .map_err(sql_error)?;
    let list_ids = statement
        .query_map(params![id], |row| row.get::<_, i64>(0))
        .map_err(sql_error)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(sql_error)?;
    let service_ids = if services_override {
        let mut statement = conn
            .prepare(
                "SELECT service_id FROM client_services WHERE client_id = ?1 ORDER BY service_id",
            )
            .map_err(sql_error)?;
        statement
            .query_map(params![id], |row| row.get::<_, String>(0))
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?
    } else {
        Vec::new()
    };
    Ok(Some(ClientRow {
        id,
        name,
        ip,
        enabled,
        paused,
        paused_until,
        list_ids,
        services_override,
        service_ids,
    }))
}
