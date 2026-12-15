//! Time-request persistence: pending dedupe, decisions and grants.

use rusqlite::{OptionalExtension, params};

use super::MAX_REQUEST_MINUTES;
use crate::error::{Error, Result};
use crate::state::{Store, sql_error, validate_category};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeRequestRow {
    pub id: i64,
    pub client_id: i64,
    pub client_name: String,
    pub client_ip: String,
    pub category: String,
    pub minutes: u32,
    pub status: String,
    pub created_unix: i64,
    pub decided_unix: Option<i64>,
}

const TIME_REQUEST_SELECT: &str = "\
SELECT r.id, r.client_id, c.name, c.ip, r.category, r.minutes, r.status, r.created_unix, r.decided_unix
FROM time_requests r JOIN clients c ON c.id = r.client_id";

impl Store {
    // ----------------------------------------------------- time requests ----

    pub fn create_time_request(
        &self,
        client_id: i64,
        category: &str,
        minutes: u32,
        now: i64,
    ) -> Result<TimeRequestRow> {
        let category = validate_category(category)?;
        if !(1..=MAX_REQUEST_MINUTES).contains(&minutes) {
            return Err(Error::Config(format!(
                "minutes must be 1..={MAX_REQUEST_MINUTES}"
            )));
        }
        if self.client(client_id)?.is_none() {
            return Err(Error::NotFound);
        }
        let id = {
            let mut conn = self.conn();
            let tx = conn.transaction().map_err(sql_error)?;
            let duplicate: Option<i64> = tx
                .query_row(
                    "SELECT id FROM time_requests WHERE client_id = ?1 AND category = ?2 AND status = 'pending' LIMIT 1",
                    params![client_id, category],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_error)?;
            if duplicate.is_some() {
                return Err(Error::Conflict(format!(
                    "a pending time request for category `{category}` already exists"
                )));
            }
            tx.execute(
                "INSERT INTO time_requests (client_id, category, minutes, status, created_unix) VALUES (?1, ?2, ?3, 'pending', ?4)",
                params![client_id, category, i64::from(minutes), now],
            )
            .map_err(sql_error)?;
            let id = tx.last_insert_rowid();
            tx.commit().map_err(sql_error)?;
            id
        };
        self.time_request(id)?.ok_or(Error::NotFound)
    }

    pub fn time_request(&self, id: i64) -> Result<Option<TimeRequestRow>> {
        let conn = self.conn();
        conn.query_row(
            &format!("{TIME_REQUEST_SELECT} WHERE r.id = ?1"),
            params![id],
            time_request_row,
        )
        .optional()
        .map_err(sql_error)
    }

    /// Lists requests, newest first. `status` is `None`/`all` or a status name.
    pub fn time_requests(&self, status: Option<&str>) -> Result<Vec<TimeRequestRow>> {
        self.time_requests_limited(status, None)
    }

    /// Like [`Self::time_requests`], optionally capping the returned rows (1..=200).
    pub fn time_requests_limited(
        &self,
        status: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<TimeRequestRow>> {
        let conn = self.conn();
        let sql = |base: String| match limit {
            Some(limit) => {
                let limit = limit.clamp(1, 200);
                format!("{base} LIMIT {limit}")
            }
            None => base,
        };
        let rows = match status {
            None | Some("all") => {
                let query = sql(format!("{TIME_REQUEST_SELECT} ORDER BY r.id DESC"));
                let mut statement = conn.prepare(&query).map_err(sql_error)?;
                statement
                    .query_map([], time_request_row)
                    .map_err(sql_error)?
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(sql_error)?
            }
            Some(status) => {
                let query = sql(format!(
                    "{TIME_REQUEST_SELECT} WHERE r.status = ?1 ORDER BY r.id DESC"
                ));
                let mut statement = conn.prepare(&query).map_err(sql_error)?;
                statement
                    .query_map(params![status], time_request_row)
                    .map_err(sql_error)?
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(sql_error)?
            }
        };
        Ok(rows)
    }

    /// Approves or denies a pending request. Approval grants its minutes for
    /// `day` (the client's local date, YYYY-MM-DD).
    pub fn decide_time_request(
        &self,
        id: i64,
        approve: bool,
        now: i64,
        day: &str,
    ) -> Result<TimeRequestRow> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(sql_error)?;
        let request = tx
            .query_row(
                &format!("{TIME_REQUEST_SELECT} WHERE r.id = ?1"),
                params![id],
                time_request_row,
            )
            .optional()
            .map_err(sql_error)?
            .ok_or(Error::NotFound)?;
        if request.status != "pending" {
            return Err(Error::Conflict(format!(
                "request {id} was already {}",
                request.status
            )));
        }
        let status = if approve { "approved" } else { "denied" };
        let changed = tx
            .execute(
                "UPDATE time_requests SET status = ?2, decided_unix = ?3 WHERE id = ?1 AND status = 'pending'",
                params![id, status, now],
            )
            .map_err(sql_error)?;
        if changed != 1 {
            return Err(Error::Conflict(format!("request {id} was already decided")));
        }
        if approve {
            tx.execute(
                "INSERT INTO grants (client_id, category, day, minutes) VALUES (?1, ?2, ?3, ?4)",
                params![
                    request.client_id,
                    request.category,
                    day,
                    i64::from(request.minutes)
                ],
            )
            .map_err(sql_error)?;
        }
        tx.commit().map_err(sql_error)?;
        let decided = conn
            .query_row(
                &format!("{TIME_REQUEST_SELECT} WHERE r.id = ?1"),
                params![id],
                time_request_row,
            )
            .optional()
            .map_err(sql_error)?
            .ok_or(Error::NotFound)?;
        Ok(decided)
    }

    /// Extra minutes granted for one client/category on `day`.
    pub fn granted_minutes(&self, client_id: i64, category: &str, day: &str) -> Result<u32> {
        let conn = self.conn();
        let total: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(minutes), 0) FROM grants WHERE client_id = ?1 AND category = ?2 AND day = ?3",
                params![client_id, category, day],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        Ok(u32::try_from(total).unwrap_or(u32::MAX))
    }
}

fn time_request_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimeRequestRow> {
    Ok(TimeRequestRow {
        id: row.get(0)?,
        client_id: row.get(1)?,
        client_name: row.get(2)?,
        client_ip: row.get(3)?,
        category: row.get(4)?,
        minutes: row.get::<_, i64>(5)?.clamp(0, i64::from(u32::MAX)) as u32,
        status: row.get(6)?,
        created_unix: row.get(7)?,
        decided_unix: row.get(8)?,
    })
}
