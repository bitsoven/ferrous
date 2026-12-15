//! Importers for existing Pi-hole and AdGuard Home configurations.

use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use crate::error::{Error, Result};
use crate::state::{ClientRow, Store};

const MAX_WARNING_EXAMPLES: usize = 3;

/// Counts and warnings produced by one import run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportReport {
    pub lists_added: usize,
    pub lists_skipped: usize,
    pub clients_added: usize,
    pub clients_skipped: usize,
    pub client_overrides_added: usize,
    pub client_services_added: usize,
    pub services_added: usize,
    pub services_skipped: usize,
    pub rules_added: usize,
    pub rules_skipped: usize,
    pub rewrites_added: usize,
    pub rewrites_skipped: usize,
    pub static_leases_added: usize,
    pub static_leases_skipped: usize,
    pub safe_search_imported: bool,
    pub blocking_imported: bool,
    pub dns_settings_imported: bool,
    pub dhcp_settings_imported: bool,
    pub querylog_settings_imported: bool,
    pub warnings: Vec<String>,
}

/// One URL per line, `#` comments (Pi-hole adlists.list).
pub fn import_adlists_file(store: &Store, path: &Path) -> Result<ImportReport> {
    let text = fs::read_to_string(path)?;
    let mut imp = Importer::new(store);
    let (mut seen, mut rejected) = (HashSet::new(), Vec::new());
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            rejected.push(line.to_owned());
        } else if !seen.insert(line.to_owned()) {
            imp.report.lists_skipped += 1;
        } else {
            imp.add_list(line, true)?;
        }
    }
    if !rejected.is_empty() {
        let n = count_noun(rejected.len(), "entry", "entries");
        let list = examples(&rejected);
        imp.warn(format!(
            "adlists file: {n} ignored (not http/https): {list}"
        ));
    }
    Ok(imp.report)
}

/// Pi-hole gravity.db (v5/v6): imports enabled/disabled adlists and clients.
pub fn import_pihole(store: &Store, gravity_db: &Path) -> Result<ImportReport> {
    fs::File::open(gravity_db)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    let conn = Connection::open_with_flags(gravity_db, flags).map_err(state_error)?;
    let db = GravityDb(&conn);
    let mut imp = Importer::new(store);
    let adlist_cols = db.columns("adlist")?;
    if !adlist_cols.is_empty() {
        db.import_adlists(&mut imp, &adlist_cols)?;
    }
    let client_cols = db.columns("client")?;
    if !client_cols.is_empty() {
        db.import_clients(&mut imp, &client_cols)?;
    }
    for (table, label) in [
        ("gravity", "blocked/allow domain rows"),
        ("domainlist", "custom allow/deny rules"),
    ] {
        if !db.columns(table)?.is_empty() {
            let rows = db.row_count(table)?;
            if rows > 0 {
                imp.warn(format!("Pi-hole {table}: {rows} {label} not imported"));
            }
        }
    }
    Ok(imp.report)
}

/// AdGuardHome.yaml: imports filters, clients, rules, rewrites and settings.
pub fn import_adguard(store: &Store, config_yaml: &Path) -> Result<ImportReport> {
    adguard::import(store, config_yaml)
}

// ------------------------------------------------------------- shared ----

struct Importer<'a> {
    store: &'a Store,
    report: ImportReport,
}

impl<'a> Importer<'a> {
    fn new(store: &'a Store) -> Self {
        Self {
            store,
            report: ImportReport::default(),
        }
    }

    fn warn(&mut self, message: String) {
        self.report.warnings.push(message);
    }

    fn add_list(&mut self, url: &str, enabled: bool) -> Result<()> {
        match self.store.insert_list(url, "auto", 24, "ads", "block") {
            Ok(row) => {
                self.report.lists_added += 1;
                if !enabled {
                    self.store.set_list_enabled(row.id, false)?;
                }
            }
            Err(Error::Conflict(_)) => self.report.lists_skipped += 1,
            Err(err) => return Err(err),
        }
        Ok(())
    }

    fn add_client(&mut self, name: Option<&str>, ip: IpAddr) -> Result<Option<ClientRow>> {
        let name = name
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map_or_else(|| ip.to_string(), str::to_owned);
        match self.store.insert_client(&name, ip, &[]) {
            Ok(row) => {
                self.report.clients_added += 1;
                Ok(Some(row))
            }
            Err(Error::Conflict(_)) => {
                self.report.clients_skipped += 1;
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }
}

fn count_noun(count: usize, singular: &str, plural: &str) -> String {
    format!("{count} {}", if count == 1 { singular } else { plural })
}

fn examples(values: &[String]) -> String {
    let shown = values.len().min(MAX_WARNING_EXAMPLES);
    let more = if values.len() > shown { ", ..." } else { "" };
    format!("{}{more}", values[..shown].join(", "))
}

fn skipped_entry(raw: &str) -> String {
    if raw.is_empty() {
        "(empty)".to_owned()
    } else {
        raw.to_owned()
    }
}

// ------------------------------------------------------------ Pi-hole ----

fn state_error(err: rusqlite::Error) -> Error {
    Error::State(err.to_string())
}

struct GravityDb<'a>(&'a Connection);

impl GravityDb<'_> {
    fn columns(&self, table: &str) -> Result<Vec<String>> {
        let mut stmt = self
            .0
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(state_error)?;
        let columns = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(state_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(state_error)?;
        Ok(columns)
    }

    fn row_count(&self, table: &str) -> Result<usize> {
        self.0
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get::<_, i64>(0)
            })
            .map(|count| count as usize)
            .map_err(state_error)
    }

    fn query_all<T>(
        &self,
        sql: &str,
        map: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>> {
        let mut stmt = self.0.prepare(sql).map_err(state_error)?;
        let rows = stmt.query_map([], map).map_err(state_error)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(state_error)
    }

    fn import_adlists(&self, imp: &mut Importer<'_>, cols: &[String]) -> Result<()> {
        if !has_column(cols, "address") {
            imp.warn("Pi-hole adlist: table has no `address` column; skipped".into());
            return Ok(());
        }
        let sql = if has_column(cols, "enabled") {
            "SELECT address, enabled FROM adlist"
        } else {
            "SELECT address, 1 FROM adlist"
        };
        let rows = self.query_all(sql, |row| {
            let enabled = row.get::<_, Option<i64>>(1)?.unwrap_or(1) != 0;
            Ok((row.get::<_, Option<String>>(0)?, enabled))
        })?;
        for (address, enabled) in rows {
            let url = address.as_deref().map(str::trim).unwrap_or_default();
            if !url.is_empty() {
                imp.add_list(url, enabled)?;
            }
        }
        Ok(())
    }

    fn import_clients(&self, imp: &mut Importer<'_>, cols: &[String]) -> Result<()> {
        if !has_column(cols, "ip") {
            imp.warn("Pi-hole client: table has no `ip` column; skipped".into());
            return Ok(());
        }
        let sql = if has_column(cols, "name") {
            "SELECT ip, name FROM client"
        } else {
            "SELECT ip, NULL FROM client"
        };
        let rows = self.query_all(sql, |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
            ))
        })?;
        let mut non_ip = Vec::new();
        for (ip_text, name) in rows {
            let raw = ip_text.as_deref().map(str::trim).unwrap_or_default();
            match raw.parse::<IpAddr>() {
                Ok(ip) => {
                    let _ = imp.add_client(name.as_deref(), ip)?;
                }
                Err(_) => non_ip.push(skipped_entry(raw)),
            }
        }
        if !non_ip.is_empty() {
            let n = count_noun(non_ip.len(), "entry", "entries");
            let list = examples(&non_ip);
            imp.warn(format!(
                "Pi-hole clients: {n} not imported (non-IP MAC/CIDR): {list}"
            ));
        }
        Ok(())
    }
}

fn has_column(columns: &[String], name: &str) -> bool {
    columns.iter().any(|column| column == name)
}

#[cfg(test)]
mod tests;

mod adguard;
