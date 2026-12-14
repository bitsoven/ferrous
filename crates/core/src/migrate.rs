//! Importers for existing Pi-hole and AdGuard Home configurations.

use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::error::{Error, Result};
use crate::state::Store;

const MAX_WARNING_EXAMPLES: usize = 3;

/// Counts and warnings produced by one import run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportReport {
    pub lists_added: usize,
    pub lists_skipped: usize,
    pub clients_added: usize,
    pub clients_skipped: usize,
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

/// AdGuardHome.yaml: imports filters and persistent clients.
pub fn import_adguard(store: &Store, config_yaml: &Path) -> Result<ImportReport> {
    let text = fs::read_to_string(config_yaml)?;
    let mut config: AdguardConfig = serde_saphyr::from_str(&text)
        .map_err(|err| Error::Config(format!("AdGuardHome YAML: {err}")))?;
    let mut imp = Importer::new(store);
    import_adguard_filters(&mut imp, &config.filters)?;
    import_adguard_clients(&mut imp, config.clients.take())?;
    warn_adguard_extras(&mut imp, &config);
    Ok(imp.report)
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

    fn add_client(&mut self, name: Option<&str>, ip: IpAddr) -> Result<()> {
        let name = name
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map_or_else(|| ip.to_string(), str::to_owned);
        match self.store.insert_client(&name, ip, &[]) {
            Ok(_) => self.report.clients_added += 1,
            Err(Error::Conflict(_)) => self.report.clients_skipped += 1,
            Err(err) => return Err(err),
        }
        Ok(())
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
                Ok(ip) => imp.add_client(name.as_deref(), ip)?,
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

// ------------------------------------------------------------ AdGuard ----

#[derive(Deserialize, Default)]
#[serde(default)]
struct AdguardConfig {
    filters: Vec<AdguardFilter>,
    clients: Option<AdguardClients>,
    user_rules: Vec<String>,
    rewrites: Vec<IgnoredAny>,
    whitelist_filters: Vec<IgnoredAny>,
    filtering: Option<AdguardFiltering>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AdguardFilter {
    url: String,
    enabled: Option<bool>,
    #[serde(rename = "name")]
    _name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AdguardFiltering {
    rewrites: Vec<IgnoredAny>,
    safe_search: Option<AdguardSafeSearch>,
    // Pre-v0.107.27 spelling, still present in old configs.
    safesearch_enabled: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AdguardSafeSearch {
    enabled: bool,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AdguardClient {
    name: Option<String>,
    ids: Vec<String>,
}

// Pre-v0.108.0 configs kept the client list directly under `clients`.
#[derive(Deserialize)]
#[serde(untagged)]
enum AdguardClients {
    Section(AdguardClientsSection),
    Legacy(Vec<AdguardClient>),
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AdguardClientsSection {
    persistent: Vec<AdguardClient>,
}

fn import_adguard_filters(imp: &mut Importer<'_>, filters: &[AdguardFilter]) -> Result<()> {
    for filter in filters {
        let url = filter.url.trim();
        if !url.is_empty() {
            imp.add_list(url, filter.enabled.unwrap_or(true))?;
        }
    }
    Ok(())
}

fn import_adguard_clients(imp: &mut Importer<'_>, clients: Option<AdguardClients>) -> Result<()> {
    let Some(clients) = clients else {
        return Ok(());
    };
    let entries = match clients {
        AdguardClients::Section(section) => section.persistent,
        AdguardClients::Legacy(entries) => entries,
    };
    let mut non_ip = Vec::new();
    for client in &entries {
        for id in &client.ids {
            let raw = id.trim();
            match raw.parse::<IpAddr>() {
                Ok(ip) => imp.add_client(client.name.as_deref(), ip)?,
                Err(_) => non_ip.push(skipped_entry(raw)),
            }
        }
    }
    if !non_ip.is_empty() {
        let n = count_noun(non_ip.len(), "identifier", "identifiers");
        let list = examples(&non_ip);
        imp.warn(format!(
            "AdGuard Home clients: {n} not imported (non-IP CIDR/MAC): {list}"
        ));
    }
    Ok(())
}

fn warn_adguard_extras(imp: &mut Importer<'_>, config: &AdguardConfig) {
    let filtering = config.filtering.as_ref();
    let rewrites = config.rewrites.len() + filtering.map_or(0, |f| f.rewrites.len());
    if rewrites > 0 {
        let n = count_noun(rewrites, "custom DNS rewrite", "custom DNS rewrites");
        imp.warn(format!("AdGuard Home rewrites: {n} not imported"));
    }
    let user_rules = config
        .user_rules
        .iter()
        .filter(|rule| !rule.trim().is_empty())
        .count();
    if user_rules > 0 {
        let n = count_noun(
            user_rules,
            "custom filtering rule",
            "custom filtering rules",
        );
        imp.warn(format!("AdGuard Home user_rules: {n} not imported"));
    }
    let safe_search = filtering.is_some_and(|f| {
        f.safe_search.as_ref().is_some_and(|safe| safe.enabled)
            || f.safesearch_enabled.unwrap_or(false)
    });
    if safe_search {
        imp.warn("AdGuard Home safe_search: enabled, settings not imported".into());
    }
    let whitelist = &config.whitelist_filters;
    if !whitelist.is_empty() {
        let n = count_noun(whitelist.len(), "allowlist filter", "allowlist filters");
        imp.warn(format!("AdGuard Home whitelist_filters: {n} not imported"));
    }
}

#[cfg(test)]
mod tests;
