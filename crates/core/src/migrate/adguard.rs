//! AdGuardHome.yaml importer: maps supported sections, warns about the rest.

use std::path::Path;

use serde_json::{Map, Value};

use crate::error::{Error, Result};
use crate::migrate::{ImportReport, Importer};
use crate::state::Store;

use value::{MAX_ENTRIES, Skipped, as_object, bool_field, get, string_field};

mod clients;
mod dhcp;
mod dns;
mod filtering;
mod querylog;
mod value;

#[cfg(test)]
mod extra_tests;
#[cfg(test)]
mod tests;

const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

pub(super) fn import(store: &Store, config_yaml: &Path) -> Result<ImportReport> {
    let root = read_config(config_yaml)?;
    let mut imp = Importer::new(store);
    import_filters(&mut imp, &root)?;
    clients::import_clients(&mut imp, &root)?;
    filtering::import_filtering(&mut imp, &root)?;
    dns::import_dns(&mut imp, &root)?;
    dhcp::import_dhcp(&mut imp, &root)?;
    querylog::import_querylog(&mut imp, &root)?;
    warn_unsupported_sections(&mut imp, &root);
    if imp.report.rewrites_added > 0 || imp.report.safe_search_imported {
        store.safety().reload(store)?;
    }
    Ok(imp.report)
}

fn read_config(path: &Path) -> Result<Map<String, Value>> {
    let metadata = std::fs::metadata(path)?;
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(Error::Config(format!(
            "AdGuardHome YAML exceeds the {MAX_CONFIG_BYTES}-byte import limit"
        )));
    }
    let text = std::fs::read_to_string(path)?;
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    let value: Value = serde_saphyr::from_str(&text)
        .map_err(|err| Error::Config(format!("AdGuardHome YAML: {err}")))?;
    match value {
        Value::Null => Ok(Map::new()),
        Value::Object(map) => Ok(map),
        _ => Err(Error::Config(
            "AdGuardHome YAML: expected a top-level mapping".into(),
        )),
    }
}

fn import_filters(imp: &mut Importer<'_>, root: &Map<String, Value>) -> Result<()> {
    let Some(value) = get(root, "filters") else {
        return Ok(());
    };
    let Some(items) = value.as_array() else {
        imp.warn("AdGuard Home filters: not a list; ignored".into());
        return Ok(());
    };
    if items.len() > MAX_ENTRIES {
        imp.warn(format!(
            "AdGuard Home filters: {} entries; only the first {MAX_ENTRIES} were read",
            items.len()
        ));
    }
    let mut bad = Skipped::default();
    for item in items.iter().take(MAX_ENTRIES) {
        let Some(filter) = as_object(item) else {
            bad.push("filter entry");
            continue;
        };
        let url = match string_field(imp, "AdGuard Home filters", filter, "url") {
            Some(url) if !url.is_empty() => url,
            Some(_) => {
                bad.push("filter with empty url");
                continue;
            }
            None => {
                bad.push("filter without url");
                continue;
            }
        };
        let enabled = bool_field(imp, "AdGuard Home filters", filter, "enabled").unwrap_or(true);
        imp.add_list(&url, enabled)?;
    }
    bad.warn(
        imp,
        "AdGuard Home filters",
        "entry",
        "entries",
        "not imported (invalid or missing URL)",
    );
    Ok(())
}

fn warn_unsupported_sections(imp: &mut Importer<'_>, root: &Map<String, Value>) {
    if let Some(value) = get(root, "whitelist_filters") {
        let count = value.as_array().map_or(1, Vec::len);
        if count > 0 {
            let n = crate::migrate::count_noun(count, "allowlist filter", "allowlist filters");
            imp.warn(format!("AdGuard Home whitelist_filters: {n} not imported"));
        }
    }
    if let Some(users) = get(root, "users").and_then(Value::as_array)
        && !users.is_empty()
    {
        let n = crate::migrate::count_noun(users.len(), "account", "accounts");
        imp.warn(format!("AdGuard Home users: {n} not imported"));
    }
    if let Some(tls) = get(root, "tls").and_then(as_object)
        && tls_has_config(tls)
    {
        imp.warn("AdGuard Home tls: TLS listener settings not imported".into());
    }
}

fn tls_has_config(tls: &Map<String, Value>) -> bool {
    if tls.get("enabled").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    [
        "certificate_chain",
        "private_key",
        "certificate_path",
        "private_key_path",
    ]
    .iter()
    .any(|key| {
        tls.get(*key)
            .and_then(Value::as_str)
            .is_some_and(|text| !text.trim().is_empty())
    })
}
