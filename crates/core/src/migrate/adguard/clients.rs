//! Persistent AdGuard clients: one IP per client plus service overrides.

use std::collections::HashSet;
use std::net::IpAddr;

use serde_json::{Map, Value};

use crate::error::Result;
use crate::migrate::Importer;
use crate::services;

use super::super::count_noun;
use super::value::{
    MAX_ENTRIES, Skipped, as_object, bool_field, get, has_key, meaningful, string_field,
    string_list_field,
};

const LABEL: &str = "AdGuard Home clients";

#[derive(Default)]
struct Warnings {
    non_ip: Skipped,
    extra_ips: Skipped,
    invalid: Skipped,
    no_ids: Skipped,
    tags: Skipped,
    upstreams: Skipped,
    parental: Skipped,
    safe_search: Skipped,
    filtering_disabled: Skipped,
    global_off: Skipped,
    ignore_querylog: Skipped,
    unknown_services: Skipped,
    malformed_services: Skipped,
    service_schedules: usize,
}

pub(super) fn import_clients(imp: &mut Importer<'_>, root: &Map<String, Value>) -> Result<()> {
    let Some(value) = get(root, "clients") else {
        return Ok(());
    };
    let items = match value {
        Value::Array(items) => items,
        Value::Object(section) => match get(section, "persistent") {
            None => return Ok(()),
            Some(Value::Array(items)) => items,
            Some(Value::Null) => return Ok(()),
            Some(_) => {
                imp.warn(format!(
                    "{LABEL}: `clients.persistent` is not a list; ignored"
                ));
                return Ok(());
            }
        },
        _ => {
            imp.warn(format!(
                "{LABEL}: `clients` is not a list or mapping; ignored"
            ));
            return Ok(());
        }
    };
    if items.len() > MAX_ENTRIES {
        imp.warn(format!(
            "{LABEL}: {} entries; only the first {MAX_ENTRIES} were read",
            items.len()
        ));
    }
    let mut warnings = Warnings::default();
    for item in items.iter().take(MAX_ENTRIES) {
        let Some(client) = as_object(item) else {
            warnings.invalid.push("client entry");
            continue;
        };
        import_client(imp, client, &mut warnings)?;
    }
    emit_warnings(imp, &warnings);
    Ok(())
}

// One client entry is parsed, warned about and applied in a single flow.
fn import_client(
    imp: &mut Importer<'_>,
    client: &Map<String, Value>,
    warnings: &mut Warnings,
) -> Result<()> {
    let name = string_field(imp, LABEL, client, "name").filter(|name| !name.is_empty());
    let label = name.clone().unwrap_or_else(|| "(unnamed)".into());
    let ids = string_list_field(imp, LABEL, client, "ids").unwrap_or_default();
    let mut first_ip = None;
    let mut saw_any = false;
    for raw in &ids {
        if raw.is_empty() {
            continue;
        }
        saw_any = true;
        match raw.parse::<IpAddr>() {
            Ok(ip) if first_ip.is_none() => first_ip = Some(ip),
            Ok(ip) if Some(ip) == first_ip => {}
            Ok(_) => warnings.extra_ips.push(raw),
            Err(_) => warnings.non_ip.push(raw),
        }
    }
    if !saw_any {
        warnings.no_ids.push(label);
        return Ok(());
    }
    let Some(ip) = first_ip else {
        return Ok(());
    };

    let filtering_enabled = bool_field(imp, LABEL, client, "filtering_enabled");
    let use_global = bool_field(imp, LABEL, client, "use_global_settings");
    let use_global_services = bool_field(imp, LABEL, client, "use_global_blocked_services");
    let mut service_ids = Vec::new();
    let mut service_schedule = false;
    let mut services_malformed = false;
    if let Some(value) = get(client, "blocked_services") {
        services_malformed = !parse_services(
            value,
            &mut service_ids,
            &mut service_schedule,
            &mut warnings.unknown_services,
        );
    }
    if has_key(client, "schedule") && !service_schedule {
        service_schedule = true;
    }
    collect_unsupported(imp, client, &label, warnings, filtering_enabled, use_global);

    let row = imp.add_client(name.as_deref(), ip)?;
    if let Some(row) = row {
        if filtering_enabled == Some(false) {
            imp.store.set_client_enabled(row.id, false)?;
        }
        let override_services = !service_ids.is_empty() || use_global_services == Some(false);
        if override_services {
            let valid = validate_service_ids(&service_ids, &mut warnings.unknown_services);
            imp.store.set_client_services(row.id, true, &valid)?;
            imp.report.client_overrides_added += 1;
            imp.report.client_services_added += valid.len();
        }
    }
    if service_schedule {
        warnings.service_schedules += 1;
    }
    if services_malformed {
        warnings.malformed_services.push(label);
    }
    Ok(())
}

fn collect_unsupported(
    imp: &mut Importer<'_>,
    client: &Map<String, Value>,
    label: &str,
    warnings: &mut Warnings,
    filtering_enabled: Option<bool>,
    use_global: Option<bool>,
) {
    if filtering_enabled == Some(false) {
        warnings.filtering_disabled.push(label);
    }
    if use_global == Some(false) {
        warnings.global_off.push(label);
    }
    if get(client, "tags").is_some_and(meaningful) {
        warnings.tags.push(label);
    }
    if get(client, "upstreams").is_some_and(meaningful) {
        warnings.upstreams.push(label);
    }
    let parental = bool_field(imp, LABEL, client, "parental_enabled").unwrap_or(false);
    let safebrowsing = bool_field(imp, LABEL, client, "safebrowsing_enabled").unwrap_or(false);
    if parental || safebrowsing {
        warnings.parental.push(label);
    }
    let safe_search = get(client, "safe_search").is_some_and(|value| match value {
        Value::Bool(enabled) => *enabled,
        Value::Object(map) => get(map, "enabled").and_then(Value::as_bool) == Some(true),
        _ => false,
    });
    if safe_search {
        warnings.safe_search.push(label);
    }
    let ignore_log = bool_field(imp, LABEL, client, "ignore_querylog").unwrap_or(false);
    let ignore_stats = bool_field(imp, LABEL, client, "ignore_statistics").unwrap_or(false);
    if ignore_log || ignore_stats {
        warnings.ignore_querylog.push(label);
    }
}

/// Flattens AdGuard's blocked-services shapes into raw ids and schedule flag.
fn parse_services(
    value: &Value,
    ids: &mut Vec<String>,
    schedule: &mut bool,
    unknown: &mut Skipped,
) -> bool {
    match value {
        Value::String(text) => {
            for id in text.split(',').map(str::trim).filter(|id| !id.is_empty()) {
                ids.push(id.to_owned());
            }
            true
        }
        Value::Array(items) => parse_service_array(items, ids, schedule, unknown),
        Value::Object(map) => {
            if get(map, "schedule").is_some() {
                *schedule = true;
            }
            if let Some(inner) = get(map, "ids") {
                return parse_services(inner, ids, schedule, unknown);
            }
            if let Some(id) = get(map, "id").and_then(Value::as_str) {
                ids.push(id.trim().to_owned());
                return true;
            }
            map.contains_key("schedule")
        }
        _ => false,
    }
}

fn parse_service_array(
    items: &[Value],
    ids: &mut Vec<String>,
    schedule: &mut bool,
    unknown: &mut Skipped,
) -> bool {
    let mut ok = true;
    for item in items.iter().take(MAX_ENTRIES) {
        match item {
            Value::String(id) => ids.push(id.trim().to_owned()),
            Value::Object(map) => {
                if get(map, "schedule").is_some() {
                    *schedule = true;
                }
                if let Some(id) = get(map, "id").and_then(Value::as_str) {
                    ids.push(id.trim().to_owned());
                } else if let Some(inner) = get(map, "ids") {
                    ok &= parse_services(inner, ids, schedule, unknown);
                } else {
                    ok = false;
                }
            }
            _ => ok = false,
        }
    }
    ok
}

fn validate_service_ids(raw: &[String], unknown: &mut Skipped) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut valid = Vec::new();
    for id in raw {
        let id = id.trim();
        if id.is_empty() {
            continue;
        }
        let Some(service) = services::find(id) else {
            unknown.push(id);
            continue;
        };
        if seen.insert(service.id.clone()) {
            valid.push(service.id.clone());
        }
    }
    valid
}

// Emitting all categories together keeps warning order and wording stable.
fn emit_warnings(imp: &mut Importer<'_>, w: &Warnings) {
    w.invalid.warn(
        imp,
        LABEL,
        "entry",
        "entries",
        "not imported (not a mapping)",
    );
    w.no_ids.warn(
        imp,
        LABEL,
        "client",
        "clients",
        "not imported (no IP identifier)",
    );
    w.non_ip.warn(
        imp,
        LABEL,
        "identifier",
        "identifiers",
        "not imported (non-IP CIDR/MAC)",
    );
    w.extra_ips.warn(
        imp,
        LABEL,
        "IP identifier",
        "IP identifiers",
        "not imported (only one IP per client is supported)",
    );
    w.tags
        .warn(imp, LABEL, "client", "clients", "with tags not imported");
    w.upstreams.warn(
        imp,
        LABEL,
        "client",
        "clients",
        "with per-client upstreams not imported",
    );
    w.parental.warn(
        imp,
        LABEL,
        "client",
        "clients",
        "with parental/safebrowsing settings not imported",
    );
    w.safe_search.warn(
        imp,
        LABEL,
        "client",
        "clients",
        "with per-client safe_search not imported",
    );
    w.global_off.warn(
        imp,
        LABEL,
        "client",
        "clients",
        "with use_global_settings=false not fully imported",
    );
    w.filtering_disabled.warn(
        imp,
        LABEL,
        "client",
        "clients",
        "with filtering_enabled=false imported as disabled",
    );
    w.ignore_querylog.warn(
        imp,
        LABEL,
        "client",
        "clients",
        "with ignore_querylog/ignore_statistics not imported",
    );
    w.unknown_services.warn(
        imp,
        "AdGuard Home client blocked_services",
        "service id",
        "service ids",
        "unknown, ignored",
    );
    w.malformed_services.warn(
        imp,
        LABEL,
        "client",
        "clients",
        "with malformed blocked_services ignored",
    );
    if w.service_schedules > 0 {
        let n = count_noun(w.service_schedules, "schedule", "schedules");
        imp.warn(format!(
            "AdGuard Home client blocked_services: {n} not imported; services enabled always-on"
        ));
    }
}
