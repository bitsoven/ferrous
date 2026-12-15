//! AdGuard filtering section: rewrites, custom rules, Safe Search, blocking
//! mode and globally blocked services.

use serde_json::{Map, Value};

use crate::blocking::BlockingSettings;
use crate::error::{Error, Result};
use crate::migrate::Importer;
use crate::rules;
use crate::safety::rewrites::normalize_new;
use crate::services;

use super::value::{MAX_ENTRIES, Skipped, as_object, bool_field, get, string_field, truncate};

const BLOCKING_LABEL: &str = "AdGuard Home blocking";
const SAFE_SEARCH_LABEL: &str = "AdGuard Home safe_search";

pub(super) fn import_filtering(imp: &mut Importer<'_>, root: &Map<String, Value>) -> Result<()> {
    let filtering = match get(root, "filtering") {
        Some(Value::Object(map)) => Some(map),
        Some(value) if !value.is_null() => {
            imp.warn("AdGuard Home filtering: not a mapping; ignored".into());
            None
        }
        _ => None,
    };
    import_rewrites(imp, root, filtering)?;
    import_rules(imp, root, filtering)?;
    if let Some(filtering) = filtering {
        import_safe_search(imp, filtering)?;
        import_blocking(imp, filtering)?;
        import_blocked_services(imp, filtering)?;
    }
    Ok(())
}

// Rewrites come from two legacy locations; one pass keeps insertion order and skip counts deterministic.
fn import_rewrites(
    imp: &mut Importer<'_>,
    root: &Map<String, Value>,
    filtering: Option<&Map<String, Value>>,
) -> Result<()> {
    let sources = [
        ("rewrites", get(root, "rewrites")),
        (
            "filtering.rewrites",
            filtering.and_then(|f| get(f, "rewrites")),
        ),
    ];
    let mut invalid = Skipped::default();
    for (label, value) in sources {
        let Some(value) = value else { continue };
        let Some(items) = value.as_array() else {
            imp.warn(format!("AdGuard Home {label}: not a list; ignored"));
            continue;
        };
        if items.len() > MAX_ENTRIES {
            imp.warn(format!(
                "AdGuard Home {label}: {} entries; only the first {MAX_ENTRIES} were read",
                items.len()
            ));
        }
        for item in items.iter().take(MAX_ENTRIES) {
            let Some(entry) = as_object(item) else {
                invalid.push(format!("{label} entry"));
                continue;
            };
            let domain = entry.get("domain").and_then(Value::as_str).unwrap_or("");
            let answer = entry.get("answer").and_then(Value::as_str).unwrap_or("");
            match normalize_new(domain, answer, None) {
                Ok((domain, kind, answer)) => {
                    match imp.store.insert_rewrite(&domain, kind.as_str(), &answer) {
                        Ok(_) => imp.report.rewrites_added += 1,
                        Err(Error::Conflict(_)) => imp.report.rewrites_skipped += 1,
                        Err(err) => return Err(err),
                    }
                }
                Err(err) => invalid.push(format!("{domain} -> {answer}: {err}")),
            }
        }
    }
    invalid.warn(
        imp,
        "AdGuard Home rewrites",
        "entry",
        "entries",
        "invalid, not imported",
    );
    Ok(())
}

// Rules come from two legacy locations; one pass keeps insertion order and skip counts deterministic.
fn import_rules(
    imp: &mut Importer<'_>,
    root: &Map<String, Value>,
    filtering: Option<&Map<String, Value>>,
) -> Result<()> {
    let sources = [
        ("user_rules", get(root, "user_rules")),
        (
            "filtering.user_rules",
            filtering.and_then(|f| get(f, "user_rules")),
        ),
    ];
    let mut invalid = Skipped::default();
    for (label, value) in sources {
        let Some(value) = value else { continue };
        let Some(items) = value.as_array() else {
            imp.warn(format!("AdGuard Home {label}: not a list; ignored"));
            continue;
        };
        if items.len() > MAX_ENTRIES {
            imp.warn(format!(
                "AdGuard Home {label}: {} entries; only the first {MAX_ENTRIES} were read",
                items.len()
            ));
        }
        for item in items.iter().take(MAX_ENTRIES) {
            let Some(text) = item.as_str() else {
                invalid.push("non-string rule");
                continue;
            };
            let text = text.trim();
            if text.is_empty() || text.starts_with('!') {
                continue;
            }
            match rules::validate_rule(text) {
                Ok(()) => match imp.store.insert_rule(text, true) {
                    Ok(_) => imp.report.rules_added += 1,
                    Err(Error::Conflict(_)) => imp.report.rules_skipped += 1,
                    Err(err) => return Err(err),
                },
                Err(err) => invalid.push(format!("{} ({err})", truncate(text, 60))),
            }
        }
    }
    invalid.warn(
        imp,
        "AdGuard Home user_rules",
        "rule",
        "rules",
        "invalid or unsupported, not imported",
    );
    Ok(())
}

fn import_safe_search(imp: &mut Importer<'_>, filtering: &Map<String, Value>) -> Result<()> {
    let mut enabled = None;
    if let Some(value) = get(filtering, "safe_search") {
        match value {
            Value::Bool(flag) => enabled = Some(*flag),
            Value::Object(map) => {
                enabled = bool_field(imp, SAFE_SEARCH_LABEL, map, "enabled");
                let engines = [
                    "bing",
                    "duckduckgo",
                    "ecosia",
                    "google",
                    "pixabay",
                    "yandex",
                    "youtube",
                ];
                let partial = engines
                    .iter()
                    .any(|key| get(map, key).and_then(Value::as_bool) == Some(false));
                if enabled == Some(true) && partial {
                    imp.warn(
                        "AdGuard Home safe_search: per-engine toggles not imported; all supported engines enabled"
                            .into(),
                    );
                }
            }
            _ => imp.warn(format!(
                "{SAFE_SEARCH_LABEL}: `safe_search` is not a mapping or boolean; ignored"
            )),
        }
    }
    if enabled.is_none()
        && let Some(value) = get(filtering, "safesearch_enabled")
    {
        match value.as_bool() {
            Some(flag) => enabled = Some(flag),
            None => imp.warn(format!(
                "{SAFE_SEARCH_LABEL}: `safesearch_enabled` is not a boolean; ignored"
            )),
        }
    }
    if let Some(flag) = enabled {
        imp.store.set_safe_search_enabled(flag)?;
        imp.report.safe_search_imported = true;
    }
    Ok(())
}

// One match keeps mode parsing and custom-address validation in a single decision.
fn import_blocking(imp: &mut Importer<'_>, filtering: &Map<String, Value>) -> Result<()> {
    let Some(value) = get(filtering, "blocking_mode") else {
        return Ok(());
    };
    let Some(raw) = value.as_str() else {
        imp.warn(format!(
            "{BLOCKING_LABEL}: `blocking_mode` is not a string; ignored"
        ));
        return Ok(());
    };
    let mode = raw.trim().to_ascii_lowercase();
    let ipv4 = string_field(imp, BLOCKING_LABEL, filtering, "blocking_ipv4");
    let ipv6 = string_field(imp, BLOCKING_LABEL, filtering, "blocking_ipv6");
    let ipv4 = ipv4.as_deref().map(str::trim).filter(|v| !v.is_empty());
    let ipv6 = ipv6.as_deref().map(str::trim).filter(|v| !v.is_empty());
    let settings = match mode.as_str() {
        "default" | "null_ip" | "refused" | "nxdomain" => {
            if ipv4.is_some() || ipv6.is_some() {
                imp.warn(format!(
                    "{BLOCKING_LABEL}: custom addresses ignored for blocking_mode `{mode}`"
                ));
            }
            let canonical = if mode == "null_ip" { "default" } else { &mode };
            match BlockingSettings::from_parts(canonical, None, None) {
                Ok(settings) => settings,
                Err(err) => {
                    imp.warn(format!("{BLOCKING_LABEL}: {err}; ignored"));
                    return Ok(());
                }
            }
        }
        "custom_ip" => match BlockingSettings::from_parts("custom", ipv4, ipv6) {
            Ok(settings) => settings,
            Err(err) => {
                imp.warn(format!(
                    "{BLOCKING_LABEL}: custom_ip settings not imported ({})",
                    truncate(&err, 120)
                ));
                return Ok(());
            }
        },
        other => {
            imp.warn(format!(
                "{BLOCKING_LABEL}: unknown blocking_mode `{}`; ignored",
                truncate(other, 40)
            ));
            return Ok(());
        }
    };
    imp.store.set_blocking_settings(&settings)?;
    imp.report.blocking_imported = true;
    Ok(())
}

fn import_blocked_services(imp: &mut Importer<'_>, filtering: &Map<String, Value>) -> Result<()> {
    let Some(value) = get(filtering, "blocked_services") else {
        return Ok(());
    };
    let mut raw_ids = Vec::new();
    let mut schedule = false;
    let mut malformed = Skipped::default();
    collect_service_items(value, &mut raw_ids, &mut schedule, &mut malformed);
    if schedule {
        imp.warn(
            "AdGuard Home blocked_services: schedules not imported; services enabled always-on"
                .into(),
        );
    }
    let mut unknown = Skipped::default();
    for raw in raw_ids {
        let id = raw.trim();
        if id.is_empty() {
            continue;
        }
        let Some(service) = services::find(id) else {
            unknown.push(id);
            continue;
        };
        let added = imp.store.add_service_block(&service.id, None)?;
        if added {
            imp.report.services_added += 1;
        } else {
            imp.report.services_skipped += 1;
        }
    }
    unknown.warn(
        imp,
        "AdGuard Home blocked_services",
        "service id",
        "service ids",
        "unknown, ignored",
    );
    malformed.warn(
        imp,
        "AdGuard Home blocked_services",
        "entry",
        "entries",
        "malformed, ignored",
    );
    Ok(())
}

fn collect_service_items(
    value: &Value,
    ids: &mut Vec<String>,
    schedule: &mut bool,
    malformed: &mut Skipped,
) {
    match value {
        Value::String(text) => {
            for id in text.split(',').map(str::trim).filter(|id| !id.is_empty()) {
                ids.push(id.to_owned());
            }
        }
        Value::Array(items) => {
            if items.len() > MAX_ENTRIES {
                malformed.push("service list truncated");
            }
            for item in items.iter().take(MAX_ENTRIES) {
                match item {
                    Value::String(id) => ids.push(id.trim().to_owned()),
                    Value::Object(map) => collect_service_object(map, ids, schedule, malformed),
                    _ => malformed.push("non-string service entry"),
                }
            }
        }
        Value::Object(map) => collect_service_object(map, ids, schedule, malformed),
        _ => malformed.push("blocked_services"),
    }
}

fn collect_service_object(
    map: &Map<String, Value>,
    ids: &mut Vec<String>,
    schedule: &mut bool,
    malformed: &mut Skipped,
) {
    if get(map, "schedule").is_some() {
        *schedule = true;
    }
    if let Some(inner) = get(map, "ids") {
        collect_service_items(inner, ids, schedule, malformed);
    } else if let Some(id) = get(map, "id").and_then(Value::as_str) {
        ids.push(id.trim().to_owned());
    } else if !map.contains_key("schedule") {
        malformed.push("service object without id");
    }
}
