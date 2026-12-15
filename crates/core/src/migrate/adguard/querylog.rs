//! AdGuard `querylog` retention/anonymization mapping.

use serde_json::{Map, Value};

use crate::config::DEFAULT_QUERY_LOG_RETENTION_DAYS;
use crate::error::Result;
use crate::migrate::Importer;
use crate::querylog_settings::{MAX_RETENTION_DAYS, MIN_RETENTION_DAYS};

use super::value::{as_object, get, string_field, truncate};

const LABEL: &str = "AdGuard Home querylog";

// One pass maps the few querylog fields and keeps each warning next to its field.
pub(super) fn import_querylog(imp: &mut Importer<'_>, root: &Map<String, Value>) -> Result<()> {
    let Some(value) = get(root, "querylog") else {
        return Ok(());
    };
    let Some(map) = as_object(value) else {
        imp.warn(format!("{LABEL}: not a mapping; ignored"));
        return Ok(());
    };
    let mut settings = imp
        .store
        .querylog_settings(DEFAULT_QUERY_LOG_RETENTION_DAYS)?;
    let mut changed = false;
    if let Some(raw) = string_field(imp, LABEL, map, "interval") {
        match parse_interval_days(&raw) {
            Ok((days, clamped)) => {
                if clamped {
                    imp.warn(format!(
                        "{LABEL}: `interval` `{}` clamped to {days} day(s)",
                        truncate(&raw, 40)
                    ));
                }
                settings.retention_days = days;
                changed = true;
            }
            Err(err) => imp.warn(format!(
                "{LABEL}: `interval` `{}` not imported ({err})",
                truncate(&raw, 40)
            )),
        }
    }
    if let Some(value) = get(map, "anonymize_client_ip") {
        match value.as_bool() {
            Some(flag) => {
                settings.anonymize_clients = flag;
                changed = true;
            }
            None => imp.warn(format!(
                "{LABEL}: `anonymize_client_ip` is not a boolean; ignored"
            )),
        }
    }
    if get(map, "dir_path")
        .and_then(Value::as_str)
        .is_some_and(|path| !path.trim().is_empty())
    {
        imp.warn(format!("{LABEL}: `dir_path` file settings not imported"));
    }
    if get(map, "enabled").and_then(Value::as_bool) == Some(false) {
        imp.warn(format!(
            "{LABEL}: `enabled: false` cannot be represented; query logging stays config-controlled"
        ));
    }
    if changed {
        match imp.store.set_querylog_settings(&settings) {
            Ok(()) => imp.report.querylog_settings_imported = true,
            Err(err) => imp.warn(format!(
                "{LABEL}: settings not imported ({})",
                truncate(&err.to_string(), 120)
            )),
        }
    }
    Ok(())
}

/// Parses a Go-style duration ("168h0m0s", "2160h") into rounded days.
// Character-by-character scan rejects partial/overflowing durations without allocating tokens.
fn parse_interval_days(raw: &str) -> std::result::Result<(u32, bool), String> {
    let text = raw.trim();
    if text.is_empty() || text.starts_with('-') || text.starts_with('+') {
        return Err("expected a positive duration such as 168h".into());
    }
    let mut seconds: u128 = 0;
    let mut number: Option<u128> = None;
    let mut unit = String::new();
    for ch in text.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_digit() {
            if !unit.is_empty() {
                seconds = add_unit(seconds, &number.take(), &unit)?;
                unit.clear();
            }
            let digit = ch.to_digit(10).ok_or("invalid duration digit")?;
            let current = number.unwrap_or(0);
            number = Some(
                current
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(u128::from(digit)))
                    .ok_or("duration is too large")?,
            );
        } else if ch.is_ascii_alphabetic() || ch == 'µ' {
            if number.is_none() {
                return Err("duration has a unit without a number".into());
            }
            unit.push(ch);
        } else if ch.is_whitespace() {
            if let Some(num) = number.take() {
                if unit.is_empty() {
                    return Err("duration number has no unit".into());
                }
                seconds = add_unit(seconds, &Some(num), &unit)?;
                unit.clear();
            } else if !unit.is_empty() {
                return Err("duration has a unit without a number".into());
            }
        } else {
            return Err("unexpected character in duration".into());
        }
    }
    if seconds == 0 {
        return Err("duration must be greater than zero".into());
    }
    let days = (seconds.saturating_add(43_200)) / 86_400;
    let clamped = days < u128::from(MIN_RETENTION_DAYS) || days > u128::from(MAX_RETENTION_DAYS);
    let days = days.clamp(
        u128::from(MIN_RETENTION_DAYS),
        u128::from(MAX_RETENTION_DAYS),
    );
    Ok((days as u32, clamped))
}

fn add_unit(seconds: u128, number: &Option<u128>, unit: &str) -> std::result::Result<u128, String> {
    let Some(number) = number else {
        return Ok(seconds);
    };
    let factor: u128 = match unit {
        "h" => 3600,
        "m" => 60,
        "s" => 1,
        "ms" => 0,
        "us" | "µs" | "μs" => 0,
        "ns" => 0,
        _ => return Err(format!("unsupported duration unit `{unit}`")),
    };
    number
        .checked_mul(factor)
        .and_then(|part| seconds.checked_add(part))
        .ok_or_else(|| "duration is too large".into())
}

#[cfg(test)]
mod tests {
    use super::parse_interval_days;

    #[test]
    fn interval_duration_rounds_and_clamps() {
        assert_eq!(parse_interval_days("2160h"), Ok((90, false)));
        assert_eq!(parse_interval_days("168h0m0s"), Ok((7, false)));
        assert_eq!(parse_interval_days("25h0m0s"), Ok((1, false)));
        assert_eq!(parse_interval_days("10000h"), Ok((365, true)));
        assert_eq!(parse_interval_days("1h"), Ok((1, true)));
        for bad in ["", "-1h", "banana", "10", "0s", "10d", "+5h"] {
            assert!(parse_interval_days(bad).is_err(), "{bad}");
        }
    }
}
