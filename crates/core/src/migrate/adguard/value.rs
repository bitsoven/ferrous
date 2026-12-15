//! Defensive accessors for the untyped AdGuard YAML tree.

use serde_json::{Map, Value};

use crate::migrate::Importer;

use super::super::{MAX_WARNING_EXAMPLES, count_noun, examples};

/// Upper bound on entries read from one AdGuard collection.
pub(super) const MAX_ENTRIES: usize = 20_000;
const MAX_EXAMPLE_CHARS: usize = 120;

/// Counts skipped entries while keeping only a few bounded examples.
#[derive(Default)]
pub(super) struct Skipped {
    pub count: usize,
    examples: Vec<String>,
}

impl Skipped {
    pub fn push(&mut self, example: impl AsRef<str>) {
        self.count += 1;
        if self.examples.len() < MAX_WARNING_EXAMPLES {
            self.examples.push(clean_example(example.as_ref()));
        }
    }

    pub fn warn(
        &self,
        imp: &mut Importer,
        prefix: &str,
        singular: &str,
        plural: &str,
        suffix: &str,
    ) {
        if self.count == 0 {
            return;
        }
        let noun = count_noun(self.count, singular, plural);
        let list = examples(&self.examples);
        imp.warn(format!("{prefix}: {noun} {suffix}: {list}"));
    }
}

pub(super) fn clean_example(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    truncate(cleaned.trim(), MAX_EXAMPLE_CHARS)
}

pub(super) fn truncate(raw: &str, max: usize) -> String {
    if raw.chars().count() <= max {
        return raw.to_owned();
    }
    let mut out: String = raw.chars().take(max).collect();
    out.push_str("...");
    out
}

pub(super) fn get<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    map.get(key).filter(|value| !value.is_null())
}

pub(super) fn has_key(map: &Map<String, Value>, key: &str) -> bool {
    get(map, key).is_some()
}

pub(super) fn as_object(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()
}

pub(super) fn bool_field(
    imp: &mut Importer,
    label: &str,
    map: &Map<String, Value>,
    key: &str,
) -> Option<bool> {
    let value = get(map, key)?;
    match value.as_bool() {
        Some(value) => Some(value),
        None => {
            imp.warn(format!("{label}: `{key}` is not a boolean; ignored"));
            None
        }
    }
}

pub(super) fn u64_field(
    imp: &mut Importer,
    label: &str,
    map: &Map<String, Value>,
    key: &str,
) -> Option<u64> {
    let value = get(map, key)?;
    match value.as_u64() {
        Some(value) => Some(value),
        None => {
            imp.warn(format!(
                "{label}: `{key}` is not a non-negative integer; ignored"
            ));
            None
        }
    }
}

pub(super) fn string_field(
    imp: &mut Importer,
    label: &str,
    map: &Map<String, Value>,
    key: &str,
) -> Option<String> {
    let value = get(map, key)?;
    match value.as_str() {
        Some(value) => Some(value.trim().to_owned()),
        None => {
            imp.warn(format!("{label}: `{key}` is not a string; ignored"));
            None
        }
    }
}

/// Reads a list of strings (a single string is accepted as a one-item list).
pub(super) fn string_list_field(
    imp: &mut Importer,
    label: &str,
    map: &Map<String, Value>,
    key: &str,
) -> Option<Vec<String>> {
    let value = get(map, key)?;
    match value {
        Value::String(single) => Some(vec![single.trim().to_owned()]),
        Value::Array(items) => {
            let mut out = Vec::new();
            let mut bad = Skipped::default();
            if items.len() > MAX_ENTRIES {
                imp.warn(format!(
                    "{label}: `{key}` has {} entries; only the first {MAX_ENTRIES} were read",
                    items.len()
                ));
            }
            for item in items.iter().take(MAX_ENTRIES) {
                match item.as_str() {
                    Some(text) => out.push(text.trim().to_owned()),
                    None => bad.push(format!("{key} entry {}", out.len() + bad.count + 1)),
                }
            }
            if bad.count > 0 {
                let n = count_noun(bad.count, "entry", "entries");
                imp.warn(format!(
                    "{label}: `{key}` has {n} that are not strings; ignored"
                ));
            }
            Some(out)
        }
        _ => {
            imp.warn(format!(
                "{label}: `{key}` is not a list of strings; ignored"
            ));
            None
        }
    }
}

/// Whether a YAML value carries any non-empty/truthy content.
pub(super) fn meaningful(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|n| n != 0.0),
        Value::String(text) => !text.trim().is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => map.values().any(meaningful),
    }
}
