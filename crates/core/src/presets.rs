//! Curated blocklist preset catalog.
//!
//! The data in `data/presets.json` points at maintained public lists; Ferrous
//! never fetches it at startup, it only offers the URLs for one-click install
//! through the existing `POST /api/lists` flow.
//!
//! Sources and attribution (each list keeps its own upstream license; consult
//! the project before redistributing):
//! - AdGuard DNS filter and Tracking Protection: AdGuard Software Ltd.,
//!   `AdguardTeam/FiltersRegistry` (GPL-3.0).
//! - StevenBlack/hosts variants: Steven Black and contributors (MIT).
//! - OISD small/big/nsfw: `sjhgvr/oisd` (see upstream terms).
//! - HaGeZi lists: `hagezi/dns-blocklists` (GPL-3.0).
//! - EasyPrivacy: EasyList authors (CC BY-SA 3.0 / GPL-3.0).
//! - Peter Lowe's list: `pgl.yoyo.org` (see upstream terms).
//! - Phishing Army: `phishing.army` community list (see upstream terms).
//! - URLhaus: abuse.ch, mirrored by `malware-filter/urlhaus-filter`.

use std::sync::OnceLock;

use ferrous_blocklist::Format;
use serde::Deserialize;

use crate::error::{Error, Result};

const PRESETS_JSON: &str = include_str!("../data/presets.json");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPreset {
    id: String,
    name: String,
    description: String,
    category: String,
    url: String,
    format: String,
}

/// One installable list preset, ready for the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preset {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub url: String,
    pub format: String,
}

static PRESETS: OnceLock<Vec<Preset>> = OnceLock::new();

/// The embedded catalog, sorted by category then name.
pub fn catalog() -> &'static [Preset] {
    PRESETS.get_or_init(|| match load_catalog() {
        Ok(presets) => presets,
        Err(err) => {
            tracing::error!(error = %err, "could not load embedded blocklist presets");
            Vec::new()
        }
    })
}

fn load_catalog() -> Result<Vec<Preset>> {
    let raw: Vec<RawPreset> = serde_json::from_str(PRESETS_JSON)
        .map_err(|err| Error::Config(format!("blocklist presets: {err}")))?;
    let mut presets = Vec::with_capacity(raw.len());
    for entry in raw {
        for (field, value) in [
            ("id", &entry.id),
            ("name", &entry.name),
            ("description", &entry.description),
            ("category", &entry.category),
            ("url", &entry.url),
            ("format", &entry.format),
        ] {
            if value.trim().is_empty() {
                return Err(Error::Config(format!(
                    "blocklist preset `{}` has an empty {field}",
                    entry.id
                )));
            }
        }
        Format::parse_name(&entry.format)
            .map_err(|err| Error::Config(format!("blocklist preset `{}`: {err}", entry.id)))?;
        presets.push(Preset {
            id: entry.id,
            name: entry.name,
            description: entry.description,
            category: entry.category,
            url: entry.url,
            format: entry.format,
        });
    }
    presets.sort_by(|left, right| {
        (&left.category, &left.name, &left.id).cmp(&(&right.category, &right.name, &right.id))
    });
    Ok(presets)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn catalog_entries_are_complete_unique_and_sorted() {
        let presets = load_catalog().expect("catalog parses");
        assert!(presets.len() >= 12, "expected the curated catalog");
        let mut ids = HashSet::new();
        let mut urls = HashSet::new();
        for preset in &presets {
            assert!(ids.insert(preset.id.clone()), "duplicate id {}", preset.id);
            assert!(
                urls.insert(preset.url.clone()),
                "duplicate url {}",
                preset.url
            );
            assert!(preset.url.starts_with("https://"));
            assert!(Format::parse_name(&preset.format).is_ok());
            assert!(!preset.description.trim().is_empty());
        }
        let mut sorted = presets.clone();
        sorted.sort_by(|left, right| {
            (&left.category, &left.name, &left.id).cmp(&(&right.category, &right.name, &right.id))
        });
        assert_eq!(presets, sorted);
    }

    #[test]
    fn catalog_covers_the_documented_categories() {
        let catalog = load_catalog().expect("catalog parses");
        let categories: HashSet<&str> = catalog
            .iter()
            .map(|preset| preset.category.as_str())
            .collect();
        for category in ["ads", "tracking", "security", "adult", "gambling", "social"] {
            assert!(categories.contains(category), "missing {category}");
        }
    }
}
