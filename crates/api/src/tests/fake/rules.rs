//! Fake custom-rule, preset and blocking-mode endpoints.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{ApiError, BlockingUpdate, BlockingView, NewRule, PresetView, RulePatch, RuleView};

use super::{FakeBackend, alloc_id};

pub(super) fn seed_rules() -> Vec<RuleView> {
    vec![
        RuleView {
            id: 1,
            text: "||ads.example^".into(),
            enabled: true,
            created_unix: 1_700_000_000,
            kind: "block".into(),
        },
        RuleView {
            id: 2,
            text: "@@||ok.ads.example^".into(),
            enabled: true,
            created_unix: 1_700_000_100,
            kind: "allow".into(),
        },
    ]
}

pub(super) fn seed_presets() -> Vec<PresetView> {
    vec![
        PresetView {
            id: "oisd-small".into(),
            name: "OISD small".into(),
            description: "Balanced ad and tracker blocklist.".into(),
            category: "ads".into(),
            url: "https://small.oisd.nl/".into(),
            format: "auto".into(),
        },
        PresetView {
            id: "stevenblack-unified".into(),
            name: "StevenBlack unified hosts".into(),
            description: "Combined adware, malware and tracker hosts list.".into(),
            category: "ads".into(),
            url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".into(),
            format: "hosts".into(),
        },
    ]
}

fn kind(text: &str) -> String {
    if text.trim_start().starts_with("@@") {
        "allow".into()
    } else {
        "block".into()
    }
}

pub(super) fn validate(text: &str) -> Result<&str, ApiError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(ApiError::Invalid("rule must not be empty".into()));
    }
    if text.len() > 512 {
        return Err(ApiError::Invalid("rule is too long".into()));
    }
    if text.chars().any(char::is_whitespace) {
        return Err(ApiError::Invalid("rule must not contain spaces".into()));
    }
    if let Some((_, options)) = text.split_once('$') {
        for option in options.split(',') {
            let name = option.split_once('=').map_or(option, |(name, _)| name);
            if !matches!(
                name,
                "important" | "badfilter" | "dnstype" | "client" | "denyallow"
            ) {
                return Err(ApiError::Invalid(format!("unsupported modifier `${name}`")));
            }
        }
    }
    Ok(text)
}

pub(super) fn list(backend: &FakeBackend) -> Result<Vec<RuleView>, ApiError> {
    Ok(backend.lock().rules.clone())
}

pub(super) fn add(backend: &FakeBackend, new: NewRule) -> Result<RuleView, ApiError> {
    let text = validate(&new.text)?;
    let mut state = backend.lock();
    if state.rules.iter().any(|rule| rule.text == text) {
        return Err(ApiError::Conflict(format!("rule already exists: {text}")));
    }
    let id = alloc_id(&mut state);
    let view = RuleView {
        id,
        text: text.to_string(),
        enabled: new.enabled.unwrap_or(true),
        created_unix: 1_700_000_000,
        kind: kind(text),
    };
    state.rules.push(view.clone());
    Ok(view)
}

pub(super) fn patch(
    backend: &FakeBackend,
    id: i64,
    patch: RulePatch,
) -> Result<RuleView, ApiError> {
    let text = patch
        .text
        .as_deref()
        .map(validate)
        .transpose()?
        .map(str::to_string);
    let mut state = backend.lock();
    if let Some(text) = &text
        && state
            .rules
            .iter()
            .any(|rule| rule.id != id && rule.text == *text)
    {
        return Err(ApiError::Conflict(format!("rule already exists: {text}")));
    }
    let rule = state
        .rules
        .iter_mut()
        .find(|rule| rule.id == id)
        .ok_or(ApiError::NotFound)?;
    if let Some(text) = text {
        rule.kind = kind(&text);
        rule.text = text;
    }
    if let Some(enabled) = patch.enabled {
        rule.enabled = enabled;
    }
    Ok(rule.clone())
}

pub(super) fn delete(backend: &FakeBackend, id: i64) -> Result<(), ApiError> {
    let mut state = backend.lock();
    let before = state.rules.len();
    state.rules.retain(|rule| rule.id != id);
    if state.rules.len() == before {
        Err(ApiError::NotFound)
    } else {
        Ok(())
    }
}

pub(super) fn presets(backend: &FakeBackend) -> Result<Vec<PresetView>, ApiError> {
    Ok(backend.lock().presets.clone())
}

pub(super) fn blocking(backend: &FakeBackend) -> Result<BlockingView, ApiError> {
    Ok(backend.lock().blocking.clone())
}

pub(super) fn set_blocking(
    backend: &FakeBackend,
    update: BlockingUpdate,
) -> Result<BlockingView, ApiError> {
    let mode = update.mode.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "default" | "nxdomain" | "refused" | "custom") {
        return Err(ApiError::Invalid(format!(
            "invalid blocking mode `{}`",
            update.mode
        )));
    }
    let ipv4 = update
        .ipv4
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<Ipv4Addr>()
                .map(|ip| ip.to_string())
                .map_err(|_| ApiError::Invalid(format!("invalid ipv4 address `{value}`")))
        })
        .transpose()?;
    let ipv6 = update
        .ipv6
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<Ipv6Addr>()
                .map(|ip| ip.to_string())
                .map_err(|_| ApiError::Invalid(format!("invalid ipv6 address `{value}`")))
        })
        .transpose()?;
    if mode == "custom" && (ipv4.is_none() || ipv6.is_none()) {
        return Err(ApiError::Invalid(
            "custom blocking mode requires both ipv4 and ipv6".into(),
        ));
    }
    let view = BlockingView { mode, ipv4, ipv6 };
    backend.lock().blocking = view.clone();
    Ok(view)
}
