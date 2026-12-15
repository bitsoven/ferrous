use std::{net::Ipv4Addr, net::Ipv6Addr};

use crate::{ApiError, NewRewrite, RewritePatch, RewriteView, SafetyUpdate, SafetyView};

use super::{FakeBackend, alloc_id};

pub(super) fn normalize_domain(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(ApiError::Invalid("domain must not be empty".into()));
    }
    let base = trimmed.strip_prefix("*.").unwrap_or(&trimmed);
    let valid = !base.is_empty()
        && base.len() <= 253
        && base.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if !valid {
        return Err(ApiError::Invalid(format!("invalid domain `{raw}`")));
    }
    Ok(trimmed)
}

pub(super) fn normalize_answer(
    answer: &str,
    kind: Option<&str>,
) -> Result<(String, String), ApiError> {
    let raw = answer.trim();
    let explicit = kind
        .map(|kind| kind.trim().to_ascii_uppercase())
        .map(|kind| match kind.as_str() {
            "A" | "AAAA" | "CNAME" => Ok(kind),
            other => Err(ApiError::Invalid(format!("unknown kind `{other}`"))),
        })
        .transpose()?;
    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
        if explicit.as_deref().is_some_and(|kind| kind != "A") {
            return Err(ApiError::Invalid("kind does not match IPv4 answer".into()));
        }
        return Ok(("A".into(), ip.to_string()));
    }
    if let Ok(ip) = raw.parse::<Ipv6Addr>() {
        if explicit.as_deref().is_some_and(|kind| kind != "AAAA") {
            return Err(ApiError::Invalid("kind does not match IPv6 answer".into()));
        }
        return Ok(("AAAA".into(), ip.to_string()));
    }
    let target = raw.trim_end_matches('.').to_ascii_lowercase();
    if explicit.as_deref().is_some_and(|kind| kind != "CNAME") || target.starts_with("*.") {
        return Err(ApiError::Invalid(format!("invalid answer `{answer}`")));
    }
    let valid = !target.is_empty()
        && target.len() <= 253
        && target.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if !valid {
        return Err(ApiError::Invalid(format!("invalid answer `{answer}`")));
    }
    Ok(("CNAME".into(), target))
}

pub(super) fn list(backend: &FakeBackend) -> Result<Vec<RewriteView>, ApiError> {
    Ok(backend.lock().rewrites.clone())
}

pub(super) fn add(backend: &FakeBackend, new: NewRewrite) -> Result<RewriteView, ApiError> {
    let domain = normalize_domain(&new.domain)?;
    let (kind, answer) = normalize_answer(&new.answer, new.kind.as_deref())?;
    let mut state = backend.lock();
    if state
        .rewrites
        .iter()
        .any(|row| row.domain == domain && row.kind == kind)
    {
        return Err(ApiError::Conflict(format!(
            "rewrite already exists for {domain} ({kind})"
        )));
    }
    let id = alloc_id(&mut state);
    let view = RewriteView {
        id,
        domain,
        answer,
        kind,
        created_unix: 1_700_000_000,
    };
    state.rewrites.push(view.clone());
    Ok(view)
}

pub(super) fn patch(
    backend: &FakeBackend,
    id: i64,
    patch: RewritePatch,
) -> Result<RewriteView, ApiError> {
    let mut state = backend.lock();
    let index = state
        .rewrites
        .iter()
        .position(|row| row.id == id)
        .ok_or(ApiError::NotFound)?;
    let existing = state.rewrites[index].clone();
    let domain = match &patch.domain {
        Some(domain) => normalize_domain(domain)?,
        None => existing.domain.clone(),
    };
    let answer_input = patch.answer.as_deref().unwrap_or(&existing.answer);
    let kind_input = match (&patch.kind, &patch.answer) {
        (Some(kind), _) => Some(kind.as_str()),
        (None, Some(_)) => None,
        (None, None) => Some(existing.kind.as_str()),
    };
    let (kind, answer) = normalize_answer(answer_input, kind_input)?;
    if state
        .rewrites
        .iter()
        .any(|row| row.id != id && row.domain == domain && row.kind == kind)
    {
        return Err(ApiError::Conflict(format!(
            "rewrite already exists for {domain} ({kind})"
        )));
    }
    let updated = RewriteView {
        id,
        domain,
        answer,
        kind,
        created_unix: existing.created_unix,
    };
    state.rewrites[index] = updated.clone();
    Ok(updated)
}

pub(super) fn delete(backend: &FakeBackend, id: i64) -> Result<(), ApiError> {
    let mut state = backend.lock();
    let before = state.rewrites.len();
    state.rewrites.retain(|row| row.id != id);
    if state.rewrites.len() == before {
        Err(ApiError::NotFound)
    } else {
        Ok(())
    }
}

pub(super) fn get_settings(backend: &FakeBackend) -> Result<SafetyView, ApiError> {
    Ok(SafetyView {
        safe_search_enabled: backend.lock().safe_search_enabled,
    })
}

pub(super) fn set_settings(
    backend: &FakeBackend,
    update: SafetyUpdate,
) -> Result<SafetyView, ApiError> {
    backend.lock().safe_search_enabled = update.safe_search_enabled;
    get_settings(backend)
}
