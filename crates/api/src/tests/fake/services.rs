use std::collections::{HashMap, HashSet};

use crate::{
    ApiError, ClientServicesUpdate, ClientView, ServiceSchedule, ServiceView, ServicesUpdate,
};

use super::FakeBackend;

const ALWAYS_ON: ServiceSchedule = ServiceSchedule {
    days_mask: 127,
    start_minute: 0,
    end_minute: 1440,
};

pub(super) fn seed() -> Vec<ServiceView> {
    let catalog = [
        ("tiktok", "TikTok", "Social", 37),
        ("youtube", "YouTube", "Streaming", 176),
        ("facebook", "Facebook", "Social", 443),
        ("instagram", "Instagram", "Social", 72),
        ("twitter", "X (formerly Twitter)", "Social", 23),
        ("snapchat", "Snapchat", "Social", 6),
        ("reddit", "Reddit", "Social", 5),
        ("pinterest", "Pinterest", "Social", 49),
        ("discord", "Discord", "Social", 27),
        ("telegram", "Telegram (Web)", "Messaging", 17),
        ("whatsapp", "WhatsApp", "Messaging", 11),
        ("signal", "Signal", "Messaging", 2),
        ("twitch", "Twitch", "Streaming", 6),
        ("netflix", "Netflix", "Streaming", 25),
        ("disneyplus", "Disney+", "Streaming", 8),
        ("spotify", "Spotify", "Streaming", 21),
        ("roblox", "Roblox", "Gaming", 13),
        ("minecraft", "Minecraft", "Gaming", 6),
        ("steam", "Steam", "Gaming", 35),
    ];
    catalog
        .into_iter()
        .map(|(id, name, category, domain_count)| ServiceView {
            id: id.into(),
            name: name.into(),
            category: category.into(),
            domain_count,
            enabled: false,
            schedule: None,
        })
        .collect()
}

fn normalize(schedule: Option<ServiceSchedule>) -> Option<ServiceSchedule> {
    schedule.filter(|candidate| *candidate != ALWAYS_ON)
}

fn validate_schedule(schedule: &ServiceSchedule) -> Result<(), ApiError> {
    if schedule.days_mask == 0 || schedule.days_mask > 127 {
        return Err(ApiError::Invalid("daysMask must be 1..=127".into()));
    }
    if schedule.start_minute > 1439 {
        return Err(ApiError::Invalid("startMinute must be 0..=1439".into()));
    }
    if schedule.end_minute == 0 || schedule.end_minute > 1440 {
        return Err(ApiError::Invalid("endMinute must be 1..=1440".into()));
    }
    if schedule.start_minute == schedule.end_minute {
        return Err(ApiError::Invalid(
            "startMinute and endMinute must differ".into(),
        ));
    }
    Ok(())
}

pub(super) fn list(backend: &FakeBackend) -> Result<Vec<ServiceView>, ApiError> {
    Ok(backend.lock().services.clone())
}

pub(super) fn set(
    backend: &FakeBackend,
    update: ServicesUpdate,
) -> Result<Vec<ServiceView>, ApiError> {
    let mut state = backend.lock();
    let known: HashSet<String> = state
        .services
        .iter()
        .map(|service| service.id.clone())
        .collect();
    let mut seen = HashSet::new();
    let mut enabled: HashMap<String, Option<ServiceSchedule>> = HashMap::new();
    for entry in update.enabled {
        if !known.contains(&entry.id) {
            return Err(ApiError::Invalid(format!("unknown service `{}`", entry.id)));
        }
        if !seen.insert(entry.id.clone()) {
            return Err(ApiError::Invalid(format!(
                "duplicate service `{}`",
                entry.id
            )));
        }
        if let Some(schedule) = &entry.schedule {
            validate_schedule(schedule)?;
        }
        enabled.insert(entry.id, normalize(entry.schedule));
    }
    for service in &mut state.services {
        service.enabled = enabled.contains_key(&service.id);
        service.schedule = enabled.get(&service.id).copied().flatten();
    }
    Ok(state.services.clone())
}

pub(super) fn set_client(
    backend: &FakeBackend,
    client_id: i64,
    update: ClientServicesUpdate,
) -> Result<ClientView, ApiError> {
    let mut state = backend.lock();
    let known: HashSet<String> = state
        .services
        .iter()
        .map(|service| service.id.clone())
        .collect();
    let mut ids = Vec::new();
    for id in update.service_ids {
        if !known.contains(&id) {
            return Err(ApiError::Invalid(format!("unknown service `{id}`")));
        }
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let client = state
        .clients
        .iter_mut()
        .find(|client| client.id == client_id)
        .ok_or(ApiError::NotFound)?;
    client.services_override = update.services_override;
    client.service_ids = if update.services_override {
        ids
    } else {
        Vec::new()
    };
    Ok(client.clone())
}
