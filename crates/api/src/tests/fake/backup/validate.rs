//! Full pre-mutation validation for fake-backend backup restores.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use crate::{
    ApiError, BackupClient, BackupData, BackupDevice, BackupList, BackupQueryLog, BackupRewrite,
    BackupRule, BackupService, BackupStaticLease, BlockingView, ClientView, DnsSettingsView,
    ListView, QuotaView, RuleView, ServiceView,
};

use super::super::state::FakeState;
use super::super::{alloc_id, dns, rules, safety};
use super::validate_system::{prepare_blocking, prepare_devices, prepare_dhcp};

/// Fully validated restoration payload, ready to swap into `FakeState`.
pub(super) struct Prepared {
    pub lists: Vec<ListView>,
    pub list_map: HashMap<i64, i64>,
    pub clients: Vec<ClientView>,
    pub quotas: usize,
    pub assignments: usize,
    pub alert_categories: Vec<String>,
    pub services: Vec<ServiceView>,
    pub rules: Vec<RuleView>,
    pub rewrites: Vec<(String, String, String)>,
    pub blocking: BlockingView,
    pub safety: bool,
    pub dns: DnsSettingsView,
    pub dhcp: BackupDhcpSettings,
    pub static_leases: Vec<BackupStaticLease>,
    pub querylog: BackupQueryLog,
    pub devices: Vec<BackupDevice>,
}

type BackupDhcpSettings = crate::BackupDhcpSettings;

pub(super) fn prepare(state: &mut FakeState, data: BackupData) -> Result<Prepared, ApiError> {
    let (lists, list_map) = prepare_lists(state, &data.lists)?;
    let list_ids: HashSet<i64> = list_map.keys().copied().collect();
    let catalog: HashSet<String> = state.services.iter().map(|s| s.id.clone()).collect();
    let (clients, quotas, assignments) = prepare_clients(state, data.clients, &list_ids, &catalog)?;
    let alert_categories = prepare_categories(data.guardian.alert_categories)?;
    let services = prepare_services(state, data.services, &catalog)?;
    let rules = prepare_rules(state, data.rules)?;
    let rewrites = prepare_rewrites(data.rewrites)?;
    let blocking = prepare_blocking(&data.blocking)?;
    let mut dns = data.dns;
    dns::normalize(&mut dns)?;
    if !(1..=365).contains(&data.query_log.retention_days) {
        return Err(ApiError::Invalid(
            "retentionDays must be between 1 and 365".into(),
        ));
    }
    let (dhcp, static_leases) = prepare_dhcp(&data.dhcp)?;
    let devices = prepare_devices(data.devices)?;
    Ok(Prepared {
        lists,
        list_map,
        clients,
        quotas,
        assignments,
        alert_categories,
        services,
        rules,
        rewrites,
        blocking,
        safety: data.safety.safe_search_enabled,
        dns,
        dhcp,
        static_leases,
        querylog: data.query_log,
        devices,
    })
}

fn prepare_lists(
    state: &mut FakeState,
    raw: &[BackupList],
) -> Result<(Vec<ListView>, HashMap<i64, i64>), ApiError> {
    let mut ids = HashSet::new();
    let mut urls = HashSet::new();
    let mut lists = Vec::with_capacity(raw.len());
    let mut map = HashMap::new();
    for list in raw {
        if list.id <= 0 || !ids.insert(list.id) {
            return Err(ApiError::Invalid(format!("bad list id {}", list.id)));
        }
        let url = list.url.trim();
        if url.is_empty() || !urls.insert(url.to_string()) {
            return Err(ApiError::Invalid(format!(
                "bad or duplicate list url `{url}`"
            )));
        }
        if list.interval_hours == 0 {
            return Err(ApiError::Invalid("intervalHours must be at least 1".into()));
        }
        let id = alloc_id(state);
        map.insert(list.id, id);
        lists.push(ListView {
            id,
            url: url.to_string(),
            format: list.format.clone(),
            category: list.category.clone(),
            action: list.action.clone(),
            interval_hours: list.interval_hours,
            enabled: list.enabled,
            blocked_rules: 0,
            allowed_rules: 0,
            skipped: 0,
            bad_regex: 0,
            last_error: None,
            updated_unix: None,
        });
    }
    Ok((lists, map))
}

fn prepare_clients(
    state: &mut FakeState,
    raw: Vec<BackupClient>,
    list_ids: &HashSet<i64>,
    catalog: &HashSet<String>,
) -> Result<(Vec<ClientView>, usize, usize), ApiError> {
    let mut ips = HashSet::new();
    let mut clients = Vec::with_capacity(raw.len());
    let mut quota_count = 0;
    let mut assignment_count = 0;
    for client in raw {
        let name = client.name.trim();
        if name.is_empty() {
            return Err(ApiError::Invalid("client name must not be empty".into()));
        }
        let ip: IpAddr = client
            .ip
            .trim()
            .parse()
            .map_err(|_| ApiError::Invalid(format!("invalid client IP `{}`", client.ip)))?;
        if !ips.insert(ip) {
            return Err(ApiError::Invalid(format!("duplicate client IP `{ip}`")));
        }
        let mut seen_lists = HashSet::new();
        for id in &client.list_ids {
            if !list_ids.contains(id) || !seen_lists.insert(*id) {
                return Err(ApiError::Invalid(format!("bad list assignment {id}")));
            }
        }
        let quotas = prepare_quotas(state, &client, &mut quota_count)?;
        validate_client_services(&client, catalog)?;
        assignment_count += client.list_ids.len();
        clients.push(ClientView {
            id: alloc_id(state),
            name: name.to_string(),
            ip: ip.to_string(),
            enabled: client.enabled,
            list_ids: client.list_ids,
            paused: false,
            paused_until_unix: None,
            services_override: client.services_override,
            service_ids: client.service_ids,
            quotas,
        });
    }
    Ok((clients, quota_count, assignment_count))
}

fn prepare_quotas(
    state: &mut FakeState,
    client: &BackupClient,
    quota_count: &mut usize,
) -> Result<Vec<QuotaView>, ApiError> {
    let mut categories = HashSet::new();
    let mut quotas = Vec::with_capacity(client.quotas.len());
    for quota in &client.quotas {
        if !(1..=1440).contains(&quota.minutes)
            || quota.days_mask == 0
            || quota.days_mask > 127
            || !categories.insert(quota.category.clone())
        {
            return Err(ApiError::Invalid("invalid or duplicate quota".into()));
        }
        *quota_count += 1;
        quotas.push(QuotaView {
            id: alloc_id(state),
            category: quota.category.clone(),
            minutes: quota.minutes,
            days_mask: quota.days_mask,
        });
    }
    Ok(quotas)
}

fn validate_client_services(
    client: &BackupClient,
    catalog: &HashSet<String>,
) -> Result<(), ApiError> {
    let mut seen = HashSet::new();
    for id in &client.service_ids {
        if !catalog.contains(id) || !seen.insert(id.clone()) {
            return Err(ApiError::Invalid(format!("unknown service `{id}`")));
        }
    }
    if !client.services_override && !client.service_ids.is_empty() {
        return Err(ApiError::Invalid(
            "serviceIds require servicesOverride".into(),
        ));
    }
    Ok(())
}

fn prepare_categories(raw: Vec<String>) -> Result<Vec<String>, ApiError> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for category in raw {
        let category = category.trim().to_ascii_lowercase();
        let valid = !category.is_empty()
            && category.len() <= 32
            && category
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !valid {
            return Err(ApiError::Invalid(format!(
                "invalid alert category `{category}`"
            )));
        }
        if seen.insert(category.clone()) {
            out.push(category);
        }
    }
    Ok(out)
}

fn validate_schedule(schedule: &crate::BackupSchedule) -> Result<(), ApiError> {
    if schedule.days_mask == 0
        || schedule.days_mask > 127
        || schedule.start_minute > 1439
        || schedule.end_minute == 0
        || schedule.end_minute > 1440
        || schedule.start_minute == schedule.end_minute
    {
        return Err(ApiError::Invalid("invalid service schedule".into()));
    }
    Ok(())
}

fn prepare_services(
    state: &FakeState,
    raw: Vec<BackupService>,
    catalog: &HashSet<String>,
) -> Result<Vec<ServiceView>, ApiError> {
    let mut seen = HashSet::new();
    let mut out: Vec<ServiceView> = state
        .services
        .iter()
        .map(|service| ServiceView {
            enabled: false,
            schedule: None,
            ..service.clone()
        })
        .collect();
    for entry in raw {
        if !catalog.contains(&entry.id) || !seen.insert(entry.id.clone()) {
            return Err(ApiError::Invalid(format!("unknown service `{}`", entry.id)));
        }
        if let Some(schedule) = &entry.schedule {
            validate_schedule(schedule)?;
        }
        if let Some(service) = out.iter_mut().find(|service| service.id == entry.id) {
            service.enabled = true;
            service.schedule = entry.schedule.map(|s| crate::ServiceSchedule {
                days_mask: s.days_mask,
                start_minute: s.start_minute,
                end_minute: s.end_minute,
            });
        }
    }
    Ok(out)
}

fn prepare_rules(state: &mut FakeState, raw: Vec<BackupRule>) -> Result<Vec<RuleView>, ApiError> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for rule in raw {
        let text = rules::validate(&rule.text)?;
        if !seen.insert(text.to_string()) {
            return Err(ApiError::Invalid(format!("duplicate rule `{text}`")));
        }
        let kind = if text.trim_start().starts_with("@@") {
            "allow"
        } else {
            "block"
        };
        out.push(RuleView {
            id: alloc_id(state),
            text: text.to_string(),
            enabled: rule.enabled,
            created_unix: rule.created_unix.unwrap_or_else(super::unix_now),
            kind: kind.into(),
        });
    }
    Ok(out)
}

fn prepare_rewrites(raw: Vec<BackupRewrite>) -> Result<Vec<(String, String, String)>, ApiError> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for rewrite in raw {
        let domain = safety::normalize_domain(&rewrite.domain)?;
        let (kind, answer) = safety::normalize_answer(&rewrite.answer, Some(&rewrite.kind))?;
        if !seen.insert((domain.clone(), kind.clone())) {
            return Err(ApiError::Invalid(format!(
                "duplicate rewrite for `{domain}`"
            )));
        }
        out.push((domain, kind, answer));
    }
    Ok(out)
}
