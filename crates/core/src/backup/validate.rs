//! Validation for backup records that reference the store's catalogues:
//! lists, clients, quotas, Guardian categories, services and custom rules.

use std::collections::HashSet;
use std::net::IpAddr;

use ferrous_api::{
    BackupClient, BackupGuardian, BackupList, BackupRule, BackupService, ServiceSchedule,
};

use super::types::{ValidClient, ValidList, ValidQuota, ValidRule};

use super::config_error;
use crate::error::{Error, Result};
use crate::state::ServiceBlockRow;

pub(super) fn validate_lists(raw: Vec<BackupList>) -> Result<Vec<ValidList>> {
    let mut ids = HashSet::new();
    let mut urls = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for list in raw {
        if list.id <= 0 {
            return Err(config_error(format!(
                "list id {} must be positive",
                list.id
            )));
        }
        if !ids.insert(list.id) {
            return Err(config_error(format!("duplicate list id {}", list.id)));
        }
        let url = list.url.trim();
        if url.is_empty() {
            return Err(config_error("list url must not be empty"));
        }
        crate::source::validate_list_location(url, true)
            .map_err(|err| config_error(format!("list `{url}`: {err}")))?;
        if !urls.insert(url.to_string()) {
            return Err(config_error(format!("duplicate list url `{url}`")));
        }
        let format = list.format.trim();
        if format.is_empty() {
            return Err(config_error(format!("list `{url}` needs a format")));
        }
        ferrous_blocklist::Format::parse_name(format)
            .map_err(|err| config_error(format!("list `{url}`: {err}")))?;
        if list.interval_hours == 0 {
            return Err(config_error(format!(
                "list `{url}` intervalHours must be at least 1"
            )));
        }
        if i64::try_from(list.interval_hours).is_err() {
            return Err(config_error(format!(
                "list `{url}` intervalHours is too large"
            )));
        }
        let category = crate::state::validate_category(&list.category)?;
        let action = crate::state::validate_action(&list.action)?;
        out.push(ValidList {
            id: list.id,
            url: url.to_string(),
            format: format.to_string(),
            interval_hours: list.interval_hours,
            enabled: list.enabled,
            category,
            action,
        });
    }
    Ok(out)
}

pub(super) fn validate_clients(
    raw: Vec<BackupClient>,
    list_ids: &HashSet<i64>,
) -> Result<Vec<ValidClient>> {
    let mut ips = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for client in raw {
        let name = client.name.trim();
        if name.is_empty() {
            return Err(config_error("client name must not be empty"));
        }
        let ip: IpAddr = client
            .ip
            .trim()
            .parse()
            .map_err(|_| config_error(format!("invalid client IP `{}`", client.ip)))?;
        if !ips.insert(ip) {
            return Err(config_error(format!("duplicate client IP `{ip}`")));
        }
        let list_ids = validate_client_lists(&client, list_ids, name)?;
        let quotas = validate_quotas(&client, name)?;
        let service_ids = validate_client_services(&client, name)?;
        out.push(ValidClient {
            name: name.to_string(),
            ip,
            enabled: client.enabled,
            list_ids,
            quotas,
            services_override: client.services_override,
            service_ids,
        });
    }
    Ok(out)
}

fn validate_client_lists(
    client: &BackupClient,
    list_ids: &HashSet<i64>,
    name: &str,
) -> Result<Vec<i64>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(client.list_ids.len());
    for id in &client.list_ids {
        if !list_ids.contains(id) {
            return Err(config_error(format!(
                "client `{name}` references unknown list {id}"
            )));
        }
        if !seen.insert(*id) {
            return Err(config_error(format!(
                "client `{name}` assigns list {id} more than once"
            )));
        }
        out.push(*id);
    }
    Ok(out)
}

fn validate_quotas(client: &BackupClient, name: &str) -> Result<Vec<ValidQuota>> {
    let mut categories = HashSet::new();
    let mut out = Vec::with_capacity(client.quotas.len());
    for quota in &client.quotas {
        let category = crate::state::validate_category(&quota.category)?;
        crate::guardian_store::validate_quota(quota.minutes, quota.days_mask)?;
        if !categories.insert(category.clone()) {
            return Err(config_error(format!(
                "client `{name}` has more than one `{category}` quota"
            )));
        }
        out.push(ValidQuota {
            category,
            minutes: quota.minutes,
            days_mask: quota.days_mask,
        });
    }
    Ok(out)
}

fn validate_client_services(client: &BackupClient, name: &str) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(client.service_ids.len());
    for id in &client.service_ids {
        let Some(service) = crate::services::find(id) else {
            return Err(config_error(format!(
                "client `{name}` references unknown service `{id}`"
            )));
        };
        if !seen.insert(service.id.clone()) {
            return Err(config_error(format!(
                "client `{name}` lists service `{id}` more than once"
            )));
        }
        out.push(service.id.clone());
    }
    if !client.services_override && !out.is_empty() {
        return Err(config_error(format!(
            "client `{name}` has serviceIds but servicesOverride is false"
        )));
    }
    Ok(out)
}

pub(super) fn validate_guardian(raw: &BackupGuardian) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.alert_categories.len());
    for category in &raw.alert_categories {
        let category = crate::state::validate_category(category)?;
        if seen.insert(category.clone()) {
            out.push(category);
        }
    }
    Ok(out)
}

pub(super) fn validate_services(raw: Vec<BackupService>) -> Result<Vec<ServiceBlockRow>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let Some(service) = crate::services::find(&entry.id) else {
            return Err(config_error(format!("unknown service `{}`", entry.id)));
        };
        if !seen.insert(service.id.clone()) {
            return Err(config_error(format!("duplicate service `{}`", entry.id)));
        }
        let schedule = match entry.schedule {
            Some(schedule) => {
                let schedule = ServiceSchedule {
                    days_mask: schedule.days_mask,
                    start_minute: schedule.start_minute,
                    end_minute: schedule.end_minute,
                };
                crate::services::validate_schedule(&schedule)?;
                crate::services::normalize(Some(schedule))
            }
            None => None,
        };
        out.push(ServiceBlockRow {
            service_id: service.id.clone(),
            schedule,
        });
    }
    Ok(out)
}

pub(super) fn validate_rules(raw: Vec<BackupRule>) -> Result<Vec<ValidRule>> {
    let mut seen = HashSet::new();
    let now = crate::state::unix_now();
    let mut out = Vec::with_capacity(raw.len());
    for rule in raw {
        let text = rule.text.trim();
        crate::rules::validate_rule(text).map_err(Error::Config)?;
        if !seen.insert(text.to_string()) {
            return Err(config_error(format!("duplicate rule `{text}`")));
        }
        let created_unix = match rule.created_unix {
            Some(value) if value < 0 => {
                return Err(config_error(format!(
                    "rule `{text}` has a negative createdUnix"
                )));
            }
            Some(value) => value,
            None => now,
        };
        out.push(ValidRule {
            text: text.to_string(),
            enabled: rule.enabled,
            created_unix,
        });
    }
    Ok(out)
}
