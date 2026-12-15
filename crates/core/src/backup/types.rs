//! Validated, normalized backup values ready to be written in one transaction.

use std::net::{IpAddr, Ipv4Addr};

use crate::blocking::BlockingSettings;
use crate::dhcp::DhcpSettings;
use crate::querylog_settings::QueryLogSettings;
use crate::state::ServiceBlockRow;

pub(super) struct ValidList {
    pub id: i64,
    pub url: String,
    pub format: String,
    pub interval_hours: u64,
    pub enabled: bool,
    pub category: String,
    pub action: String,
}

pub(super) struct ValidQuota {
    pub category: String,
    pub minutes: u32,
    pub days_mask: u8,
}

pub(super) struct ValidClient {
    pub name: String,
    pub ip: IpAddr,
    pub enabled: bool,
    pub list_ids: Vec<i64>,
    pub quotas: Vec<ValidQuota>,
    pub services_override: bool,
    pub service_ids: Vec<String>,
}

pub(super) struct ValidRule {
    pub text: String,
    pub enabled: bool,
    pub created_unix: i64,
}

pub(super) struct ValidRewrite {
    pub domain: String,
    pub kind: String,
    pub answer: String,
}

pub(super) struct ValidStaticLease {
    pub mac: String,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
}

pub(super) struct ValidDevice {
    pub key: String,
    pub label: Option<String>,
    pub device_type: Option<String>,
}

pub(super) struct Validated {
    pub lists: Vec<ValidList>,
    pub clients: Vec<ValidClient>,
    pub alert_categories: Vec<String>,
    pub services: Vec<ServiceBlockRow>,
    pub rules: Vec<ValidRule>,
    pub blocking: BlockingSettings,
    pub rewrites: Vec<ValidRewrite>,
    pub safe_search_enabled: bool,
    pub dns_json: String,
    pub dhcp: DhcpSettings,
    pub static_leases: Vec<ValidStaticLease>,
    pub query_log: QueryLogSettings,
    pub devices: Vec<ValidDevice>,
}
