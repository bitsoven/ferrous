//! REST API for Ferrous: JSON endpoints for status, blocklists, clients,
//! query log and stats, plus optional static UI hosting.

mod auth;
mod backend;
mod dto;
mod error;
mod guardian;
mod handlers;
mod server;

#[cfg(test)]
mod tests;

pub use backend::Backend;
pub use dto::{
    ClientPatch, ClientView, CountItem, DayStat, GuardianPatch, GuardianView, ListPatch, ListView,
    NewClient, NewList, NewQuota, NewTimeRequest, QueryEntry, QueryLogPage, QueryLogQuery,
    QuotaPatch, QuotaView, StatsQuery, StatsView, StatusView, TimeRequestQuery, TimeRequestView,
};
pub use error::ApiError;
pub use server::{ApiConfig, router, serve};
