//! REST API for Ferrous: JSON endpoints for status, blocklists, clients,
//! query log and stats, plus optional static UI hosting.

mod auth;
mod backend;
mod dto;
mod error;
mod guardian;
mod handlers;
mod server;
mod session;

#[cfg(test)]
mod tests;

pub use backend::Backend;
pub use dto::{
    ClientPatch, ClientView, CountItem, DayStat, GuardianPatch, GuardianView, ListPatch, ListView,
    LoginRequest, NewClient, NewList, NewQuota, NewTimeRequest, PasswordChange, QueryEntry,
    QueryLogPage, QueryLogQuery, QuotaPatch, QuotaView, SessionResponse, SessionView, StatsQuery,
    StatsView, StatusView, TimeRequestQuery, TimeRequestView, UserView,
};
pub use error::ApiError;
pub use server::{ApiConfig, router, serve};
