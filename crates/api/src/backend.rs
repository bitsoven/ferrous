use async_trait::async_trait;

use crate::{
    ApiError, ClientPatch, ClientView, ListPatch, ListView, NewClient, NewList, QueryLogPage,
    QueryLogQuery, StatsQuery, StatsView, StatusView,
};

/// Operations the API exposes; implemented by `ferrous-core`.
#[async_trait]
pub trait Backend: Send + Sync + 'static {
    async fn status(&self) -> Result<StatusView, ApiError>;
    async fn lists(&self) -> Result<Vec<ListView>, ApiError>;
    async fn add_list(&self, new: NewList) -> Result<ListView, ApiError>;
    async fn patch_list(&self, id: i64, patch: ListPatch) -> Result<ListView, ApiError>;
    async fn delete_list(&self, id: i64) -> Result<(), ApiError>;
    async fn refresh_list(&self, id: i64) -> Result<ListView, ApiError>;
    async fn clients(&self) -> Result<Vec<ClientView>, ApiError>;
    async fn add_client(&self, new: NewClient) -> Result<ClientView, ApiError>;
    async fn patch_client(&self, id: i64, patch: ClientPatch) -> Result<ClientView, ApiError>;
    async fn delete_client(&self, id: i64) -> Result<(), ApiError>;
    async fn query_log(&self, query: QueryLogQuery) -> Result<QueryLogPage, ApiError>;
    async fn stats(&self, query: StatsQuery) -> Result<StatsView, ApiError>;
}
