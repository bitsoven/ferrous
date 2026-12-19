//! `ferrous-api` backend: the REST/UI facade over the store, filter, Guardian,
//! cache and query log.

use async_trait::async_trait;
use ferrous_api::{
    ApiError, Backend, BackupDocument, CertificateUpload, ClientPatch, ClientView, DhcpLeaseView,
    DhcpSettingsInput, DhcpStaticLeaseInput, DhcpStaticLeaseView, DhcpView, DnsSettingsView,
    EncryptionUpdate, EncryptionView, ListPatch, ListView, NewClient, NewList, NewRewrite,
    PauseRequest, QueryLogQuery, QueryLogSettings, RestoreSummary, RewritePatch, RewriteView,
    SafetyUpdate, SafetyView, SelfSignedRequest, StatsQuery, StatsView, StatusView, UpdateView,
};

use views::api;

mod auth;
mod backup;
mod clients;
mod device_risk;
mod devices;
mod dhcp;
pub(crate) mod dns;
pub(crate) mod encryption;
mod guardian;
mod lists;
mod querylog;
mod rules;
mod safety;
mod services;
mod status;
mod update;
mod views;
mod wireguard;
mod wiring;

pub(crate) use wiring::{ApiBackend, ApiBackendDeps};

#[async_trait]
impl Backend for ApiBackend {
    async fn backup(&self) -> Result<BackupDocument, ApiError> {
        self.backup_api().await
    }

    async fn restore_backup(&self, document: BackupDocument) -> Result<RestoreSummary, ApiError> {
        self.restore_backup_api(document).await
    }

    async fn status(&self) -> Result<StatusView, ApiError> {
        self.status_api().await
    }

    async fn dns_settings(&self) -> Result<DnsSettingsView, ApiError> {
        self.dns_settings_api().await
    }

    async fn update_dns_settings(
        &self,
        settings: DnsSettingsView,
    ) -> Result<DnsSettingsView, ApiError> {
        self.update_dns_settings_api(settings).await
    }

    async fn check_update(&self) -> Result<UpdateView, ApiError> {
        self.check_update_api().await
    }

    async fn devices(&self) -> Result<Vec<ferrous_api::DeviceView>, ApiError> {
        self.devices_api().await
    }

    async fn patch_device(
        &self,
        key: String,
        patch: ferrous_api::DevicePatch,
    ) -> Result<ferrous_api::DeviceView, ApiError> {
        self.patch_device_api(key, patch).await
    }

    async fn device_risk(
        &self,
        key: String,
        query: ferrous_api::DeviceRiskQuery,
    ) -> Result<ferrous_api::DeviceRiskView, ApiError> {
        self.device_risk_api(key, query).await
    }

    async fn services(&self) -> Result<Vec<ferrous_api::ServiceView>, ApiError> {
        self.services_api().await
    }

    async fn set_services(
        &self,
        update: ferrous_api::ServicesUpdate,
    ) -> Result<Vec<ferrous_api::ServiceView>, ApiError> {
        self.set_services_api(update).await
    }

    async fn set_client_services(
        &self,
        client_id: i64,
        update: ferrous_api::ClientServicesUpdate,
    ) -> Result<ferrous_api::ClientView, ApiError> {
        self.set_client_services_api(client_id, update).await
    }

    async fn lists(&self) -> Result<Vec<ListView>, ApiError> {
        self.lists_api().await
    }

    async fn add_list(&self, new: NewList) -> Result<ListView, ApiError> {
        self.add_list_api(new).await
    }

    async fn patch_list(&self, id: i64, patch: ListPatch) -> Result<ListView, ApiError> {
        self.patch_list_api(id, patch).await
    }

    async fn delete_list(&self, id: i64) -> Result<(), ApiError> {
        self.delete_list_api(id).await
    }

    async fn refresh_list(&self, id: i64) -> Result<ListView, ApiError> {
        self.refresh_list_api(id).await
    }

    async fn clients(&self) -> Result<Vec<ClientView>, ApiError> {
        self.clients_api().await
    }

    async fn add_client(&self, new: NewClient) -> Result<ClientView, ApiError> {
        self.add_client_api(new).await
    }

    async fn patch_client(&self, id: i64, patch: ClientPatch) -> Result<ClientView, ApiError> {
        self.patch_client_api(id, patch).await
    }

    async fn delete_client(&self, id: i64) -> Result<(), ApiError> {
        self.delete_client_api(id).await
    }

    async fn query_log(&self, query: QueryLogQuery) -> Result<ferrous_api::QueryLogPage, ApiError> {
        self.query_log_api(query).await
    }

    async fn query_log_settings(&self) -> Result<QueryLogSettings, ApiError> {
        self.query_log_settings_api().await
    }

    async fn set_query_log_settings(
        &self,
        settings: QueryLogSettings,
    ) -> Result<QueryLogSettings, ApiError> {
        self.set_query_log_settings_api(settings).await
    }

    async fn stats(&self, query: StatsQuery) -> Result<StatsView, ApiError> {
        self.stats_api(query).await
    }

    async fn guardian(&self) -> Result<ferrous_api::GuardianView, ApiError> {
        self.guardian_api().await
    }

    async fn set_guardian(
        &self,
        patch: ferrous_api::GuardianPatch,
    ) -> Result<ferrous_api::GuardianView, ApiError> {
        self.set_guardian_api(patch).await
    }

    async fn pause_guardian(
        &self,
        pause: PauseRequest,
    ) -> Result<ferrous_api::GuardianView, ApiError> {
        self.pause_guardian_api(pause).await
    }

    async fn resume_guardian(&self) -> Result<ferrous_api::GuardianView, ApiError> {
        self.resume_guardian_api().await
    }

    async fn pause_client(&self, id: i64, pause: PauseRequest) -> Result<ClientView, ApiError> {
        self.pause_client_api(id, pause).await
    }

    async fn resume_client(&self, id: i64) -> Result<ClientView, ApiError> {
        self.resume_client_api(id).await
    }

    async fn add_quota(
        &self,
        client_id: i64,
        new: ferrous_api::NewQuota,
    ) -> Result<ferrous_api::QuotaView, ApiError> {
        self.add_quota_api(client_id, new).await
    }

    async fn patch_quota(
        &self,
        id: i64,
        patch: ferrous_api::QuotaPatch,
    ) -> Result<ferrous_api::QuotaView, ApiError> {
        self.patch_quota_api(id, patch).await
    }

    async fn delete_quota(&self, id: i64) -> Result<(), ApiError> {
        self.delete_quota_api(id).await
    }

    async fn time_requests(
        &self,
        query: ferrous_api::TimeRequestQuery,
    ) -> Result<Vec<ferrous_api::TimeRequestView>, ApiError> {
        self.time_requests_api(query).await
    }

    async fn decide_time_request(
        &self,
        id: i64,
        approve: bool,
    ) -> Result<ferrous_api::TimeRequestView, ApiError> {
        self.decide_time_request_api(id, approve).await
    }

    async fn create_time_request(
        &self,
        client_ip: String,
        new: ferrous_api::NewTimeRequest,
    ) -> Result<ferrous_api::TimeRequestView, ApiError> {
        self.create_time_request_api(client_ip, new).await
    }

    async fn auth_required(&self) -> Result<bool, ApiError> {
        self.auth_required_api()
    }

    async fn login(
        &self,
        username: String,
        password: String,
    ) -> Result<ferrous_api::SessionView, ApiError> {
        self.login_api(username, password).await
    }

    async fn session_user(&self, token: String) -> Result<Option<ferrous_api::UserView>, ApiError> {
        self.session_user_api(token).await
    }

    async fn logout(&self, token: String) -> Result<(), ApiError> {
        self.logout_api(token).await
    }

    async fn change_password(
        &self,
        user_id: i64,
        current: String,
        new: String,
        keep_session_token: Option<String>,
    ) -> Result<(), ApiError> {
        self.change_password_api(user_id, current, new, keep_session_token)
            .await
    }

    async fn wireguard(&self) -> Result<ferrous_api::WireguardView, ApiError> {
        self.wireguard_api().await
    }

    async fn add_wireguard_peer(
        &self,
        new: ferrous_api::NewWireguardPeer,
    ) -> Result<ferrous_api::WireguardPeerCreated, ApiError> {
        self.add_wireguard_peer_api(new).await
    }

    async fn patch_wireguard_peer(
        &self,
        id: i64,
        patch: ferrous_api::WireguardPeerPatch,
    ) -> Result<ferrous_api::WireguardPeerView, ApiError> {
        self.patch_wireguard_peer_api(id, patch).await
    }

    async fn delete_wireguard_peer(&self, id: i64) -> Result<(), ApiError> {
        self.delete_wireguard_peer_api(id).await
    }

    async fn update_wireguard_settings(
        &self,
        update: ferrous_api::WireguardSettingsUpdate,
    ) -> Result<ferrous_api::WireguardView, ApiError> {
        self.update_wireguard_settings_api(update).await
    }

    async fn rules(&self) -> Result<Vec<ferrous_api::RuleView>, ApiError> {
        self.rules_api().await
    }

    async fn add_rule(&self, new: ferrous_api::NewRule) -> Result<ferrous_api::RuleView, ApiError> {
        self.add_rule_api(new).await
    }

    async fn patch_rule(
        &self,
        id: i64,
        patch: ferrous_api::RulePatch,
    ) -> Result<ferrous_api::RuleView, ApiError> {
        self.patch_rule_api(id, patch).await
    }

    async fn delete_rule(&self, id: i64) -> Result<(), ApiError> {
        self.delete_rule_api(id).await
    }

    async fn presets(&self) -> Result<Vec<ferrous_api::PresetView>, ApiError> {
        self.presets_api().await
    }

    async fn blocking(&self) -> Result<ferrous_api::BlockingView, ApiError> {
        self.blocking_api().await
    }

    async fn set_blocking(
        &self,
        update: ferrous_api::BlockingUpdate,
    ) -> Result<ferrous_api::BlockingView, ApiError> {
        self.set_blocking_api(update).await
    }

    async fn rewrites(&self) -> Result<Vec<RewriteView>, ApiError> {
        self.rewrites_api().await
    }

    async fn add_rewrite(&self, new: NewRewrite) -> Result<RewriteView, ApiError> {
        self.add_rewrite_api(new).await
    }

    async fn patch_rewrite(&self, id: i64, patch: RewritePatch) -> Result<RewriteView, ApiError> {
        self.patch_rewrite_api(id, patch).await
    }

    async fn delete_rewrite(&self, id: i64) -> Result<(), ApiError> {
        self.delete_rewrite_api(id).await
    }

    async fn safety(&self) -> Result<SafetyView, ApiError> {
        self.safety_api().await
    }

    async fn set_safety(&self, update: SafetyUpdate) -> Result<SafetyView, ApiError> {
        self.set_safety_api(update).await
    }

    async fn dhcp(&self) -> Result<DhcpView, ApiError> {
        self.dhcp_api().await
    }

    async fn update_dhcp_settings(&self, input: DhcpSettingsInput) -> Result<DhcpView, ApiError> {
        self.update_dhcp_settings_api(input).await
    }

    async fn dhcp_leases(&self) -> Result<Vec<DhcpLeaseView>, ApiError> {
        self.dhcp_leases_api().await
    }

    async fn dhcp_static_leases(&self) -> Result<Vec<DhcpStaticLeaseView>, ApiError> {
        self.dhcp_static_leases_api().await
    }

    async fn add_dhcp_static_lease(
        &self,
        input: DhcpStaticLeaseInput,
    ) -> Result<DhcpStaticLeaseView, ApiError> {
        self.add_dhcp_static_lease_api(input).await
    }

    async fn patch_dhcp_static_lease(
        &self,
        id: i64,
        input: DhcpStaticLeaseInput,
    ) -> Result<DhcpStaticLeaseView, ApiError> {
        self.patch_dhcp_static_lease_api(id, input).await
    }

    async fn delete_dhcp_static_lease(&self, id: i64) -> Result<(), ApiError> {
        self.delete_dhcp_static_lease_api(id).await
    }

    async fn encryption(&self) -> Result<EncryptionView, ApiError> {
        self.encryption_api().await
    }

    async fn update_encryption(
        &self,
        update: EncryptionUpdate,
    ) -> Result<EncryptionView, ApiError> {
        self.update_encryption_api(update).await
    }

    async fn upload_certificate(
        &self,
        upload: CertificateUpload,
    ) -> Result<EncryptionView, ApiError> {
        self.upload_certificate_api(upload).await
    }

    async fn generate_self_signed(
        &self,
        request: SelfSignedRequest,
    ) -> Result<EncryptionView, ApiError> {
        self.generate_self_signed_api(request).await
    }
}

#[cfg(test)]
mod tests;
