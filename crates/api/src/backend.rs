use async_trait::async_trait;

use crate::{
    ApiError, BackupDocument, BlockingUpdate, BlockingView, CertificateUpload, ClientPatch,
    ClientServicesUpdate, ClientView, DevicePatch, DeviceRiskQuery, DeviceRiskView, DeviceView,
    DhcpLeaseView, DhcpSettingsInput, DhcpStaticLeaseInput, DhcpStaticLeaseView, DhcpView,
    DnsSettingsView, EncryptionUpdate, EncryptionView, GuardianPatch, GuardianView, ListPatch,
    ListView, NewClient, NewList, NewQuota, NewRewrite, NewRule, NewTimeRequest, NewWireguardPeer,
    PauseRequest, PresetView, QueryLogPage, QueryLogQuery, QueryLogSettings, QuotaPatch, QuotaView,
    RestoreSummary, RewritePatch, RewriteView, RulePatch, RuleView, SafetyUpdate, SafetyView,
    SelfSignedRequest, ServiceView, ServicesUpdate, SessionView, StatsQuery, StatsView, StatusView,
    TimeRequestQuery, TimeRequestView, UpdateView, UserView, WireguardPeerCreated,
    WireguardPeerPatch, WireguardPeerView, WireguardSettingsUpdate, WireguardView,
};

/// Operations the API exposes; implemented by `ferrous-core`.
#[async_trait]
pub trait Backend: Send + Sync + 'static {
    async fn status(&self) -> Result<StatusView, ApiError>;
    async fn backup(&self) -> Result<BackupDocument, ApiError>;
    async fn restore_backup(&self, document: BackupDocument) -> Result<RestoreSummary, ApiError>;
    async fn dns_settings(&self) -> Result<DnsSettingsView, ApiError>;
    async fn update_dns_settings(
        &self,
        settings: DnsSettingsView,
    ) -> Result<DnsSettingsView, ApiError>;
    async fn check_update(&self) -> Result<UpdateView, ApiError>;
    async fn devices(&self) -> Result<Vec<DeviceView>, ApiError>;
    async fn patch_device(&self, key: String, patch: DevicePatch) -> Result<DeviceView, ApiError>;
    async fn device_risk(
        &self,
        key: String,
        query: DeviceRiskQuery,
    ) -> Result<DeviceRiskView, ApiError>;
    async fn services(&self) -> Result<Vec<ServiceView>, ApiError>;
    async fn set_services(&self, update: ServicesUpdate) -> Result<Vec<ServiceView>, ApiError>;
    async fn set_client_services(
        &self,
        client_id: i64,
        update: ClientServicesUpdate,
    ) -> Result<ClientView, ApiError>;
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
    async fn query_log_settings(&self) -> Result<QueryLogSettings, ApiError>;
    async fn set_query_log_settings(
        &self,
        settings: QueryLogSettings,
    ) -> Result<QueryLogSettings, ApiError>;
    async fn stats(&self, query: StatsQuery) -> Result<StatsView, ApiError>;
    async fn guardian(&self) -> Result<GuardianView, ApiError>;
    async fn set_guardian(&self, patch: GuardianPatch) -> Result<GuardianView, ApiError>;
    async fn pause_guardian(&self, pause: PauseRequest) -> Result<GuardianView, ApiError>;
    async fn resume_guardian(&self) -> Result<GuardianView, ApiError>;
    async fn pause_client(&self, id: i64, pause: PauseRequest) -> Result<ClientView, ApiError>;
    async fn resume_client(&self, id: i64) -> Result<ClientView, ApiError>;
    async fn add_quota(&self, client_id: i64, new: NewQuota) -> Result<QuotaView, ApiError>;
    async fn patch_quota(&self, id: i64, patch: QuotaPatch) -> Result<QuotaView, ApiError>;
    async fn delete_quota(&self, id: i64) -> Result<(), ApiError>;
    async fn time_requests(
        &self,
        query: TimeRequestQuery,
    ) -> Result<Vec<TimeRequestView>, ApiError>;
    async fn decide_time_request(
        &self,
        id: i64,
        approve: bool,
    ) -> Result<TimeRequestView, ApiError>;
    async fn create_time_request(
        &self,
        client_ip: String,
        new: NewTimeRequest,
    ) -> Result<TimeRequestView, ApiError>;
    async fn auth_required(&self) -> Result<bool, ApiError>;
    async fn login(&self, username: String, password: String) -> Result<SessionView, ApiError>;
    async fn session_user(&self, token: String) -> Result<Option<UserView>, ApiError>;
    async fn logout(&self, token: String) -> Result<(), ApiError>;
    async fn change_password(
        &self,
        user_id: i64,
        current: String,
        new: String,
        keep_session_token: Option<String>,
    ) -> Result<(), ApiError>;
    async fn wireguard(&self) -> Result<WireguardView, ApiError>;
    async fn add_wireguard_peer(
        &self,
        new: NewWireguardPeer,
    ) -> Result<WireguardPeerCreated, ApiError>;
    async fn patch_wireguard_peer(
        &self,
        id: i64,
        patch: WireguardPeerPatch,
    ) -> Result<WireguardPeerView, ApiError>;
    async fn delete_wireguard_peer(&self, id: i64) -> Result<(), ApiError>;
    async fn update_wireguard_settings(
        &self,
        update: WireguardSettingsUpdate,
    ) -> Result<WireguardView, ApiError>;
    async fn rules(&self) -> Result<Vec<RuleView>, ApiError>;
    async fn add_rule(&self, new: NewRule) -> Result<RuleView, ApiError>;
    async fn patch_rule(&self, id: i64, patch: RulePatch) -> Result<RuleView, ApiError>;
    async fn delete_rule(&self, id: i64) -> Result<(), ApiError>;
    async fn presets(&self) -> Result<Vec<PresetView>, ApiError>;
    async fn blocking(&self) -> Result<BlockingView, ApiError>;
    async fn set_blocking(&self, update: BlockingUpdate) -> Result<BlockingView, ApiError>;
    async fn rewrites(&self) -> Result<Vec<RewriteView>, ApiError>;
    async fn add_rewrite(&self, new: NewRewrite) -> Result<RewriteView, ApiError>;
    async fn patch_rewrite(&self, id: i64, patch: RewritePatch) -> Result<RewriteView, ApiError>;
    async fn delete_rewrite(&self, id: i64) -> Result<(), ApiError>;
    async fn safety(&self) -> Result<SafetyView, ApiError>;
    async fn set_safety(&self, update: SafetyUpdate) -> Result<SafetyView, ApiError>;
    async fn dhcp(&self) -> Result<DhcpView, ApiError>;
    async fn update_dhcp_settings(&self, input: DhcpSettingsInput) -> Result<DhcpView, ApiError>;
    async fn dhcp_leases(&self) -> Result<Vec<DhcpLeaseView>, ApiError>;
    async fn dhcp_static_leases(&self) -> Result<Vec<DhcpStaticLeaseView>, ApiError>;
    async fn add_dhcp_static_lease(
        &self,
        input: DhcpStaticLeaseInput,
    ) -> Result<DhcpStaticLeaseView, ApiError>;
    async fn patch_dhcp_static_lease(
        &self,
        id: i64,
        input: DhcpStaticLeaseInput,
    ) -> Result<DhcpStaticLeaseView, ApiError>;
    async fn delete_dhcp_static_lease(&self, id: i64) -> Result<(), ApiError>;
    async fn encryption(&self) -> Result<EncryptionView, ApiError>;
    async fn update_encryption(&self, update: EncryptionUpdate)
    -> Result<EncryptionView, ApiError>;
    async fn upload_certificate(
        &self,
        upload: CertificateUpload,
    ) -> Result<EncryptionView, ApiError>;
    async fn generate_self_signed(
        &self,
        request: SelfSignedRequest,
    ) -> Result<EncryptionView, ApiError>;
}
