//! REST API for Ferrous: JSON endpoints for status, blocklists, clients,
//! query log and stats, plus optional static UI hosting.

mod auth;
mod backend;
mod backup;
mod dhcp;
mod dns;
mod dto;
mod encryption;
mod encryption_validation;
mod error;
mod guardian;
mod handlers;
mod rules;
mod safety;
mod server;
mod session;
mod validation;
mod wireguard;

#[cfg(test)]
mod tests;

pub use backend::Backend;
pub use backup::{
    BACKUP_FORMAT, BACKUP_VERSION, BackupBlocking, BackupClient, BackupData, BackupDevice,
    BackupDhcp, BackupDhcpSettings, BackupDocument, BackupGuardian, BackupList, BackupQueryLog,
    BackupQuota, BackupRewrite, BackupRule, BackupSafety, BackupSchedule, BackupService,
    BackupStaticLease, RestoreCounts, RestoreSummary,
};
pub use dns::{
    CacheSettings, DnsSettingsView, DomainUpstreams, LoadBalance, RateLimitSettings,
    RebindingSettings,
};
pub use dto::{
    BlockingUpdate, BlockingView, CertificateSource, CertificateUpload, ClientPatch,
    ClientServicesUpdate, ClientView, CountItem, DEVICE_TYPES, DayStat, DevicePatch,
    DeviceRiskCategoryView, DeviceRiskDayView, DeviceRiskDomainView, DeviceRiskQuery,
    DeviceRiskQueryView, DeviceRiskSpikeView, DeviceRiskView, DeviceView, DhcpLeaseView,
    DhcpSettingsInput, DhcpStaticLeaseInput, DhcpStaticLeaseView, DhcpView, EnabledService,
    EncryptionRunningView, EncryptionUpdate, EncryptionView, GuardianPatch, GuardianView,
    ListPatch, ListView, LoginRequest, NewClient, NewList, NewQuota, NewRewrite, NewRule,
    NewTimeRequest, NewWireguardPeer, PasswordChange, PauseRequest, PresetView, QueryEntry,
    QueryLogPage, QueryLogQuery, QueryLogSettings, QuotaPatch, QuotaView, RewritePatch,
    RewriteView, RulePatch, RuleView, SafetyUpdate, SafetyView, SelfSignedRequest, ServiceSchedule,
    ServiceView, ServicesUpdate, SessionResponse, SessionView, StatsQuery, StatsView, StatusView,
    TimeRequestQuery, TimeRequestView, UpdateView, UserView, WireguardPeerCreated,
    WireguardPeerPatch, WireguardPeerView, WireguardSettingsUpdate, WireguardView,
};
pub use encryption_validation::{
    DEFAULT_DOH_PATH, MAX_CERT_PEM_BYTES, MAX_SELF_SIGNED_NAMES, normalize_certificate_name,
    normalize_certificate_names, normalize_doh_path, normalize_encryption_update, normalize_listen,
};
pub use error::ApiError;
pub use server::{ApiConfig, router, serve};
pub use validation::{
    MAX_PAUSE_MINUTES, MAX_RETENTION_DAYS, MAX_SEARCH_CHARS, MIN_PAUSE_MINUTES, MIN_RETENTION_DAYS,
    normalize_search, validate_pause_minutes, validate_query_log_settings,
};
