use serde::{Deserialize, Serialize};

/// Where the active TLS certificate came from. `file` is the legacy config
/// path; `uploaded` and `self-signed` are managed copies under `<state_db>/tls`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificateSource {
    #[default]
    None,
    File,
    Uploaded,
    SelfSigned,
}

/// Live DoT/DoH listener state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptionRunningView {
    pub dot: bool,
    pub doh: bool,
}

/// `GET /api/encryption`: persisted listener settings, certificate metadata
/// (never PEM or private key material) and which listeners are actually bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptionView {
    pub tls_listen: Option<String>,
    pub doh_listen: Option<String>,
    pub doh_path: String,
    pub certificate_configured: bool,
    pub certificate_source: CertificateSource,
    /// SHA-256 hex digest of the leaf DER certificate, when known.
    pub certificate_fingerprint: Option<String>,
    pub running: EncryptionRunningView,
}

/// `PUT /api/encryption`: full replacement of the listener settings. `null`
/// (or an omitted field) disables that listener; the certificate is unchanged.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EncryptionUpdate {
    #[serde(deserialize_with = "nullable_string")]
    pub tls_listen: Option<String>,
    #[serde(deserialize_with = "nullable_string")]
    pub doh_listen: Option<String>,
    pub doh_path: String,
}

/// Distinguishes a present `null` (disable) from an omitted field (rejected).
fn nullable_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
}

/// `POST /api/encryption/certificate`: PEM certificate chain plus matching key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertificateUpload {
    pub cert_pem: String,
    pub key_pem: String,
}

/// `POST /api/encryption/certificate/self-signed`: SAN hostnames/IP addresses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelfSignedRequest {
    pub names: Vec<String>,
}
