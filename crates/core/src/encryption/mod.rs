//! Admin-managed DNS encryption: persisted DoT/DoH listener settings,
//! certificate validation/storage and live listener reloads.

use ferrous_api::{
    CertificateSource, EncryptionRunningView, EncryptionView, normalize_encryption_update,
};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::error::{Error, Result};
use crate::state::Store;

mod cert;
mod manager;
#[cfg(test)]
mod tests;

pub(crate) use cert::{generate_self_signed, save_managed, validate_upload};
pub(crate) use manager::EncryptionManager;

/// Persisted encryption settings. JSON lives in the single-row
/// `encryption_settings` table; paths point at config files (`file`) or the
/// managed `<state_db>/tls/` directory (`uploaded` / `self-signed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EncryptionSettings {
    pub tls_listen: Option<String>,
    pub doh_listen: Option<String>,
    pub doh_path: String,
    #[serde(default)]
    pub cert_path: Option<String>,
    #[serde(default)]
    pub key_path: Option<String>,
    #[serde(default)]
    pub source: CertificateSource,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

impl EncryptionSettings {
    fn seeded(config: &Config) -> Self {
        let has_pair = config.tls_cert.is_some() && config.tls_key.is_some();
        let source = if has_pair {
            CertificateSource::File
        } else {
            CertificateSource::None
        };
        let fingerprint = config.tls_cert.as_deref().and_then(cert::fingerprint_path);
        Self {
            tls_listen: config.tls_listen.map(|addr| addr.to_string()),
            doh_listen: config.doh_listen.map(|addr| addr.to_string()),
            doh_path: config.doh_path.clone(),
            cert_path: config.tls_cert.as_ref().map(|p| p.display().to_string()),
            key_path: config.tls_key.as_ref().map(|p| p.display().to_string()),
            source,
            fingerprint,
        }
    }

    /// Returns a copy with validated listener fields replaced; certificate
    /// metadata is preserved.
    pub(crate) fn with_listeners(
        &self,
        tls_listen: Option<&str>,
        doh_listen: Option<&str>,
        doh_path: &str,
    ) -> Result<Self> {
        let (tls, doh, path) =
            normalize_encryption_update(tls_listen, doh_listen, doh_path).map_err(Error::Config)?;
        Ok(Self {
            tls_listen: tls,
            doh_listen: doh,
            doh_path: path,
            ..self.clone()
        })
    }

    /// Re-validates settings loaded from the state database.
    fn normalized(mut self) -> Result<Self> {
        let (tls, doh, path) = normalize_encryption_update(
            self.tls_listen.as_deref(),
            self.doh_listen.as_deref(),
            &self.doh_path,
        )
        .map_err(|err| Error::State(format!("stored encryption settings invalid: {err}")))?;
        self.tls_listen = tls;
        self.doh_listen = doh;
        self.doh_path = path;
        Ok(self)
    }

    pub(crate) fn listeners_enabled(&self) -> bool {
        self.tls_listen.is_some() || self.doh_listen.is_some()
    }

    pub(crate) fn certificate_configured(&self) -> bool {
        self.source != CertificateSource::None
            && self.cert_path.as_deref().is_some_and(path_is_file)
            && self.key_path.as_deref().is_some_and(path_is_file)
    }

    pub(crate) fn to_db_json(&self) -> Result<String> {
        serde_json::to_string(self)
            .map_err(|err| Error::State(format!("encode encryption settings: {err}")))
    }

    fn from_db_json(text: &str) -> Result<Self> {
        let settings: Self = serde_json::from_str(text)
            .map_err(|err| Error::State(format!("stored encryption settings invalid: {err}")))?;
        settings.normalized()
    }

    pub(crate) fn view(&self, running: EncryptionRunningView) -> EncryptionView {
        EncryptionView {
            tls_listen: self.tls_listen.clone(),
            doh_listen: self.doh_listen.clone(),
            doh_path: self.doh_path.clone(),
            certificate_configured: self.certificate_configured(),
            certificate_source: self.source,
            certificate_fingerprint: self.fingerprint.clone(),
            running,
        }
    }
}

fn path_is_file(path: &str) -> bool {
    std::path::Path::new(path).is_file()
}

/// Loads saved settings, or seeds and persists them from config on first start.
pub(crate) fn load_or_seed(store: &Store, config: &Config) -> Result<EncryptionSettings> {
    if let Some(text) = store.encryption_settings()? {
        return EncryptionSettings::from_db_json(&text);
    }
    let settings = EncryptionSettings::seeded(config);
    settings.save(store)?;
    Ok(settings)
}

pub(crate) fn load(store: &Store) -> Result<Option<EncryptionSettings>> {
    store
        .encryption_settings()?
        .map(|text| EncryptionSettings::from_db_json(&text))
        .transpose()
}

impl EncryptionSettings {
    pub(crate) fn save(&self, store: &Store) -> Result<()> {
        store.set_encryption_settings(&self.to_db_json()?)
    }
}
