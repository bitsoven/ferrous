//! `/api/encryption` backend methods: validate listener settings, manage the
//! certificate pair and apply changes to the live DoT/DoH listeners.

use ferrous_api::{
    ApiError, CertificateSource, CertificateUpload, EncryptionUpdate, EncryptionView,
    SelfSignedRequest,
};

use super::{ApiBackend, api};
use crate::encryption::{self, EncryptionSettings};
use crate::error::Error;

impl ApiBackend {
    pub(super) async fn encryption_api(&self) -> Result<EncryptionView, ApiError> {
        let settings = self.require_encryption_settings()?;
        Ok(settings.view(self.encryption.running().await))
    }

    pub(super) async fn update_encryption_api(
        &self,
        update: EncryptionUpdate,
    ) -> Result<EncryptionView, ApiError> {
        let current = self.require_encryption_settings()?;
        let next = current
            .with_listeners(
                update.tls_listen.as_deref(),
                update.doh_listen.as_deref(),
                &update.doh_path,
            )
            .map_err(apply_error)?;
        if next.listeners_enabled() && !next.certificate_configured() {
            return Err(ApiError::Invalid(
                "enabling a TLS listener requires a certificate".into(),
            ));
        }
        self.encryption.apply(&next).await.map_err(apply_error)?;
        if let Err(err) = next.save(&self.store) {
            let _ = self.encryption.apply(&current).await;
            return Err(api(err));
        }
        Ok(next.view(self.encryption.running().await))
    }

    pub(super) async fn upload_certificate_api(
        &self,
        upload: CertificateUpload,
    ) -> Result<EncryptionView, ApiError> {
        let fingerprint =
            encryption::validate_upload(&upload.cert_pem, &upload.key_pem).map_err(apply_error)?;
        self.apply_certificate(
            upload.cert_pem.as_bytes(),
            upload.key_pem.as_bytes(),
            CertificateSource::Uploaded,
            fingerprint,
        )
        .await
    }

    pub(super) async fn generate_self_signed_api(
        &self,
        request: SelfSignedRequest,
    ) -> Result<EncryptionView, ApiError> {
        let generated = encryption::generate_self_signed(&request.names).map_err(apply_error)?;
        self.apply_certificate(
            generated.cert_pem.as_bytes(),
            generated.key_pem.as_bytes(),
            CertificateSource::SelfSigned,
            generated.fingerprint,
        )
        .await
    }

    fn require_encryption_settings(&self) -> Result<EncryptionSettings, ApiError> {
        encryption::load(&self.store)
            .map_err(api)?
            .ok_or_else(|| ApiError::Unavailable("encryption settings are not seeded".into()))
    }

    async fn apply_certificate(
        &self,
        cert_pem: &[u8],
        key_pem: &[u8],
        source: CertificateSource,
        fingerprint: String,
    ) -> Result<EncryptionView, ApiError> {
        let current = self.require_encryption_settings()?;
        let saved = encryption::save_managed(&self.store, cert_pem, key_pem).map_err(api)?;
        let mut next = current.clone();
        next.cert_path = Some(saved.cert_path());
        next.key_path = Some(saved.key_path());
        next.source = source;
        next.fingerprint = Some(fingerprint);
        if let Err(err) = self.encryption.apply(&next).await {
            saved.rollback();
            return Err(apply_error(err));
        }
        if let Err(err) = next.save(&self.store) {
            saved.rollback();
            let _ = self.encryption.apply(&current).await;
            return Err(api(err));
        }
        Ok(next.view(self.encryption.running().await))
    }
}

/// Validation and listener start/bind failures are client-visible 400s; all
/// other errors keep the standard backend mapping.
fn apply_error(err: Error) -> ApiError {
    match err {
        Error::Config(message) | Error::Tls(message) => ApiError::Invalid(message),
        Error::Bind { .. } | Error::Server(_) => ApiError::Invalid(err.to_string()),
        other => api(other),
    }
}
