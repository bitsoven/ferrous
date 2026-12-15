//! Test-double `/api/encryption` behavior. Listener/path/name validation is
//! the shared implementation from `ferrous-api`; PEM checks are structural
//! only (real rustls parsing and key matching are covered in core tests).

use crate::{
    ApiError, CertificateSource, CertificateUpload, EncryptionRunningView, EncryptionUpdate,
    EncryptionView, MAX_CERT_PEM_BYTES, SelfSignedRequest, normalize_certificate_names,
    normalize_encryption_update,
};

use super::FakeBackend;

pub(super) fn seed() -> EncryptionView {
    EncryptionView {
        tls_listen: None,
        doh_listen: None,
        doh_path: "/dns-query".into(),
        certificate_configured: false,
        certificate_source: CertificateSource::None,
        certificate_fingerprint: None,
        running: EncryptionRunningView::default(),
    }
}

fn running(view: &EncryptionView) -> EncryptionRunningView {
    EncryptionRunningView {
        dot: view.certificate_configured && view.tls_listen.is_some(),
        doh: view.certificate_configured && view.doh_listen.is_some(),
    }
}

pub(super) fn get(backend: &FakeBackend) -> Result<EncryptionView, ApiError> {
    let mut view = backend.lock().encryption.clone();
    view.running = running(&view);
    Ok(view)
}

pub(super) fn update(
    backend: &FakeBackend,
    update: EncryptionUpdate,
) -> Result<EncryptionView, ApiError> {
    let (tls, doh, path) = normalize_encryption_update(
        update.tls_listen.as_deref(),
        update.doh_listen.as_deref(),
        &update.doh_path,
    )
    .map_err(ApiError::Invalid)?;
    let mut state = backend.lock();
    let wants_tls = tls.is_some() || doh.is_some();
    if wants_tls && !state.encryption.certificate_configured {
        return Err(ApiError::Invalid(
            "enabling a TLS listener requires a certificate".into(),
        ));
    }
    if let Some(error) = state.encryption_apply_error.clone() {
        return Err(error);
    }
    state.encryption.tls_listen = tls;
    state.encryption.doh_listen = doh;
    state.encryption.doh_path = path;
    state.encryption.running = running(&state.encryption);
    Ok(state.encryption.clone())
}

pub(super) fn upload(
    backend: &FakeBackend,
    upload: CertificateUpload,
) -> Result<EncryptionView, ApiError> {
    validate_upload(&upload)?;
    let mut state = backend.lock();
    state.encryption.certificate_configured = true;
    state.encryption.certificate_source = CertificateSource::Uploaded;
    state.encryption.certificate_fingerprint = Some("00".repeat(32));
    state.encryption.running = running(&state.encryption);
    Ok(state.encryption.clone())
}

pub(super) fn self_signed(
    backend: &FakeBackend,
    request: SelfSignedRequest,
) -> Result<EncryptionView, ApiError> {
    normalize_certificate_names(&request.names).map_err(ApiError::Invalid)?;
    let mut state = backend.lock();
    state.encryption.certificate_configured = true;
    state.encryption.certificate_source = CertificateSource::SelfSigned;
    state.encryption.certificate_fingerprint = Some("11".repeat(32));
    state.encryption.running = running(&state.encryption);
    Ok(state.encryption.clone())
}

fn validate_upload(upload: &CertificateUpload) -> Result<(), ApiError> {
    if upload.cert_pem.len() > MAX_CERT_PEM_BYTES {
        return Err(ApiError::Invalid(format!(
            "certPem exceeds the {} byte limit",
            MAX_CERT_PEM_BYTES
        )));
    }
    if upload.key_pem.len() > MAX_CERT_PEM_BYTES {
        return Err(ApiError::Invalid(format!(
            "keyPem exceeds the {} byte limit",
            MAX_CERT_PEM_BYTES
        )));
    }
    if !upload.cert_pem.contains("-----BEGIN CERTIFICATE-----")
        || !upload.cert_pem.contains("-----END CERTIFICATE-----")
    {
        return Err(ApiError::Invalid(
            "certPem: no CERTIFICATE blocks found".into(),
        ));
    }
    if !upload.key_pem.contains("PRIVATE KEY-----") {
        return Err(ApiError::Invalid("keyPem: invalid PEM".into()));
    }
    if upload.key_pem.contains("MISMATCH") {
        return Err(ApiError::Invalid(
            "certificate/key unusable: key mismatch".into(),
        ));
    }
    Ok(())
}
