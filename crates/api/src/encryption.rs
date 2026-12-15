//! DNS encryption admin endpoints: listener settings and certificate material.
//! Responses carry certificate metadata only, never PEM or private keys.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
};

use crate::{
    ApiError,
    dto::{CertificateUpload, EncryptionUpdate, EncryptionView, SelfSignedRequest},
    handlers::invalid,
    server::AppState,
};

pub(crate) async fn get_encryption(
    State(state): State<AppState>,
) -> Result<Json<EncryptionView>, ApiError> {
    Ok(Json(state.backend.encryption().await?))
}

pub(crate) async fn put_encryption(
    State(state): State<AppState>,
    payload: Result<Json<EncryptionUpdate>, JsonRejection>,
) -> Result<Json<EncryptionView>, ApiError> {
    let Json(update) = payload.map_err(invalid)?;
    Ok(Json(state.backend.update_encryption(update).await?))
}

pub(crate) async fn upload_certificate(
    State(state): State<AppState>,
    payload: Result<Json<CertificateUpload>, JsonRejection>,
) -> Result<Json<EncryptionView>, ApiError> {
    let Json(upload) = payload.map_err(invalid)?;
    Ok(Json(state.backend.upload_certificate(upload).await?))
}

pub(crate) async fn generate_self_signed(
    State(state): State<AppState>,
    payload: Result<Json<SelfSignedRequest>, JsonRejection>,
) -> Result<Json<EncryptionView>, ApiError> {
    let Json(request) = payload.map_err(invalid)?;
    Ok(Json(state.backend.generate_self_signed(request).await?))
}
