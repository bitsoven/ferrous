//! PEM certificate loading for the DoT and DoH listeners.
//!
//! hickory builds the rustls `ServerConfig` (and sets ALPN) when given a
//! `ResolvesServerCert`, so all we own is reading the chain and key and pairing
//! them with the crypto provider hickory already uses.

use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ResolvesServerCert;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Loads a PEM certificate chain plus private key into a resolver shared by the
/// DoT and DoH listeners.
pub(crate) fn load_resolver(cert: &Path, key: &Path) -> Result<Arc<dyn ResolvesServerCert>> {
    let cert_pem = read_pem(cert)?;
    let key_pem = read_pem(key)?;
    let label_cert = cert.display().to_string();
    let label_key = key.display().to_string();
    resolver_from_pem_labeled(&cert_pem, &key_pem, &label_cert, &label_key)
        .map(|(resolver, _)| resolver)
}

/// Validates uploaded/saved PEM bytes and returns a resolver plus the SHA-256
/// fingerprint of the leaf certificate. Key material never appears in errors.
pub(crate) fn resolver_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Arc<dyn ResolvesServerCert>, String)> {
    resolver_from_pem_labeled(cert_pem, key_pem, "certificate", "private key")
}

/// SHA-256 hex digest of a DER-encoded certificate.
pub(crate) fn fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn resolver_from_pem_labeled(
    cert_pem: &[u8],
    key_pem: &[u8],
    cert_label: &str,
    key_label: &str,
) -> Result<(Arc<dyn ResolvesServerCert>, String)> {
    let chain = parse_chain(cert_pem, cert_label)?;
    let digest = fingerprint(chain[0].as_ref());
    let private_key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|err| Error::Tls(format!("{key_label}: {err}")))?;
    let certified = certified_key(chain, private_key)?;
    Ok((Arc::new(SingleCertAndKey::from(certified)), digest))
}

fn parse_chain(pem: &[u8], label: &str) -> Result<Vec<CertificateDer<'static>>> {
    let chain = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| Error::Tls(format!("{label}: {err}")))?;
    if chain.is_empty() {
        return Err(Error::Tls(format!("{label}: no CERTIFICATE blocks found")));
    }
    Ok(chain)
}

fn certified_key(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<CertifiedKey> {
    // The same provider hickory uses, so the key's signature scheme is
    // guaranteed to match the ServerConfig it builds. `from_der` also verifies
    // that the private key belongs to the leaf certificate.
    let provider = hickory_server::net::tls::default_provider();
    CertifiedKey::from_der(chain, key, &provider)
        .map_err(|err| Error::Tls(format!("certificate/key unusable: {err}")))
}

fn read_pem(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|err| Error::Tls(format!("{}: {err}", path.display())))
}

/// Loads PEM certificate(s) to trust as extra roots for encrypted upstreams.
pub(crate) fn load_trust_roots(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let pem = read_pem(path)?;
    let roots = CertificateDer::pem_slice_iter(&pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| Error::Tls(format!("{}: {err}", path.display())))?;
    if roots.is_empty() {
        return Err(Error::Tls(format!(
            "{}: no CERTIFICATE blocks found",
            path.display()
        )));
    }
    Ok(roots)
}
