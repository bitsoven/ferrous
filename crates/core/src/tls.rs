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

use crate::error::{Error, Result};

/// Loads a PEM certificate chain plus private key into a resolver shared by the
/// DoT and DoH listeners.
pub(crate) fn load_resolver(cert: &Path, key: &Path) -> Result<Arc<dyn ResolvesServerCert>> {
    let chain = CertificateDer::pem_file_iter(cert)
        .map_err(|err| Error::Tls(format!("{}: {err}", cert.display())))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| Error::Tls(format!("{}: {err}", cert.display())))?;
    if chain.is_empty() {
        return Err(Error::Tls(format!(
            "{}: no CERTIFICATE blocks found",
            cert.display()
        )));
    }

    let private_key = PrivateKeyDer::from_pem_file(key)
        .map_err(|err| Error::Tls(format!("{}: {err}", key.display())))?;

    // The same provider hickory uses, so the key's signature scheme is
    // guaranteed to match the ServerConfig it builds.
    let provider = hickory_server::net::tls::default_provider();
    let certified = CertifiedKey::from_der(chain, private_key, &provider)
        .map_err(|err| Error::Tls(format!("certificate/key unusable: {err}")))?;

    Ok(Arc::new(SingleCertAndKey::from(certified)))
}

/// Loads PEM certificate(s) to trust as extra roots for encrypted upstreams.
pub(crate) fn load_trust_roots(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let roots = CertificateDer::pem_file_iter(path)
        .map_err(|err| Error::Tls(format!("{}: {err}", path.display())))?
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
