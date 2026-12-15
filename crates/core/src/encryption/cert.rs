//! Certificate validation, managed file storage (0700/0600 on unix) and
//! self-signed generation with rcgen.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{Datelike, Duration as ChronoDuration, Utc};
use ferrous_api::{MAX_CERT_PEM_BYTES, normalize_certificate_names};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::state::Store;
use crate::tls;

const SELF_SIGNED_VALIDITY_DAYS: i64 = 825;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Validates an uploaded PEM pair (size, parse, key match) and returns the
/// leaf certificate SHA-256 fingerprint.
pub(crate) fn validate_upload(cert_pem: &str, key_pem: &str) -> Result<String> {
    if cert_pem.len() > MAX_CERT_PEM_BYTES {
        return Err(Error::Config(format!(
            "certPem exceeds the {MAX_CERT_PEM_BYTES} byte limit"
        )));
    }
    if key_pem.len() > MAX_CERT_PEM_BYTES {
        return Err(Error::Config(format!(
            "keyPem exceeds the {MAX_CERT_PEM_BYTES} byte limit"
        )));
    }
    let (_, fingerprint) = tls::resolver_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())?;
    Ok(fingerprint)
}

/// Fingerprint of a certificate file, when it parses.
pub(crate) fn fingerprint_path(path: &Path) -> Option<String> {
    let pem = fs::read(path).ok()?;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let der: CertificateDer<'static> = CertificateDer::pem_slice_iter(pem.as_slice())
        .next()?
        .ok()?;
    Some(tls::fingerprint(der.as_ref()))
}

/// Writes a validated certificate pair into the managed `<state_db>/tls/`
/// directory, returning a guard that can restore the previous files.
pub(crate) fn save_managed(store: &Store, cert_pem: &[u8], key_pem: &[u8]) -> Result<SavedCert> {
    let dir = store.tls_dir()?;
    ensure_private_dir(&dir)?;
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let backup = (read_optional(&cert_path)?, read_optional(&key_path)?);
    write_atomic(&cert_path, cert_pem)?;
    if let Err(err) = write_atomic(&key_path, key_pem) {
        restore_file(&cert_path, backup.0.as_deref());
        return Err(err);
    }
    Ok(SavedCert {
        cert_path,
        key_path,
        backup,
    })
}

/// Guard restoring the previous managed certificate files on rollback.
pub(crate) struct SavedCert {
    cert_path: PathBuf,
    key_path: PathBuf,
    backup: (Option<Vec<u8>>, Option<Vec<u8>>),
}

impl SavedCert {
    pub(crate) fn cert_path(&self) -> String {
        self.cert_path.display().to_string()
    }

    pub(crate) fn key_path(&self) -> String {
        self.key_path.display().to_string()
    }

    pub(crate) fn rollback(self) {
        restore_file(&self.cert_path, self.backup.0.as_deref());
        restore_file(&self.key_path, self.backup.1.as_deref());
    }
}

pub(crate) struct GeneratedCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint: String,
}

/// Generates an ECDSA P-256 self-signed certificate with serverAuth EKU.
pub(crate) fn generate_self_signed(names: &[String]) -> Result<GeneratedCert> {
    let names = normalize_certificate_names(names).map_err(Error::Config)?;
    let mut params = CertificateParams::new(names.clone())
        .map_err(|err| Error::Tls(format!("generate certificate: {err}")))?;
    // Exactly 825 days from today: macOS rejects longer-lived TLS server certs.
    let today = Utc::now().date_naive();
    let start = today;
    let end = today + ChronoDuration::days(SELF_SIGNED_VALIDITY_DAYS);
    params.not_before = rcgen::date_time_ymd(start.year(), start.month() as u8, start.day() as u8);
    params.not_after = rcgen::date_time_ymd(end.year(), end.month() as u8, end.day() as u8);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let common_name: String = names
        .first()
        .map(|name| name.chars().take(64).collect())
        .unwrap_or_else(|| "Ferrous DNS".into());
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|err| Error::Tls(format!("generate key: {err}")))?;
    let cert = params
        .self_signed(&key)
        .map_err(|err| Error::Tls(format!("generate certificate: {err}")))?;
    let fingerprint = Sha256::digest(cert.der())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(GeneratedCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        fingerprint,
    })
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    set_mode(dir, 0o700)?;
    Ok(())
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Error::Io(err)),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::State(format!("{} has no parent directory", path.display())))?;
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = dir.join(format!(
        ".{}.tmp-{}-{counter}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("cert"),
        std::process::id()
    ));
    let result = write_temp_and_rename(&temp, path, bytes);
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn write_temp_and_rename(temp: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    set_mode(temp, 0o600)?;
    fs::rename(temp, path)?;
    Ok(())
}

fn restore_file(path: &Path, previous: Option<&[u8]>) {
    let result = match previous {
        Some(bytes) => write_atomic(path, bytes),
        None => match fs::remove_file(path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(Error::Io(err)),
            _ => Ok(()),
        },
    };
    if let Err(err) = result {
        tracing::warn!(path = %path.display(), error = %err, "could not restore certificate file");
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}
