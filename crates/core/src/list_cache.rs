//! On-disk snapshots of compiled subscription engines.
//!
//! Remote lists take minutes to download, parse and index on slow hardware.
//! After a successful load the compiled [`Engine`] is saved next to the state
//! database (`<state_db>.cache/<list_id>.bin`) so the next start restores the
//! rules immediately and only refreshes in the background once due.
//!
//! Snapshots are treated as untrusted input: the header records the list URL
//! and format so stale files are ignored, and the engine decoder validates
//! every length and index before returning an engine.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ferrous_blocklist::Engine;
use tracing::warn;

use crate::state::{ListRow, Store};

const MAGIC: &[u8] = b"FERROUS-LISTCACHE\x01";
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns the cached engine for `row`, or `None` when absent, stale or corrupt.
pub(crate) fn load(store: &Store, row: &ListRow) -> Option<Engine> {
    let path = cache_file(store, row.id)?;
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            warn!(url = %row.url, error = %err, "could not read list cache; reloading list");
            return None;
        }
    };
    match decode(&row.url, &row.format, &bytes) {
        Some(engine) => Some(engine),
        None => {
            warn!(url = %row.url, "ignoring invalid list cache snapshot; reloading list");
            None
        }
    }
}

/// Saves `engine` for `row`. Failures only log a warning: the cache is an
/// optimization and must never fail a list load.
#[cfg(test)]
pub(crate) fn save(store: &Store, row: &ListRow, engine: &Engine) {
    let Some(dir) = store.cache_dir() else {
        return;
    };
    save_dir(dir, row, engine);
}

/// Same as [`save`] with an explicit cache directory, so the caller can run
/// the CPU-heavy snapshot encoding and file write on a blocking thread.
pub(crate) fn save_dir(dir: &Path, row: &ListRow, engine: &Engine) {
    if let Err(err) = save_in(dir, row, engine) {
        warn!(url = %row.url, error = %err, "could not save list cache snapshot");
    }
}

/// Removes a list's cached snapshot, if any.
pub(crate) fn remove(store: &Store, id: i64) {
    let Some(path) = cache_file(store, id) else {
        return;
    };
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => warn!(list_id = id, error = %err, "could not remove list cache snapshot"),
    }
}

fn cache_file(store: &Store, id: i64) -> Option<PathBuf> {
    store.cache_dir().map(|dir| dir.join(format!("{id}.bin")))
}

fn save_in(dir: &Path, row: &ListRow, engine: &Engine) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    restrict_dir(dir)?;
    let encoded = encode(&row.url, &row.format, &engine.snapshot())?;
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let final_path = dir.join(format!("{}.bin", row.id));
    let temp_path = dir.join(format!("{}.bin.{}.{}.tmp", row.id, std::process::id(), seq));
    if let Err(err) = write_private_file(&temp_path, &encoded) {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temp_path, &final_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn restrict_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::write(path, bytes)
}

fn encode(url: &str, format: &str, snapshot: &[u8]) -> std::io::Result<Vec<u8>> {
    let len = |value: usize| {
        u32::try_from(value)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "value too large"))
    };
    let mut out = Vec::with_capacity(MAGIC.len() + 12 + url.len() + format.len() + snapshot.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&len(url.len())?.to_le_bytes());
    out.extend_from_slice(url.as_bytes());
    out.extend_from_slice(&len(format.len())?.to_le_bytes());
    out.extend_from_slice(format.as_bytes());
    out.extend_from_slice(&len(snapshot.len())?.to_le_bytes());
    out.extend_from_slice(snapshot);
    Ok(out)
}

/// Validates the header against the expected list identity, then decodes the
/// engine snapshot. Every slice is bounded by the bytes actually read.
fn decode(expected_url: &str, expected_format: &str, bytes: &[u8]) -> Option<Engine> {
    let mut cursor = Cursor::new(bytes);
    if cursor.take(MAGIC.len())? != MAGIC {
        return None;
    }
    let url_len = cursor.u32()? as usize;
    let url = cursor.take(url_len)?;
    if url != expected_url.as_bytes() {
        return None;
    }
    let format_len = cursor.u32()? as usize;
    let format = cursor.take(format_len)?;
    if format != expected_format.as_bytes() {
        return None;
    }
    let payload_len = cursor.u32()? as usize;
    let payload = cursor.take(payload_len)?;
    if !cursor.is_empty() {
        return None;
    }
    Engine::from_snapshot(payload).ok()
}

struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.bytes.len() < len {
            return None;
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use ferrous_blocklist::Format;

    use super::*;

    fn temp_db(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "ferrous-list-cache-{tag}-{}.db",
            std::process::id()
        ))
    }

    fn cleanup(db: &Path) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = fs::remove_file(format!("{}{suffix}", db.display()));
        }
        let cache = format!("{}.cache", db.display());
        let _ = fs::remove_dir_all(cache);
    }

    fn row(url: &str, format: &str) -> ListRow {
        ListRow {
            id: 7,
            url: url.to_string(),
            format: format.to_string(),
            interval_hours: 24,
            enabled: true,
            blocked_rules: 0,
            allowed_rules: 0,
            skipped: 0,
            bad_regex: 0,
            last_error: None,
            updated_unix: Some(1_700_000_000),
            category: "ads".into(),
            action: "block".into(),
        }
    }

    fn engine() -> Engine {
        let mut engine = Engine::new();
        engine.load(
            Format::AdblockPlus,
            "||ads.example^\n@@||safe.ads.example^\n||ad*.wild.example^\n",
        );
        engine
    }

    #[test]
    fn round_trips_and_checks_list_identity() {
        let db = temp_db("roundtrip");
        cleanup(&db);
        let store = Store::open(Some(&db)).expect("store");
        let list = row("https://lists.test/a.txt", "auto");
        save(&store, &list, &engine());

        let restored = load(&store, &list).expect("cached engine");
        assert!(restored.is_blocked("ads.example"));
        assert_eq!(
            restored.classify("x.safe.ads.example"),
            ferrous_blocklist::Verdict::Allowed
        );
        assert!(restored.is_blocked("ad1.wild.example"));

        assert!(load(&store, &row("https://lists.test/other.txt", "auto")).is_none());
        assert!(load(&store, &row("https://lists.test/a.txt", "hosts")).is_none());

        remove(&store, list.id);
        assert!(load(&store, &list).is_none());
        cleanup(&db);
    }

    #[test]
    fn rejects_corrupt_files_and_in_memory_store_skips_cache() {
        let db = temp_db("corrupt");
        cleanup(&db);
        let store = Store::open(Some(&db)).expect("store");
        let list = row("https://lists.test/a.txt", "auto");
        save(&store, &list, &engine());
        let path = cache_file(&store, list.id).expect("path");

        let mut bytes = fs::read(&path).expect("read");
        bytes.truncate(bytes.len() / 2);
        fs::write(&path, &bytes).expect("write");
        assert!(load(&store, &list).is_none());

        let mut bytes = encode("https://lists.test/a.txt", "auto", b"junk").expect("encoded");
        bytes[0] ^= 0xff;
        fs::write(&path, &bytes).expect("write");
        assert!(load(&store, &list).is_none());

        let memory = Store::open(None).expect("memory store");
        save(&memory, &list, &engine());
        assert!(load(&memory, &list).is_none());
        cleanup(&db);
    }
}
