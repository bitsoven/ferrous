//! Fetching and compiling a single blocklist subscription.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use ferrous_blocklist::{Engine, Format, detect, parse};
use tracing::info;

use crate::error::{Error, Result};

/// Hard cap on a downloaded or local list file, enforced before parsing.
pub(crate) const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;

/// Outcome of compiling one list, as recorded in the store and shown by the API.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct LoadOutcome {
    pub blocked: usize,
    pub allowed: usize,
    pub skipped: usize,
    pub bad_regex: usize,
    pub error: Option<String>,
}

/// HTTP client shared by every subscription download.
pub(crate) fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        // List fetches never follow redirects: a redirect could bounce to a
        // private/internal target or a non-HTTP scheme.
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("ferrous/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| Error::ListFetch(err.to_string()))
}

/// True for subscriptions fetched over HTTP(S), as opposed to local files.
pub(crate) fn is_remote(location: &str) -> bool {
    location.starts_with("http://") || location.starts_with("https://")
}

/// Validates a list location: HTTP(S) URLs are parsed and rejected when their
/// host is a literal private/loopback/link-local/multicast address. Local
/// paths are only accepted when `allow_local` is true (config/backup restore).
pub(crate) fn validate_list_location(
    location: &str,
    allow_local: bool,
) -> std::result::Result<(), String> {
    let location = location.trim();
    if location.is_empty() {
        return Err("list url must not be empty".into());
    }
    if is_remote(location) {
        return validate_remote_url(location);
    }
    if location.contains("://") {
        return Err(format!(
            "unsupported list url scheme in `{location}`: use http:// or https://"
        ));
    }
    if !allow_local {
        return Err("list url must be an http:// or https:// URL".into());
    }
    if location.chars().any(|ch| ch == '\0') {
        return Err("list path contains a NUL character".into());
    }
    Ok(())
}

fn validate_remote_url(location: &str) -> std::result::Result<(), String> {
    let parsed = reqwest::Url::parse(location)
        .map_err(|err| format!("invalid list url `{location}`: {err}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "unsupported list url scheme `{}`: use http:// or https://",
            parsed.scheme()
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("list url `{location}` has no host"))?;
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>()
        && is_disallowed_host(ip)
    {
        return Err(format!(
            "list url host `{host}` must not be a private, loopback, link-local or multicast address"
        ));
    }
    Ok(())
}

fn is_disallowed_host(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_v4(v4);
            }
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
        }
    }
}

fn is_disallowed_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
}

/// Downloads and compiles one list. A list that fails yields its error string
/// so the caller can record it and keep the previous matcher.
///
/// Parsing is CPU-bound (a large filter can take seconds to build its trie on
/// slow hardware), so it runs on the blocking pool instead of stalling the
/// async runtime that serves DNS.
pub(crate) async fn load(
    client: &reqwest::Client,
    url: &str,
    format: &str,
) -> std::result::Result<(Engine, LoadOutcome), String> {
    Format::parse_name(format).map_err(|err| err.to_string())?;
    let text = fetch_text(client, url)
        .await
        .map_err(|err| err.to_string())?;
    let owned_url = url.to_string();
    let owned_format = format.to_string();
    tokio::task::spawn_blocking(move || parse_text(&owned_format, &text, &owned_url))
        .await
        .map_err(|err| format!("list parse task failed: {err}"))?
}

/// Reads and compiles a local list file synchronously.
pub(crate) fn load_local(
    location: &str,
    format: &str,
) -> std::result::Result<(Engine, LoadOutcome), String> {
    let text = read_local_bounded(location)?;
    parse_text(format, &text, location)
}

fn parse_text(
    format: &str,
    text: &str,
    url: &str,
) -> std::result::Result<(Engine, LoadOutcome), String> {
    let requested = Format::parse_name(format).map_err(|err| err.to_string())?;
    let resolved = if requested == Format::Auto {
        detect(text)
    } else {
        requested
    };
    let parsed = parse(resolved, text);

    let mut engine = Engine::new();
    let report = engine.add_parsed(parsed);
    let outcome = LoadOutcome {
        blocked: report.blocked,
        allowed: report.allowed,
        skipped: report.skipped,
        bad_regex: report.bad_regex,
        error: None,
    };
    info!(
        url,
        format = ?resolved,
        blocked = outcome.blocked,
        allowed = outcome.allowed,
        skipped = outcome.skipped,
        "list parsed"
    );
    Ok((engine, outcome))
}

/// Builds the global allowlist engine from config patterns. Invalid patterns
/// are logged and skipped rather than failing startup.
pub(crate) fn build_allowlist(patterns: &[String]) -> Engine {
    let mut engine = Engine::new();
    for pattern in patterns {
        if !engine.add_allow_pattern(pattern) {
            tracing::warn!(pattern = %pattern, "ignoring invalid allowlist pattern");
        }
    }
    engine
}

fn read_local_bounded(location: &str) -> std::result::Result<String, String> {
    let path = location.strip_prefix("file://").unwrap_or(location);
    let metadata = std::fs::metadata(path).map_err(|err| err.to_string())?;
    if !metadata.is_file() {
        return Err("list path is not a regular file".into());
    }
    if metadata.len() > MAX_LIST_BYTES as u64 {
        return Err(format!("list exceeds {MAX_LIST_BYTES} bytes"));
    }
    let file = std::fs::File::open(path).map_err(|err| err.to_string())?;
    let mut bytes = Vec::new();
    file.take(MAX_LIST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| err.to_string())?;
    if bytes.len() > MAX_LIST_BYTES {
        return Err(format!("list exceeds {MAX_LIST_BYTES} bytes"));
    }
    String::from_utf8(bytes).map_err(|_| "list is not valid UTF-8".to_string())
}

async fn fetch_text(client: &reqwest::Client, location: &str) -> Result<String> {
    if is_remote(location) {
        let mut response = client
            .get(location)
            .send()
            .await
            .map_err(|err| Error::ListFetch(format!("{location}: {err}")))?;
        if !response.status().is_success() {
            return Err(Error::ListFetch(format!(
                "{location}: HTTP {}",
                response.status()
            )));
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_LIST_BYTES as u64)
        {
            return Err(Error::ListFetch(format!(
                "{location}: list exceeds {MAX_LIST_BYTES} bytes"
            )));
        }
        let mut bytes = Vec::new();
        loop {
            let chunk = response
                .chunk()
                .await
                .map_err(|err| Error::ListFetch(format!("{location}: {err}")))?;
            let Some(chunk) = chunk else {
                break;
            };
            if bytes.len().saturating_add(chunk.len()) > MAX_LIST_BYTES {
                return Err(Error::ListFetch(format!(
                    "{location}: list exceeds {MAX_LIST_BYTES} bytes"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        String::from_utf8(bytes)
            .map_err(|_| Error::ListFetch(format!("{location}: list is not valid UTF-8")))
    } else {
        read_local_bounded(location).map_err(|err| Error::ListFetch(format!("{location}: {err}")))
    }
}

/// Parses a Pi-hole `adlists.list` into URLs. Re-exported for config seeding.
pub(crate) fn parse_adlists(text: &str) -> Vec<String> {
    ferrous_blocklist::parse_adlists_file(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn loads_a_local_file() {
        let path = std::env::temp_dir().join(format!(
            "ferrous-source-{}-{}.txt",
            std::process::id(),
            "local"
        ));
        std::fs::write(&path, "# c\n0.0.0.0 ads.example.com\n").expect("write");
        let client = http_client().expect("client");

        let (engine, outcome) = load(&client, &path.to_string_lossy(), "auto")
            .await
            .expect("load");
        assert_eq!(outcome.blocked, 1);
        assert_eq!(outcome.error, None);
        assert!(engine.is_blocked("x.ads.example.com"));
    }

    #[tokio::test]
    async fn missing_file_is_an_error_string() {
        let client = http_client().expect("client");
        let err = load(&client, "/nonexistent/ferrous/list.txt", "auto")
            .await
            .expect_err("missing");
        assert!(!err.is_empty());
    }

    #[test]
    fn allowlist_engine_allows() {
        let engine = build_allowlist(&["trusted.example".to_string(), "nonsense pattern".into()]);
        assert_eq!(
            engine.classify("a.trusted.example"),
            ferrous_blocklist::Verdict::Allowed
        );
        assert_eq!(
            engine.classify("other.example"),
            ferrous_blocklist::Verdict::Unlisted
        );
    }

    #[test]
    fn list_location_validation_accepts_http_and_rejects_private_or_local() {
        for valid in [
            "http://lists.example/block.txt",
            "https://lists.example:8443/list.txt?token=abc",
            "https://203.0.113.10/list.txt",
        ] {
            assert!(validate_list_location(valid, false).is_ok(), "{valid}");
        }
        for invalid in [
            "http://127.0.0.1/list.txt",
            "http://10.0.0.5/list.txt",
            "http://172.16.0.1/list.txt",
            "http://192.168.1.1/list.txt",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/list.txt",
            "http://[fd00::1]/list.txt",
            "http://224.0.0.1/list.txt",
            "http://0.0.0.0/list.txt",
            "ftp://lists.example/list.txt",
            "file:///tmp/list.txt",
            "/tmp/local-list.txt",
            "relative-list.txt",
            "http://",
        ] {
            assert!(
                validate_list_location(invalid, false).is_err(),
                "{invalid} should be rejected for API-added lists"
            );
        }
        assert!(validate_list_location("/tmp/local-list.txt", true).is_ok());
        assert!(validate_list_location("http://192.168.1.1/list.txt", true).is_err());
    }

    #[tokio::test]
    async fn rejects_oversized_local_file_before_reading() {
        let path = std::env::temp_dir().join(format!(
            "ferrous-source-big-{}-{}.txt",
            std::process::id(),
            "oversize"
        ));
        let file = std::fs::File::create(&path).expect("create");
        file.set_len(MAX_LIST_BYTES as u64 + 1).expect("sparse");
        drop(file);
        let client = http_client().expect("client");
        let err = load(&client, &path.to_string_lossy(), "auto")
            .await
            .expect_err("oversized local list");
        assert!(err.contains("exceeds"), "{err}");
        let _ = std::fs::remove_file(&path);
    }

    async fn spawn_http_response(
        response: &'static [u8],
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 512];
            while !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = stream.write_all(response).await;
            let _ = stream.shutdown().await;
        });
        (addr, task)
    }

    #[tokio::test]
    async fn rejects_oversized_http_response() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\n",
                )
                .await;
            let chunk = vec![b'a'; 64 * 1024];
            while stream.write_all(&chunk).await.is_ok() {}
        });
        let client = http_client().expect("client");
        let err = load(&client, &format!("http://{addr}/big.txt"), "auto")
            .await
            .expect_err("oversized HTTP list");
        assert!(err.contains("exceeds"), "{err}");
        task.abort();
    }

    #[tokio::test]
    async fn rejects_http_redirects() {
        let (addr, task) = spawn_http_response(
            b"HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1/other.txt\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        )
        .await;
        let client = http_client().expect("client");
        let err = load(&client, &format!("http://{addr}/list.txt"), "auto")
            .await
            .expect_err("redirect must not be followed");
        assert!(err.contains("HTTP 302"), "{err}");
        task.abort();
    }

    #[tokio::test]
    async fn loads_small_http_list() {
        let (addr, task) = spawn_http_response(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 24\r\nconnection: close\r\n\r\n0.0.0.0 ads.example.com\n",
        )
        .await;
        let client = http_client().expect("client");
        let (engine, outcome) = load(&client, &format!("http://{addr}/list.txt"), "auto")
            .await
            .expect("valid http list");
        assert_eq!(outcome.blocked, 1);
        assert!(engine.is_blocked("ads.example.com"));
        task.abort();
    }
}
