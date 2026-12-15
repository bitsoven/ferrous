//! Fetching and compiling a single blocklist subscription.

use std::time::Duration;

use ferrous_blocklist::{Engine, Format, detect, parse};
use tracing::info;

use crate::error::{Error, Result};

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
        .user_agent(concat!("ferrous/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| Error::ListFetch(err.to_string()))
}

/// True for subscriptions fetched over HTTP(S), as opposed to local files.
pub(crate) fn is_remote(location: &str) -> bool {
    location.starts_with("http://") || location.starts_with("https://")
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
    let path = location.strip_prefix("file://").unwrap_or(location);
    let text = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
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

async fn fetch_text(client: &reqwest::Client, location: &str) -> Result<String> {
    if is_remote(location) {
        let response = client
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
        response
            .text()
            .await
            .map_err(|err| Error::ListFetch(format!("{location}: {err}")))
    } else {
        let path = location.strip_prefix("file://").unwrap_or(location);
        Ok(std::fs::read_to_string(path)?)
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
}
