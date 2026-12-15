//! GitHub release check backing the admin UI's update indicator.

use std::time::Duration;

use ferrous_api::{ApiError, UpdateView};
use serde::Deserialize;

use super::ApiBackend;

const RELEASE_API: &str = "https://api.github.com/repos/bitsoven/ferrous/releases/latest";
const RELEASE_TAG_URL: &str = "https://github.com/bitsoven/ferrous/releases/tag/";
const RELEASE_CHECK_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Deserialize)]
struct LatestRelease {
    tag_name: String,
    html_url: Option<String>,
}

/// Numeric `(major, minor, patch)` plus whether the version is a final release.
type VersionKey = (u64, u64, u64, bool);

impl ApiBackend {
    pub(super) async fn check_update_api(&self) -> Result<UpdateView, ApiError> {
        check_release(&self.http, RELEASE_API, env!("CARGO_PKG_VERSION")).await
    }
}

async fn check_release(
    client: &reqwest::Client,
    url: &str,
    current: &str,
) -> Result<UpdateView, ApiError> {
    let response = client
        .get(url)
        .timeout(RELEASE_CHECK_TIMEOUT)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .map_err(|err| ApiError::Unavailable(format!("could not reach GitHub: {err}")))?;
    let status = response.status();
    if !status.is_success() {
        return Err(ApiError::Unavailable(format!(
            "GitHub release check failed with HTTP {}",
            status.as_u16()
        )));
    }
    let release: LatestRelease = response
        .json()
        .await
        .map_err(|_| ApiError::Unavailable("could not parse the GitHub release response".into()))?;
    release_view(&release, current)
}

fn release_view(release: &LatestRelease, current: &str) -> Result<UpdateView, ApiError> {
    let tag = release.tag_name.trim();
    let current_display = current.trim().trim_start_matches(['v', 'V']);
    let latest = tag.trim_start_matches(['v', 'V']);
    let current_key = parse_version(current_display).ok_or_else(|| {
        ApiError::Unavailable(format!("unrecognized installed version `{current}`"))
    })?;
    let latest_key = parse_version(tag)
        .ok_or_else(|| ApiError::Unavailable(format!("unrecognized release tag `{tag}`")))?;
    let release_url = release
        .html_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map_or_else(|| format!("{RELEASE_TAG_URL}{tag}"), str::to_string);

    Ok(UpdateView {
        current_version: current_display.to_string(),
        latest_version: latest.to_string(),
        update_available: latest_key > current_key,
        release_url,
    })
}

/// Parses `MAJOR.MINOR.PATCH[-pre][+build]`; a pre-release sorts below the same
/// numeric release. Returns `None` for anything else (e.g. a moving tag).
fn parse_version(value: &str) -> Option<VersionKey> {
    let trimmed = value.trim().trim_start_matches(['v', 'V']);
    let (core, final_release) = match trimmed.split_once('-') {
        Some((core, _)) => (core, false),
        None => (trimmed, true),
    };
    let core = match core.split_once('+') {
        Some((core, _)) => core,
        None => core,
    };
    let mut parts = core.split('.');
    let major = parse_component(parts.next()?)?;
    let minor = parse_component(parts.next()?)?;
    let patch = parse_component(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, final_release))
}

fn parse_component(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    fn release(tag: &str, html_url: Option<&str>) -> LatestRelease {
        LatestRelease {
            tag_name: tag.to_string(),
            html_url: html_url.map(str::to_string),
        }
    }

    #[tokio::test]
    async fn version_parser_orders_numeric_components() {
        assert_eq!(parse_version("v0.2.0"), Some((0, 2, 0, true)));
        assert_eq!(parse_version("0.1.10"), Some((0, 1, 10, true)));
        assert_eq!(parse_version("1.0.0-rc.1"), Some((1, 0, 0, false)));
        assert_eq!(parse_version("1.0.0+build.5"), Some((1, 0, 0, true)));
        assert!(parse_version("0.1.10") > parse_version("0.1.9"));
        assert!(parse_version("0.2.0") > parse_version("0.2.0-rc.1"));
        for bad in ["", "v", "0.2", "0.2.x", "0..0", "0.2.0.1", "nightly"] {
            assert_eq!(parse_version(bad), None, "{bad:?} must be rejected");
        }
    }

    #[test]
    fn release_view_compares_versions() {
        let newer = release_view(&release("v0.3.0", None), "0.2.1").expect("view");
        assert_eq!(
            newer,
            UpdateView {
                current_version: "0.2.1".into(),
                latest_version: "0.3.0".into(),
                update_available: true,
                release_url: "https://github.com/bitsoven/ferrous/releases/tag/v0.3.0".into(),
            }
        );

        let same = release_view(&release("v0.2.1", None), "0.2.1").expect("view");
        assert!(!same.update_available);

        let ahead = release_view(&release("v0.2.0", None), "0.2.1").expect("view");
        assert!(!ahead.update_available);

        let pre = release_view(&release("v0.3.0-rc.1", None), "0.2.1").expect("view");
        assert!(pre.update_available);
        let pre_same = release_view(&release("v0.2.1-rc.1", None), "0.2.1").expect("view");
        assert!(!pre_same.update_available);

        let with_url = release_view(
            &release("v1.0.0", Some(" https://example.test/r ")),
            "0.2.1",
        )
        .expect("view");
        assert_eq!(with_url.release_url, "https://example.test/r");
    }

    #[test]
    fn release_view_rejects_bad_tags_and_surfaces_errors() {
        for tag in ["nightly", ""] {
            let err = release_view(&release(tag, None), "0.2.1").expect_err("bad tag");
            assert!(matches!(err, ApiError::Unavailable(_)));
        }
        let err = release_view(&release("v0.3.0", None), "dev").expect_err("bad current");
        assert!(matches!(err, ApiError::Unavailable(_)));
    }

    async fn one_shot_http(status: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 1024];
            while !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                }
            }
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
        format!("http://{addr}/releases/latest")
    }

    fn client() -> reqwest::Client {
        reqwest::Client::builder()
            .user_agent("ferrous/test")
            .build()
            .expect("client")
    }

    #[tokio::test]
    async fn check_release_reads_latest_release_json() {
        let url = one_shot_http(
            "200 OK",
            r#"{"tag_name":"v0.3.0","html_url":"https://example.test/rel"}"#,
        )
        .await;
        let view = check_release(&client(), &url, "0.2.0").await.expect("view");
        assert_eq!(view.latest_version, "0.3.0");
        assert_eq!(view.current_version, "0.2.0");
        assert!(view.update_available);
        assert_eq!(view.release_url, "https://example.test/rel");
    }

    #[tokio::test]
    async fn check_release_maps_http_and_body_failures_to_unavailable() {
        let server_error =
            one_shot_http("500 Internal Server Error", r#"{"message":"boom"}"#).await;
        let err = check_release(&client(), &server_error, "0.2.0")
            .await
            .expect_err("http");
        assert!(matches!(err, ApiError::Unavailable(_)));

        let not_json = one_shot_http("200 OK", "not json").await;
        let err = check_release(&client(), &not_json, "0.2.0")
            .await
            .expect_err("json");
        assert!(matches!(err, ApiError::Unavailable(_)));

        let no_tag = one_shot_http("200 OK", r#"{"html_url":"https://example.test"}"#).await;
        let err = check_release(&client(), &no_tag, "0.2.0")
            .await
            .expect_err("missing tag");
        assert!(matches!(err, ApiError::Unavailable(_)));
    }

    #[tokio::test]
    async fn check_release_reports_unreachable_host() {
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            listener.local_addr().expect("addr")
        };
        let err = check_release(
            &client(),
            &format!("http://{closed}/releases/latest"),
            "0.2.0",
        )
        .await
        .expect_err("unreachable");
        assert!(matches!(err, ApiError::Unavailable(_)));
    }
}
