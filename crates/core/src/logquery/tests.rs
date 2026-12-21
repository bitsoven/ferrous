//! Query-log reader tests.

use super::*;
use crate::querylog::{Entry, QueryLog};

fn temp_db(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("ferrous-logreader-{tag}-{}.db", std::process::id()))
}

fn entry(ts: i64, name: &str, blocked: bool, client: &str) -> Entry {
    Entry {
        ts_unix: ts,
        client: client.to_string(),
        name: name.to_string(),
        qtype: 1,
        rcode: 0,
        blocked,
        latency_us: 42,
        category: None,
        reason: None,
    }
}

#[tokio::test]
async fn pages_and_filters_by_blocked_and_client() {
    let path = temp_db("page");
    let log = QueryLog::start(&path, 7).expect("start");
    let now = now();
    log.log(entry(now - 4, "ads.example", true, "192.0.2.1"));
    log.log(entry(now - 3, "clean.example", false, "192.0.2.1"));
    log.log(entry(now - 2, "tracker.example", true, "192.0.2.2"));
    log.shutdown();

    let reader = LogReader::new(&path);
    let (total, rows) = reader
        .page(&LogFilter {
            limit: 10,
            ..LogFilter::default()
        })
        .expect("page");
    assert_eq!(total, 3);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].name, "tracker.example", "newest first");
    assert!(rows[0].blocked);
    assert_eq!(rows[0].latency_us, 42);

    let (blocked_total, blocked_rows) = reader
        .page(&LogFilter {
            limit: 10,
            blocked_only: true,
            ..LogFilter::default()
        })
        .expect("blocked page");
    assert_eq!(blocked_total, 2);
    assert_eq!(blocked_rows.len(), 2);

    let (client_total, _) = reader
        .page(&LogFilter {
            limit: 10,
            client: Some("192.0.2.1".to_string()),
            ..LogFilter::default()
        })
        .expect("client page");
    assert_eq!(client_total, 2);

    let (_, empty) = reader
        .page(&LogFilter {
            limit: 10,
            offset: 10,
            ..LogFilter::default()
        })
        .expect("offset page");
    assert!(empty.is_empty());

    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn stats_aggregate_days_and_tops() {
    let path = temp_db("stats");
    let log = QueryLog::start(&path, 7).expect("start");
    let now = now();
    log.log(entry(now - 8 * 86_400, "stale.example", true, "192.0.2.9"));
    log.log(entry(now - 2 * 86_400, "older.example", false, "192.0.2.3"));
    log.log(entry(now - 100, "ads.example", true, "192.0.2.1"));
    log.log(entry(now - 90, "ads.example", true, "192.0.2.2"));
    log.log(entry(now - 80, "clean.example", false, "192.0.2.1"));
    log.shutdown();

    let stats = LogReader::new(&path).stats(7).expect("stats");
    let total: u64 = stats.days.iter().map(|day| day.total).sum();
    let blocked: u64 = stats.days.iter().map(|day| day.blocked).sum();
    assert_eq!(total, 4, "rows older than the window are excluded");
    assert_eq!(blocked, 2);
    assert!(
        stats.days.len() >= 2
            && stats
                .days
                .windows(2)
                .all(|pair| pair[0].date < pair[1].date),
        "daily buckets are ordered by local date: {:?}",
        stats.days
    );
    assert_eq!(stats.top_blocked[0].key, "ads.example");
    assert_eq!(stats.top_blocked[0].count, 2);
    assert_eq!(stats.top_clients[0].count, 2);
    assert_eq!(stats.top_queried[0].key, "ads.example");
    assert_eq!(stats.top_queried[0].count, 2);
    assert_eq!(
        stats
            .top_queried
            .iter()
            .find(|item| item.key == "clean.example")
            .map(|item| item.count),
        Some(1)
    );
    assert!(
        stats
            .top_queried
            .iter()
            .all(|item| item.key != "stale.example"),
        "out-of-window rows must not appear in top lists"
    );

    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn stats_cap_tops_at_ten_and_break_ties_by_key() {
    let path = temp_db("stats-ties");
    let log = QueryLog::start(&path, 7).expect("start");
    let now = now();
    // 12 domains each queried twice, plus one domain queried once (blocked) so
    // total and blocked counts differ.
    for n in 0..12 {
        let name = format!("d{n:02}.example");
        log.log(entry(now - 20, &name, false, "192.0.2.1"));
        log.log(entry(now - 19, &name, false, "192.0.2.1"));
    }
    log.log(entry(now - 18, "only-blocked.example", true, "192.0.2.2"));
    log.log(entry(now - 17, "mixed.example", false, "192.0.2.2"));
    log.log(entry(now - 16, "mixed.example", true, "192.0.2.2"));
    log.shutdown();

    let stats = LogReader::new(&path).stats(1).expect("stats");
    assert_eq!(stats.top_queried.len(), 10);
    let keys: Vec<&str> = stats
        .top_queried
        .iter()
        .map(|item| item.key.as_str())
        .collect();
    assert_eq!(
        keys,
        [
            "d00.example",
            "d01.example",
            "d02.example",
            "d03.example",
            "d04.example",
            "d05.example",
            "d06.example",
            "d07.example",
            "d08.example",
            "d09.example",
        ],
        "ties sort by key and the list caps at 10"
    );
    assert_eq!(stats.top_blocked.len(), 2);
    assert_eq!(stats.top_blocked[0].key, "mixed.example");
    assert_eq!(stats.top_blocked[0].count, 1);
    assert_eq!(stats.top_blocked[1].key, "only-blocked.example");
    assert_eq!(stats.top_clients[0].key, "192.0.2.1");
    assert_eq!(stats.top_clients[0].count, 24);

    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn search_matches_domain_client_and_reason_with_escaped_wildcards() {
    let path = temp_db("search");
    let log = QueryLog::start(&path, 7).expect("start");
    let now = now();
    log.log(entry(now - 50, "ads.example", true, "192.0.2.1"));
    log.log(entry(now - 40, "news.example", false, "192.0.2.2"));
    let mut rare = entry(now - 30, "weird_100%.example", false, "192.0.2.3");
    rare.reason = Some("list:ads".into());
    log.log(rare);
    log.shutdown();

    let reader = LogReader::new(&path);
    let page = |search: &str| {
        reader
            .page(&LogFilter {
                limit: 10,
                search: Some(search.to_string()),
                ..LogFilter::default()
            })
            .expect("search page")
    };

    let (total, rows) = page("ADS.EXAMPLE");
    assert_eq!(total, 1, "case-insensitive domain match");
    assert_eq!(rows[0].name, "ads.example");

    let (total, rows) = page("192.0.2.2");
    assert_eq!(total, 1, "client IP match");
    assert_eq!(rows[0].name, "news.example");

    let (total, rows) = page("list:ads");
    assert_eq!(total, 1, "reason match");
    assert_eq!(rows[0].name, "weird_100%.example");

    // `%` and `_` are literal, not SQL wildcards.
    let (total, rows) = page("_100%");
    assert_eq!(total, 1);
    assert_eq!(rows[0].name, "weird_100%.example");
    assert_eq!(
        page("%").0,
        1,
        "bare percent only matches the literal percent"
    );
    assert_eq!(
        page("_").0,
        1,
        "underscore only matches the literal underscore"
    );
    assert_eq!(page("nomatch").0, 0);
    // Total is the filtered count while limit/offset paginate the matches.
    let (total, rows) = reader
        .page(&LogFilter {
            limit: 1,
            offset: 1,
            search: Some("example".into()),
            ..LogFilter::default()
        })
        .expect("paged search");
    assert_eq!(total, 3);
    assert_eq!(rows.len(), 1);

    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn search_can_exclude_client_ip_matches() {
    let path = temp_db("search-noclient");
    let log = QueryLog::start(&path, 7).expect("start");
    let now = now();
    log.log(entry(now - 30, "ads.example", true, "192.0.2.1"));
    let mut rare = entry(now - 20, "news.example", false, "192.0.2.2");
    rare.reason = Some("list:ads".into());
    log.log(rare);
    log.shutdown();

    let reader = LogReader::new(&path);
    let page = |search: &str, search_client: bool| {
        reader
            .page(&LogFilter {
                limit: 10,
                search: Some(search.to_string()),
                search_client,
                ..LogFilter::default()
            })
            .expect("page")
    };
    assert_eq!(page("192.0.2.2", true).0, 1);
    assert_eq!(
        page("192.0.2.2", false).0,
        0,
        "raw client column must not match when disabled"
    );
    assert_eq!(page("NEWS", false).0, 1);
    assert_eq!(page("list:ads", false).0, 1);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn client_masking_hides_host_bits_and_handles_bad_input() {
    assert_eq!(mask_client("192.168.1.42"), "192.168.1.0");
    assert_eq!(mask_client("10.0.0.255"), "10.0.0.0");
    assert_eq!(
        mask_client("2001:db8:1:2:3:4:5:6"),
        "2001:db8:1:2::",
        "IPv6 keeps the /64 prefix"
    );
    assert_eq!(mask_client("2001:db8::1"), "2001:db8::");
    assert_eq!(mask_client("::ffff:192.168.1.42"), "192.168.1.0");
    assert_eq!(mask_client("not-an-ip"), "unknown");
    assert_eq!(mask_client(""), "unknown");
}

#[test]
fn missing_database_is_not_found() {
    let reader = LogReader::new("/nonexistent/ferrous/queries.db");
    assert!(matches!(
        reader.page(&LogFilter::default()),
        Err(Error::NotFound)
    ));
}

#[tokio::test]
async fn shared_totals_answer_totals_and_unfiltered_page_without_rescan() {
    let path = temp_db("shared-totals");
    let log = QueryLog::start(&path, 7).expect("start");
    let totals = log.totals();
    let mut blocked = entry(now() - 2, "blocked.example", true, "192.0.2.1");
    blocked.category = Some("adult".into());
    log.log(blocked);
    log.log(entry(now() - 1, "allowed.example", false, "192.0.2.1"));
    log.shutdown();

    let reader = LogReader::with_totals(&path, totals);
    assert_eq!(reader.totals().expect("totals"), (2, 1));
    let (total, rows) = reader
        .page(&LogFilter {
            limit: 1,
            ..LogFilter::default()
        })
        .expect("page");
    assert_eq!(total, 2);
    assert_eq!(rows.len(), 1);

    // Filtered counts still come from SQL and must not reuse the unfiltered total.
    let (blocked_total, blocked_rows) = reader
        .page(&LogFilter {
            limit: 10,
            blocked_only: true,
            ..LogFilter::default()
        })
        .expect("filtered page");
    assert_eq!(blocked_total, 1);
    assert!(blocked_rows[0].blocked);
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn totals_scan_counts_blocked_once() {
    let path = temp_db("totals");
    let log = QueryLog::start(&path, 7).expect("start");
    let now = now();
    log.log(entry(now - 30, "ads.example", true, "192.0.2.1"));
    log.log(entry(now - 20, "clean.example", false, "192.0.2.1"));
    log.log(entry(now - 10, "tracker.example", true, "192.0.2.2"));
    log.shutdown();

    let reader = LogReader::new(&path);
    assert_eq!(reader.totals().expect("totals"), (3, 2));

    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn device_risk_separates_risky_allowed_blocked_new_and_older_domains() {
    let path = temp_db("device-risk");
    let log = QueryLog::start(&path, 30).expect("start");
    let now = now();
    let risky = |ts: i64, name: &str, blocked: bool, category: &str| {
        let mut row = entry(ts, name, blocked, "192.0.2.1");
        row.category = Some(category.to_string());
        row.reason = blocked.then(|| format!("list:{category}"));
        log.log(row);
    };
    log.log(entry(now - 10, "old-safe.example", false, "192.0.2.1"));
    risky(now - 2 * 86_400, "adult.example", false, "adult");
    risky(now - 3_600, "adult.example", true, "adult");
    risky(now - 300, "newgame.example", false, "gambling");
    risky(now - 240, "oldrisk.example", false, "security");
    risky(now - 180, "brandnew.example", false, "security");
    risky(now - 10 * 86_400, "oldrisk.example", false, "security");
    let mut ads = entry(now - 120, "ads.example", true, "192.0.2.1");
    ads.category = Some("ads".into());
    ads.reason = Some("list:ads".into());
    log.log(ads);
    log.log(entry(now - 60, "ads.example", true, "192.0.2.2"));
    log.shutdown();

    let report = LogReader::new(&path)
        .device_risk(&["192.0.2.1".to_string()], 7, now)
        .expect("risk");
    assert_eq!(report.days, 7);
    assert_eq!(
        report.total_queries, 7,
        "other clients and old rows excluded"
    );
    assert_eq!(report.blocked_queries, 2);
    assert_eq!(report.risky_queries, 5);
    assert_eq!(report.risky_blocked, 1);

    let adult = report
        .categories
        .iter()
        .find(|category| category.category == "adult")
        .expect("adult category");
    assert_eq!((adult.queries, adult.blocked, adult.risky), (2, 1, true));
    let ads = report
        .categories
        .iter()
        .find(|category| category.category == "ads")
        .expect("ads category");
    assert!(!ads.risky, "ads is routine and not a risk category");
    assert_eq!(
        report.categories[0].category, "adult",
        "risky categories first"
    );

    let risky_names: Vec<&str> = report
        .risky_domains
        .iter()
        .map(|row| row.domain.as_str())
        .collect();
    assert!(risky_names.contains(&"adult.example"));
    assert!(risky_names.contains(&"brandnew.example"));
    assert!(!risky_names.contains(&"ads.example"));
    let oldrisk = report
        .risky_domains
        .iter()
        .find(|row| row.domain == "oldrisk.example")
        .expect("old risk domain");
    assert!(
        !oldrisk.new_in_period,
        "domain was queried before the window"
    );
    let brandnew = report
        .new_domains
        .iter()
        .find(|row| row.domain == "brandnew.example")
        .expect("new risky domain");
    assert!(brandnew.new_in_period);

    assert_eq!(report.recent_risky.len(), 5);
    assert_eq!(report.recent_risky[0].domain, "brandnew.example");
    assert!(report.recent_risky[1].domain == "oldrisk.example");
    assert_eq!(report.recent_risky[2].domain, "newgame.example");
    assert!(report.daily.iter().any(|day| day.risky >= 3));
    assert!(report.spike.is_none(), "low-volume activity is not a spike");

    let empty = LogReader::new(&path)
        .device_risk(&[], 7, now)
        .expect("empty risk");
    assert_eq!(empty.total_queries, 0);
    let _ = std::fs::remove_file(&path);
}
