//! DNS serving: a TCP/UDP listener pair that forwards every query upstream.
//!
//! Phase 0 has no filtering yet; this exists to measure the forwarding path
//! against Pi-hole and AdGuard Home.

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use ferrous_blocklist::Verdict;
use hickory_server::Server;
use hickory_server::net::runtime::Time;
use hickory_server::proto::op::{
    Header, HeaderCounts, LowerQuery, Message, MessageType, Metadata, ResponseCode,
};
use hickory_server::proto::rr::rdata::{A, AAAA};
use hickory_server::proto::rr::{DNSClass, RData, Record, RecordType};
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use tracing::{error, info, warn};

use crate::cache::{Cache, Key};
use crate::config::Config;
use crate::endpoint::Upstream;
use crate::error::{Error, Result};
use crate::lists::{self, Filter};
use crate::querylog::{Entry as LogEntry, QueryLog};
use crate::upstream;
use crate::upstream_https;
use crate::upstream_tls::DotClient;

/// Idle TCP connections are dropped after this long, per hickory's listener
/// contract. Without it a half-open client holds a task forever.
const TCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-connection write buffer for TCP answers.
const RESPONSE_BUFFER_SIZE: usize = 4096;

/// TTL on synthesized block answers, matching Pi-hole's blocked TTL.
const BLOCKED_TTL: u32 = 2;

/// Runs until `shutdown` resolves. Shutdown is passed in rather than read from
/// signal handling so the same entry point serves both the binary and tests.
pub async fn serve<F>(config: Config, shutdown: F) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    let filter = lists::start(&config).await?;
    let cache = Arc::new(Mutex::new(Cache::new(config.cache_capacity)));
    let query_log = start_query_log(&config)?;
    let extra_roots = match &config.upstream_ca_cert {
        Some(path) => crate::tls::load_trust_roots(path)?,
        None => Vec::new(),
    };
    let forwarder = Forwarder {
        upstreams: config.upstream.clone(),
        dot: DotClient::with_extra_roots(extra_roots),
        http: upstream_http_client(config.upstream_ca_cert.as_deref())?,
        filter,
        cache: Arc::clone(&cache),
        query_log: query_log.clone(),
    };
    let mut server = Server::new(forwarder);

    register_listeners(&mut server, &config).await?;
    log_cache_ready(&cache);
    run_until_shutdown(&mut server, shutdown).await?;

    // Dropping the server releases the handler's Arcs, so the cache and the log
    // writer can be flushed rather than abandoned.
    drop(server);
    finish(&cache, query_log);
    Ok(())
}

async fn register_listeners(server: &mut Server<Forwarder>, config: &Config) -> Result<()> {
    for addr in &config.listen {
        let (udp, tcp) = bind(*addr).await?;
        server.register_socket(udp);
        server.register_listener(tcp, TCP_REQUEST_TIMEOUT, RESPONSE_BUFFER_SIZE);
        info!(%addr, "listening for DNS");
    }

    if config.tls_listen.is_none() && config.doh_listen.is_none() {
        return Ok(());
    }
    let (Some(cert), Some(key)) = (config.tls_cert.as_deref(), config.tls_key.as_deref()) else {
        return Err(Error::Config(
            "tls listeners require tls_cert and tls_key".into(),
        ));
    };
    let resolver = crate::tls::load_resolver(cert, key)?;

    if let Some(addr) = config.tls_listen {
        let listener = bind_tcp(addr).await?;
        server.register_tls_listener(listener, TCP_REQUEST_TIMEOUT, Arc::clone(&resolver))?;
        info!(%addr, "listening for DNS-over-TLS");
    }

    if let Some(addr) = config.doh_listen {
        let listener = bind_tcp(addr).await?;
        server.register_https_listener(
            listener,
            TCP_REQUEST_TIMEOUT,
            resolver,
            None,
            config.doh_path.clone(),
        )?;
        info!(%addr, path = %config.doh_path, "listening for DNS-over-HTTPS");
    }
    Ok(())
}

async fn run_until_shutdown<F>(server: &mut Server<Forwarder>, shutdown: F) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    let token = server.shutdown_token().clone();
    let mut cancelled = false;
    tokio::select! {
        result = server.block_until_done() => result?,
        () = shutdown => {
            info!("shutting down");
            token.cancel();
            cancelled = true;
        }
    }
    if cancelled {
        server.block_until_done().await?;
    }
    Ok(())
}

fn log_cache_ready(cache: &Mutex<Cache>) {
    let cache = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    info!(
        capacity = cache.capacity(),
        entries = cache.len(),
        "response cache ready"
    );
}

fn finish(cache: &Mutex<Cache>, query_log: Option<Arc<QueryLog>>) {
    log_cache_stats(cache);
    if let Some(log) = query_log
        && let Ok(log) = Arc::try_unwrap(log)
    {
        info!(dropped = log.dropped(), "stopping query log");
        log.shutdown();
    }
}

fn start_query_log(config: &Config) -> Result<Option<Arc<QueryLog>>> {
    let Some(path) = &config.query_log else {
        return Ok(None);
    };
    let log = QueryLog::start(path, config.query_log_retention_days)
        .map_err(|err| Error::QueryLog(err.to_string()))?;
    info!(
        path = %path.display(),
        retention_days = config.query_log_retention_days,
        "query log enabled"
    );
    Ok(Some(Arc::new(log)))
}

fn log_cache_stats(cache: &Mutex<Cache>) {
    let cache = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let stats = cache.stats();
    info!(
        entries = cache.len(),
        hits = stats.hits,
        misses = stats.misses,
        inserts = stats.inserts,
        evictions = stats.evictions,
        expired = stats.expired,
        rejected = stats.rejected,
        "response cache stats"
    );
}

async fn bind(addr: SocketAddr) -> Result<(tokio::net::UdpSocket, tokio::net::TcpListener)> {
    bind_pair(addr)
        .await
        .map_err(|source| Error::Bind { addr, source })
}

async fn bind_tcp(addr: SocketAddr) -> Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|source| Error::Bind { addr, source })
}

async fn bind_pair(
    addr: SocketAddr,
) -> std::io::Result<(tokio::net::UdpSocket, tokio::net::TcpListener)> {
    let udp = tokio::net::UdpSocket::bind(addr).await?;
    // Bind TCP to the address the OS actually assigned, so `:0` yields one port
    // for both protocols instead of two unrelated ephemeral ports.
    let tcp = tokio::net::TcpListener::bind(udp.local_addr()?).await?;
    Ok((udp, tcp))
}

fn upstream_http_client(ca: Option<&Path>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(crate::config::UPSTREAM_TIMEOUT)
        .user_agent(concat!("ferrous/", env!("CARGO_PKG_VERSION")));
    if let Some(path) = ca {
        let pem = std::fs::read(path)?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|err| Error::Tls(format!("{}: {err}", path.display())))?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|err| Error::Tls(format!("upstream http client: {err}")))
}

struct Forwarder {
    upstreams: Vec<Upstream>,
    dot: DotClient,
    http: reqwest::Client,
    filter: Filter,
    cache: Arc<Mutex<Cache>>,
    query_log: Option<Arc<QueryLog>>,
}

/// One question's cache key and identity, when the request has exactly one IN
/// question. Anything else skips cache, filtering by name and logging.
struct QueryMeta {
    name: String,
    qtype: RecordType,
    key: Key,
}

fn query_meta(request: &Request) -> Option<QueryMeta> {
    let queries = request.queries.queries();
    if queries.len() != 1 {
        return None;
    }
    let query = &queries[0];
    if query.query_class() != DNSClass::IN {
        return None;
    }

    let name = query
        .name()
        .to_string()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let qtype = query.query_type();
    let dnssec_ok = request
        .edns
        .as_ref()
        .is_some_and(|edns| edns.flags().dnssec_ok);
    let key = Key::from_request_parts(
        &name,
        u16::from(qtype),
        dnssec_ok,
        request.metadata.checking_disabled,
    );

    Some(QueryMeta { name, qtype, key })
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

impl Forwarder {
    /// Asks each upstream in order; the first answer wins.
    async fn resolve(&self, request: &Request) -> Result<Message> {
        let query = request.as_slice();
        let mut last_error = None;

        for upstream_spec in &self.upstreams {
            let attempt = match upstream_spec {
                Upstream::Udp(addr) => upstream::exchange(*addr, query).await,
                Upstream::Tls { addr, server_name } => {
                    self.dot.exchange(*addr, server_name, query).await
                }
                Upstream::Https { url } => upstream_https::exchange(&self.http, url, query).await,
            };
            match attempt {
                Ok(message) => return Ok(message),
                Err(err) => {
                    warn!(upstream = %upstream_spec, error = %err, "upstream attempt failed");
                    last_error = Some(err);
                }
            }
        }

        // Config validation rejects an empty upstream list, so this is only
        // reachable if every upstream failed.
        Err(last_error.unwrap_or_else(|| Error::Config("`upstream` must not be empty".into())))
    }
}

#[async_trait]
impl RequestHandler for Forwarder {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let started = Instant::now();
        let meta = query_meta(request);
        let (info, blocked) = self
            .answer(request, &mut response_handle, meta.as_ref())
            .await;

        if let (Some(log), Some(meta)) = (&self.query_log, &meta) {
            log.log(LogEntry {
                ts_unix: unix_now(),
                client: request.src().ip().to_string(),
                name: meta.name.clone(),
                qtype: u16::from(meta.qtype),
                rcode: u16::from(info.response_code),
                blocked,
                latency_us: started.elapsed().as_micros() as u64,
            });
        }
        info
    }
}

impl Forwarder {
    /// Filter, then cache, then upstream. Block decisions deliberately precede
    /// the cache so a changed list takes effect immediately.
    async fn answer<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: &mut R,
        meta: Option<&QueryMeta>,
    ) -> (ResponseInfo, bool) {
        if let Some(meta) = meta
            && self.filter.verdict(&meta.name) == Verdict::Blocked
        {
            return (send_blocked(request, response_handle).await, true);
        }

        if let Some(meta) = meta
            && let Some(mut cached) = self.cache_lookup(&meta.key)
        {
            cached.metadata.id = request.metadata.id;
            return (send_relayed(request, cached, response_handle).await, false);
        }

        match self.resolve(request).await {
            Ok(message) => {
                if let Some(meta) = meta {
                    self.cache_store(&meta.key, &message);
                }
                (send_relayed(request, message, response_handle).await, false)
            }
            Err(err) => {
                warn!(src = %request.src(), error = %err, "forwarding failed, answering servfail");
                (
                    reply(request, ResponseCode::ServFail, response_handle).await,
                    false,
                )
            }
        }
    }

    fn cache_lookup(&self, key: &Key) -> Option<Message> {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.get(key, Instant::now())
    }

    fn cache_store(&self, key: &Key, message: &Message) {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = cache.insert(key.clone(), message, Instant::now());
    }
}

async fn send_relayed<R: ResponseHandler>(
    request: &Request,
    message: Message,
    response_handle: &mut R,
) -> ResponseInfo {
    let Message {
        mut metadata,
        answers,
        authorities,
        additionals,
        edns,
        ..
    } = message;

    // What we relay is a response, whatever the upstream put in its header.
    metadata.message_type = MessageType::Response;

    // Relay the upstream's EDNS (extended DNS errors, cookies, ...) but never
    // advertise a payload larger than the client asked for.
    let mut edns = edns.or_else(|| request.edns.clone());
    if let (Some(edns), Some(client_edns)) = (edns.as_mut(), request.edns.as_ref()) {
        edns.set_max_payload(client_edns.max_payload());
    }

    let response = MessageResponseBuilder::new(&request.queries, edns.as_ref()).build(
        metadata,
        &answers,
        &authorities,
        &[] as &[Record],
        &additionals,
    );

    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(err) => {
            error!(error = %err, "failed to send response");
            serv_failed(request)
        }
    }
}

/// Answers a blocked query: `0.0.0.0` for A, `::` for AAAA, empty NOERROR for
/// every other type, the same shape Pi-hole's NULL blocking mode returns.
async fn send_blocked<R: ResponseHandler>(
    request: &Request,
    response_handle: &mut R,
) -> ResponseInfo {
    let Some(query) = request.queries.queries().first() else {
        return serv_failed(request);
    };
    let answers = block_answers(query);

    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.recursion_available = true;
    metadata.authoritative = true;
    metadata.response_code = ResponseCode::NoError;

    let empty: &[Record] = &[];
    let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref())
        .build(metadata, &answers, empty, empty, empty);

    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(err) => {
            error!(error = %err, "failed to send blocked response");
            serv_failed(request)
        }
    }
}

fn block_answers(query: &LowerQuery) -> Vec<Record> {
    let name = query.original().name().clone();
    match query.query_type() {
        RecordType::A => vec![Record::from_rdata(
            name,
            BLOCKED_TTL,
            RData::A(A(Ipv4Addr::UNSPECIFIED)),
        )],
        RecordType::AAAA => vec![Record::from_rdata(
            name,
            BLOCKED_TTL,
            RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
        )],
        _ => Vec::new(),
    }
}

async fn reply<R: ResponseHandler>(
    request: &Request,
    code: ResponseCode,
    response_handle: &mut R,
) -> ResponseInfo {
    let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref())
        .error_msg(&request.metadata, code);

    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(err) => {
            error!(error = %err, "failed to send error response");
            serv_failed(request)
        }
    }
}

/// A header-only SERVFAIL, used when the response channel itself is broken and
/// there is nobody left to answer.
fn serv_failed(request: &Request) -> ResponseInfo {
    let mut metadata = Metadata::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    metadata.response_code = ResponseCode::ServFail;

    ResponseInfo::from(Header {
        metadata,
        counts: HeaderCounts::default(),
    })
}
