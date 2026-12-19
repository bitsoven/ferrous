use std::{future::Future, io, net::SocketAddr, path::PathBuf, sync::Arc};

use axum::{
    Router,
    extract::Request,
    http::{HeaderValue, header},
    middleware::{self, Next},
    response::Response,
    routing::{get, patch, post, put},
};
use tower_http::{services::ServeDir, trace::TraceLayer};

use crate::{
    ApiError, Backend,
    auth::require_auth,
    backup, dhcp, dns, encryption, guardian,
    guardian::TimeRequestLimiter,
    handlers, rules, safety,
    session::{self, LoginThrottle},
    wireguard,
};

/// HTTP API configuration.
// No `Debug` derive: `token` is a secret and must not be formatted into logs.
#[derive(Clone, Default)]
pub struct ApiConfig {
    /// When set, `/api/*` also accepts `Authorization: Bearer <token>`.
    pub token: Option<String>,
    /// When true, `/api/*` requires a session cookie or bearer token.
    pub require_login: bool,
    /// Marks the session cookie `Secure` (set when the API is reached over HTTPS).
    pub cookie_secure: bool,
    /// When set, static UI files are served from this directory at `/`.
    pub ui_dir: Option<PathBuf>,
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) backend: Arc<dyn Backend>,
    pub(crate) token: Option<String>,
    pub(crate) require_login: bool,
    pub(crate) cookie_secure: bool,
    pub(crate) login_throttle: Arc<LoginThrottle>,
    pub(crate) time_requests: Arc<TimeRequestLimiter>,
}

impl AppState {
    /// Login is required when configured so, or as soon as the state DB has a user.
    pub(crate) async fn auth_required(&self) -> Result<bool, ApiError> {
        if self.require_login {
            return Ok(true);
        }
        self.backend.auth_required().await
    }
}

/// Builds the API router, optionally adding auth and the static UI fallback.
pub fn router(backend: Arc<dyn Backend>, config: ApiConfig) -> Router {
    let state = AppState {
        backend,
        token: config.token,
        require_login: config.require_login,
        cookie_secure: config.cookie_secure,
        login_throttle: Arc::new(LoginThrottle::default()),
        time_requests: Arc::new(TimeRequestLimiter::default()),
    };
    let protected = api_routes()
        .layer(middleware::from_fn_with_state(state.clone(), require_auth))
        .with_state(state.clone());
    // Public endpoints stay outside the bearer/session-auth layer.
    let public = Router::new()
        .route("/api/time-requests", post(guardian::create_time_request))
        .route("/api/auth/login", post(session::login))
        .route("/api/auth/logout", post(session::logout))
        .route("/api/auth/session", get(session::get_session))
        .with_state(state);
    let api = protected.merge(public);
    let app = match config.ui_dir {
        Some(dir) => {
            api.fallback_service(ServeDir::new(dir).append_index_html_on_directories(true))
        }
        None => api,
    };
    app.layer(middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
}

/// Applies baseline browser hardening headers to API and static UI responses.
async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

fn api_routes() -> Router<AppState> {
    Router::new()
        .route("/api/status", get(handlers::get_status))
        .route("/api/backup", get(backup::get_backup))
        .route("/api/backup/restore", post(backup::restore_backup))
        .route("/api/dns", get(dns::get_dns).put(dns::put_dns))
        .route("/api/update", get(handlers::get_update))
        .route("/api/devices", get(handlers::get_devices))
        .route("/api/devices/{key}", patch(handlers::patch_device))
        .route("/api/devices/{key}/risk", get(handlers::get_device_risk))
        .route(
            "/api/services",
            get(handlers::get_services).put(handlers::put_services),
        )
        .route(
            "/api/clients/{id}/services",
            put(handlers::put_client_services),
        )
        .route(
            "/api/lists",
            get(handlers::get_lists).post(handlers::add_list),
        )
        .route(
            "/api/lists/{id}",
            patch(handlers::patch_list).delete(handlers::delete_list),
        )
        .route("/api/lists/{id}/refresh", post(handlers::refresh_list))
        .route(
            "/api/clients",
            get(handlers::get_clients).post(handlers::add_client),
        )
        .route(
            "/api/clients/{id}",
            patch(handlers::patch_client).delete(handlers::delete_client),
        )
        .route("/api/rules", get(rules::get_rules).post(rules::add_rule))
        .route(
            "/api/rules/{id}",
            patch(rules::patch_rule).delete(rules::delete_rule),
        )
        .route("/api/presets", get(rules::get_presets))
        .route(
            "/api/blocking",
            get(rules::get_blocking).put(rules::put_blocking),
        )
        .route("/api/querylog", get(handlers::get_querylog))
        .route(
            "/api/querylog/settings",
            get(handlers::get_querylog_settings).put(handlers::put_querylog_settings),
        )
        .route("/api/stats", get(handlers::get_stats))
        .route(
            "/api/guardian",
            get(guardian::get_guardian).patch(guardian::patch_guardian),
        )
        .route(
            "/api/guardian/pause",
            post(guardian::pause_guardian).delete(guardian::resume_guardian),
        )
        .route(
            "/api/clients/{id}/pause",
            post(guardian::pause_client).delete(guardian::resume_client),
        )
        .route("/api/clients/{id}/quotas", post(guardian::add_quota))
        .route(
            "/api/quotas/{id}",
            patch(guardian::patch_quota).delete(guardian::delete_quota),
        )
        .route("/api/time-requests", get(guardian::get_time_requests))
        .route(
            "/api/time-requests/{id}/approve",
            post(guardian::approve_time_request),
        )
        .route(
            "/api/time-requests/{id}/deny",
            post(guardian::deny_time_request),
        )
        .route("/api/auth/password", post(session::change_password))
        .route("/api/wireguard", get(wireguard::get_wireguard))
        .route("/api/wireguard/settings", put(wireguard::update_settings))
        .route("/api/wireguard/peers", post(wireguard::add_peer))
        .route(
            "/api/wireguard/peers/{id}",
            patch(wireguard::patch_peer).delete(wireguard::delete_peer),
        )
        .route(
            "/api/rewrites",
            get(safety::get_rewrites).post(safety::add_rewrite),
        )
        .route(
            "/api/rewrites/{id}",
            patch(safety::patch_rewrite).delete(safety::delete_rewrite),
        )
        .route(
            "/api/safety",
            get(safety::get_safety).put(safety::put_safety),
        )
        .route("/api/dhcp", get(dhcp::get_dhcp).put(dhcp::put_dhcp))
        .route("/api/dhcp/leases", get(dhcp::get_leases))
        .route(
            "/api/dhcp/static-leases",
            get(dhcp::get_static_leases).post(dhcp::add_static_lease),
        )
        .route(
            "/api/dhcp/static-leases/{id}",
            patch(dhcp::patch_static_lease).delete(dhcp::delete_static_lease),
        )
        .route(
            "/api/encryption",
            get(encryption::get_encryption).put(encryption::put_encryption),
        )
        .route(
            "/api/encryption/certificate",
            post(encryption::upload_certificate),
        )
        .route(
            "/api/encryption/certificate/self-signed",
            post(encryption::generate_self_signed),
        )
}

/// Binds `listen`, serves the router, and shuts down gracefully when `shutdown` resolves.
pub async fn serve(
    backend: Arc<dyn Backend>,
    listen: SocketAddr,
    config: ApiConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(address = %listen, "API server listening");
    axum::serve(
        listener,
        router(backend, config).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
