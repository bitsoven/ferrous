use std::{future::Future, io, net::SocketAddr, path::PathBuf, sync::Arc};

use axum::{
    Router, middleware,
    routing::{get, patch, post},
};
use tower_http::{services::ServeDir, trace::TraceLayer};

use crate::{Backend, auth::require_auth, handlers};

/// HTTP API configuration.
// No `Debug` derive: `token` is a secret and must not be formatted into logs.
#[derive(Clone, Default)]
pub struct ApiConfig {
    /// When set, `/api/*` requires `Authorization: Bearer <token>`.
    pub token: Option<String>,
    /// When set, static UI files are served from this directory at `/`.
    pub ui_dir: Option<PathBuf>,
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) backend: Arc<dyn Backend>,
    pub(crate) token: Option<String>,
}

/// Builds the API router, optionally adding auth and the static UI fallback.
pub fn router(backend: Arc<dyn Backend>, config: ApiConfig) -> Router {
    let state = AppState {
        backend,
        token: config.token,
    };
    let api = api_routes()
        .layer(middleware::from_fn_with_state(state.clone(), require_auth))
        .with_state(state);
    let app = match config.ui_dir {
        Some(dir) => {
            api.fallback_service(ServeDir::new(dir).append_index_html_on_directories(true))
        }
        None => api,
    };
    app.layer(TraceLayer::new_for_http())
}

fn api_routes() -> Router<AppState> {
    Router::new()
        .route("/api/status", get(handlers::get_status))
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
        .route("/api/querylog", get(handlers::get_querylog))
        .route("/api/stats", get(handlers::get_stats))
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
    axum::serve(listener, router(backend, config))
        .with_graceful_shutdown(shutdown)
        .await
}
