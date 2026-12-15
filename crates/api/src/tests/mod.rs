mod auth;
mod backup;
mod blocking;
mod clients;
mod devices;
mod dhcp;
mod dns;
mod encryption;
mod error;
mod fake;
mod guardian;
mod lists;
mod pause;
mod presets;
mod query;
mod rules;
mod safety;
mod server;
mod services;
mod session;
mod update;
mod wireguard;

use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Method, Request, StatusCode, header},
    response::Response,
};
use serde_json::Value;
use tower::ServiceExt;

pub(crate) use fake::FakeBackend;

use crate::{ApiConfig, router};

pub(crate) fn test_app() -> (Arc<FakeBackend>, Router) {
    let backend = FakeBackend::new();
    let app = router(backend.clone(), ApiConfig::default());
    (backend, app)
}

/// Sends a request with an optional JSON body and parses the JSON response
/// (an empty body becomes `Value::Null`).
pub(crate) async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "localhost");
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    send(app, builder.body(body).expect("request builds")).await
}

pub(crate) async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = raw(app, request).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body collects");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("response is JSON")
    };
    (status, value)
}

pub(crate) async fn raw(app: &Router, request: Request<Body>) -> Response {
    app.clone()
        .oneshot(request)
        .await
        .expect("router is infallible")
}

/// Like `call`, but optionally attaches TCP peer info for the ConnectInfo extractor.
pub(crate) async fn call_with_peer(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    peer: Option<SocketAddr>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "localhost");
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let mut request = builder.body(body).expect("request builds");
    if let Some(peer) = peer {
        request.extensions_mut().insert(ConnectInfo(peer));
    }
    send(app, request).await
}
