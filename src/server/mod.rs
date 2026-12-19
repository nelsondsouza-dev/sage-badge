//! HTTP/SSE transport for the badge office.
//!
//! The server binds a loopback/tailnet address and exposes the badge
//! operation table over `POST /api/badge/v1/ops/{name}`, a check endpoint,
//! and a sequence-numbered event stream. Every response carries strict
//! security headers, and every request is screened for a loopback/tailnet
//! `Host` plus a same-site `Origin`/`Referer` on mutating methods so that
//! DNS-rebinding and cross-site form posts fail closed.
//!
//! The transport is split by responsibility: `auth` extracts caller
//! credentials, `guard` enforces host/origin policy, `http` builds responses,
//! `api` serves the operation endpoints, and `web_routes`/`dashboard` render
//! the owner dashboard.

mod api;
mod auth;
mod authorize;
mod dashboard;
mod guard;
mod http;
mod web_routes;

pub use authorize::is_allowed_return_to;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use tokio::sync::oneshot;

use crate::error::BadgeError;
use crate::passkey::PasskeyVerifier;
use crate::setup::SetupGate;
use crate::store::BadgeStore;

pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

#[derive(Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub passkey: Arc<dyn PasskeyVerifier>,
    pub clock: ClockFn,
    pub setup_gate: Arc<SetupGate>,
    pub auth_callbacks: Vec<String>,
}

pub struct RunningServer {
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl RunningServer {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
    }
}

#[derive(Clone)]
pub(super) struct AppState {
    store: Arc<BadgeStore>,
    passkey: Arc<dyn PasskeyVerifier>,
    clock: ClockFn,
    setup_gate: Arc<SetupGate>,
    auth_callbacks: Vec<String>,
}

/// Strict content security policy applied to every response.
const CSP: &str = "default-src 'self'; script-src 'none'; style-src 'self'; \
                   object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

const SESSION_COOKIE: &str = "sage_badge_session";

const SECURE_SESSION_COOKIE: &str = "__Host-sage_badge_session";

fn session_cookie_name(https: bool) -> &'static str {
    if https {
        SECURE_SESSION_COOKIE
    } else {
        SESSION_COOKIE
    }
}

fn session_cookie_value(credential: &str, ttl_secs: i64, https: bool) -> String {
    let ttl_secs = ttl_secs.max(0);
    let name = session_cookie_name(https);
    format!("{name}={credential}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl_secs}")
}

pub fn router(store: Arc<BadgeStore>, cfg: ServerConfig) -> Router {
    let state = AppState {
        store,
        passkey: cfg.passkey,
        clock: cfg.clock,
        setup_gate: cfg.setup_gate,
        auth_callbacks: cfg.auth_callbacks,
    };

    Router::new()
        .route("/health", get(api::health))
        .route("/api/badge/v1/ops", get(api::list_ops))
        .route("/api/badge/v1/ops/{name}", post(api::dispatch_op))
        .route("/api/badge/v1/check", post(api::check_op))
        .route(
            "/api/badge/v1/auth-code/exchange",
            post(authorize::auth_code_exchange),
        )
        .route(
            "/api/badge/v1/auth-code/session-status",
            post(authorize::auth_code_session_status),
        )
        .route("/api/badge/v1/stream", get(api::stream_events))
        .route("/web/passkey/challenge", get(api::passkey_challenge))
        .route("/web", get(web_routes::web_page))
        .route("/web/authorize", get(authorize::web_authorize))
        .route("/web/login", post(web_routes::web_login))
        .route("/web/action", post(web_routes::web_action))
        .with_state(state)
        .layer(middleware::from_fn(guard::request_guard))
        .layer(middleware::from_fn(guard::security_headers))
}

pub async fn spawn_server(
    store: Arc<BadgeStore>,
    cfg: ServerConfig,
) -> Result<RunningServer, BadgeError> {
    let bind_addr = cfg.bind_addr;
    let app = router(store, cfg);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        let served = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
        })
        .await;
        if let Err(error) = served {
            tracing::warn!(error = %error, "badge http server stopped");
        }
    });

    Ok(RunningServer {
        addr,
        shutdown_tx: Some(shutdown_tx),
        handle: Some(handle),
    })
}

#[cfg(test)]
#[path = "../server_tests.rs"]
mod tests;
