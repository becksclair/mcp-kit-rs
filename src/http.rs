//! Compose a stateless MCP endpoint and service health check into an Axum router.

use std::{io, sync::Arc};

use axum::{
    Json, Router,
    routing::{get, post_service},
};
use rmcp::{
    ServerHandler,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
    },
};
use serde::Serialize;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Service identity reported by `GET /healthz`.
#[derive(Clone, Debug)]
pub struct HttpConfig {
    service: String,
    version: String,
}

/// Invalid service identity.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("service must contain a non-whitespace character")]
    EmptyService,
    #[error("version must contain a non-whitespace character")]
    EmptyVersion,
}

impl HttpConfig {
    /// Creates the health endpoint's service identity.
    ///
    /// ```
    /// let config = mcp_kit::http::HttpConfig::new("my-server", env!("CARGO_PKG_VERSION"))?;
    /// # Ok::<(), mcp_kit::http::ConfigError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if either field is empty or consists entirely of whitespace.
    pub fn new(
        service: impl Into<String>,
        version: impl Into<String>,
    ) -> Result<Self, ConfigError> {
        let service = service.into();
        let version = version.into();

        if service.trim().is_empty() {
            return Err(ConfigError::EmptyService);
        }
        if version.trim().is_empty() {
            return Err(ConfigError::EmptyVersion);
        }

        Ok(Self { service, version })
    }
}

#[derive(Serialize)]
struct Health {
    ok: bool,
    service: String,
    version: String,
}

/// Builds a router with `POST /mcp` and `GET /healthz`.
///
/// The factory supplies an rmcp handler for each stateless request. The transport
/// keeps rmcp's default loopback host allowlist and prefers JSON for ordinary
/// request-response calls.
pub fn router<S: ServerHandler>(
    config: HttpConfig,
    make_handler: impl Fn() -> io::Result<S> + Send + Sync + 'static,
) -> Router {
    let transport = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    let mcp = StreamableHttpService::new(
        make_handler,
        Arc::<NeverSessionManager>::default(),
        transport,
    );

    let health = Arc::new(Health {
        ok: true,
        service: config.service,
        version: config.version,
    });

    Router::new()
        .route("/mcp", post_service(mcp))
        .route("/healthz", get(move || async move { Json(health) }))
}

/// Serves a bound TCP listener until `shutdown` is cancelled, then stops
/// accepting new connections and drains in-flight HTTP requests.
///
///
/// # Errors
///
/// Returns any I/O error reported by the HTTP server.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    shutdown: CancellationToken,
) -> io::Result<()> {
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await
}
