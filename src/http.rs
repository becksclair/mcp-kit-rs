//! Compose an MCP endpoint, a health check, and a hardened HTTP front door into
//! an Axum router, then serve it with a bounded shutdown drain.
//!
//! Every route shares the same front door: a `Host` allowlist, an optional
//! same-origin check, an in-flight request cap, a body-inclusive deadline,
//! security response headers, and one structured `tracing` event per request.

use std::{
    fmt, io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes, HttpBody, to_bytes},
    extract::{Request, State},
    handler::Handler,
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header, uri::Authority},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{MethodRouter, get, post_service},
    serve::ListenerExt,
};
use http_body::{Frame, SizeHint};
use rmcp::{
    ServerHandler,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
    },
};
use serde::Serialize;
use serde_json::json;
use thiserror::Error;
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, Sleep},
};
use tokio_util::sync::CancellationToken;

/// Upper bound on each request, request and response bodies included. It
/// matches Cloudflare Tunnel's proxy timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long open connections may keep running after shutdown starts. It fits
/// inside the kill budgets of `launchd` and `systemd`.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_millis(750);

/// Most requests served at once before new ones receive `503`.
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 48;

/// Largest accepted `POST /mcp` body, in bytes.
pub const DEFAULT_BODY_LIMIT: usize = 4 * 1024 * 1024;

const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// Rewrites a request path before it is logged, for example to hide tokens
/// embedded in URLs.
pub type PathRedactor = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// Service identity and front-door settings for [`router`] and
/// [`router_with_mcp`].
#[derive(Clone)]
pub struct HttpConfig {
    service: String,
    version: String,
    public_origin: Option<PublicOrigin>,
    same_origin: bool,
    extra_hosts: Vec<String>,
    request_timeout: Duration,
    max_concurrent_requests: usize,
    body_limit: usize,
    redact_path: Option<PathRedactor>,
    logo: Option<Bytes>,
    health: Option<MethodRouter>,
    routes: Router,
    #[cfg(feature = "auth")]
    auth: Option<crate::auth::ResourceServer>,
    #[cfg(feature = "events")]
    events: Option<Arc<dyn crate::events::EventsBackend>>,
}

#[derive(Clone, Debug)]
struct PublicOrigin {
    origin: String,
    host: String,
}

/// Invalid HTTP configuration.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("service must contain a non-whitespace character")]
    EmptyService,
    #[error("version must contain a non-whitespace character")]
    EmptyVersion,
    #[error("public base URL must be an http(s) origin without a path, query, or user info")]
    InvalidPublicBaseUrl,
    #[error("auth requires a public base URL to name the protected resource")]
    AuthRequiresPublicBaseUrl,
    #[error("the same-origin check requires a public base URL to compare against")]
    SameOriginRequiresPublicBaseUrl,
    #[error("events require auth so each subscription has a principal")]
    EventsRequireAuth,
}

impl HttpConfig {
    /// Creates the health endpoint's service identity with default limits and
    /// a loopback-only `Host` allowlist.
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

        Ok(Self {
            service,
            version,
            public_origin: None,
            same_origin: false,
            extra_hosts: Vec::new(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            body_limit: DEFAULT_BODY_LIMIT,
            redact_path: None,
            logo: None,
            health: None,
            routes: Router::new(),
            #[cfg(feature = "auth")]
            auth: None,
            #[cfg(feature = "events")]
            events: None,
        })
    }

    /// Sets the public origin, such as `https://tidal.example.com`. Its host
    /// joins the loopback hosts in the `Host` allowlist, and auth derives the
    /// protected resource `<origin>/mcp` from it.
    ///
    /// # Errors
    ///
    /// Returns an error unless `url` is an `http` or `https` origin with no
    /// path, query, or user info.
    pub fn with_public_base_url(mut self, url: impl AsRef<str>) -> Result<Self, ConfigError> {
        self.public_origin =
            Some(PublicOrigin::parse(url.as_ref()).ok_or(ConfigError::InvalidPublicBaseUrl)?);
        Ok(self)
    }

    /// Admits more `Host` header names, compared case-insensitively and
    /// without the port.
    #[must_use]
    pub fn with_allowed_hosts(
        mut self,
        hosts: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.extra_hosts
            .extend(hosts.into_iter().map(|host| normalize_host(&host.into())));
        self
    }

    /// Answers `403` to a request on any route, public ones included, when one
    /// of its `Origin` headers differs from the public origin. Requests without
    /// an `Origin` header pass, since non-browser clients rarely send one.
    ///
    /// Do not combine this with hosted widget assets. MCP hosts load them from
    /// their own origin, so the check blocks them. Inline the widget instead.
    ///
    /// The comparison is exact. Give [`Self::with_public_base_url`] the origin
    /// as browsers send it, without a default port.
    ///
    /// # Errors
    ///
    /// Returns an error unless [`Self::with_public_base_url`] ran first.
    pub fn with_same_origin(mut self) -> Result<Self, ConfigError> {
        if self.public_origin.is_none() {
            return Err(ConfigError::SameOriginRequiresPublicBaseUrl);
        }

        self.same_origin = true;
        Ok(self)
    }

    /// Sets the body-inclusive deadline for each request.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Sets how many requests may run at once. Values below 1 are raised to 1.
    #[must_use]
    pub fn with_max_concurrent_requests(mut self, limit: usize) -> Self {
        self.max_concurrent_requests = limit.max(1);
        self
    }

    /// Sets the largest accepted `POST /mcp` body in bytes. Larger bodies
    /// receive `413 Payload Too Large`.
    #[must_use]
    pub fn with_body_limit(mut self, bytes: usize) -> Self {
        self.body_limit = bytes;
        self
    }

    /// Rewrites each request path before it reaches the request log.
    #[must_use]
    pub fn with_path_redactor(
        mut self,
        redact: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> Self {
        self.redact_path = Some(Arc::new(redact));
        self
    }

    /// Serves `bytes` as `GET /logo.png`.
    #[must_use]
    pub fn with_logo(mut self, bytes: impl Into<Bytes>) -> Self {
        self.logo = Some(bytes.into());
        self
    }

    /// Replaces the `GET /healthz` handler, so a service can check its own
    /// dependencies and choose the status and body. The route stays public and
    /// behind the front door.
    ///
    /// ```
    /// use axum::{Json, http::StatusCode};
    /// use mcp_kit::http::HttpConfig;
    /// use serde_json::json;
    ///
    /// let config = HttpConfig::new("my-server", "1.0.0")?.with_health(|| async {
    ///     (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"ok": false})))
    /// });
    /// # Ok::<(), mcp_kit::http::ConfigError>(())
    /// ```
    #[must_use]
    pub fn with_health<T: 'static>(mut self, handler: impl Handler<T, ()>) -> Self {
        self.health = Some(get(handler));
        self
    }

    /// Adds caller-owned routes behind the same front door as `/mcp`.
    #[must_use]
    pub fn merge(mut self, routes: Router) -> Self {
        self.routes = self.routes.merge(routes);
        self
    }

    /// Protects `/mcp` with bearer tokens and serves RFC 9728 metadata.
    ///
    /// # Errors
    ///
    /// Returns an error unless [`Self::with_public_base_url`] ran first.
    #[cfg(feature = "auth")]
    pub fn with_auth(mut self, auth: crate::auth::ResourceServer) -> Result<Self, ConfigError> {
        if self.public_origin.is_none() {
            return Err(ConfigError::AuthRequiresPublicBaseUrl);
        }

        self.auth = Some(auth);
        Ok(self)
    }

    /// Answers `2026-07-28` MCP Events methods on `/mcp` from `backend`, after
    /// the bearer check.
    ///
    /// # Errors
    ///
    /// Returns an error unless [`Self::with_auth`] ran first, because every
    /// subscription belongs to an authenticated principal.
    #[cfg(feature = "events")]
    pub fn with_events(
        mut self,
        backend: impl crate::events::EventsBackend,
    ) -> Result<Self, ConfigError> {
        if self.auth.is_none() {
            return Err(ConfigError::EventsRequireAuth);
        }

        self.events = Some(Arc::new(backend));
        Ok(self)
    }

    /// The protected resource URI, `<public base URL>/mcp`, for use as the
    /// token audience.
    #[must_use]
    pub fn resource_url(&self) -> Option<String> {
        self.public_origin
            .as_ref()
            .map(|public| format!("{}/mcp", public.origin))
    }

    fn allowed_hosts(&self) -> Vec<String> {
        let mut hosts: Vec<String> = LOOPBACK_HOSTS.iter().map(|&host| host.to_owned()).collect();
        hosts.extend(self.public_origin.iter().map(|origin| origin.host.clone()));
        hosts.extend(self.extra_hosts.iter().cloned());
        hosts.sort_unstable();
        hosts.dedup();
        hosts
    }
}

impl fmt::Debug for HttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpConfig")
            .field("service", &self.service)
            .field("version", &self.version)
            .field(
                "public_base_url",
                &self.public_origin.as_ref().map(|origin| &origin.origin),
            )
            .field("same_origin", &self.same_origin)
            .field("allowed_hosts", &self.allowed_hosts())
            .field("request_timeout", &self.request_timeout)
            .field("max_concurrent_requests", &self.max_concurrent_requests)
            .field("body_limit", &self.body_limit)
            .finish_non_exhaustive()
    }
}

impl PublicOrigin {
    fn parse(url: &str) -> Option<Self> {
        let uri: Uri = url.parse().ok()?;
        let scheme = uri.scheme_str()?.to_ascii_lowercase();
        let authority = uri.authority()?;

        if !matches!(scheme.as_str(), "http" | "https")
            || authority.as_str().contains('@')
            || !matches!(uri.path(), "" | "/")
            || uri.query().is_some()
        {
            return None;
        }

        Some(Self {
            origin: format!("{scheme}://{}", authority.as_str().to_ascii_lowercase()),
            host: normalize_host(authority.host()),
        })
    }
}

#[derive(Serialize)]
struct Health {
    ok: bool,
    service: String,
    version: String,
}

/// State shared by the front-door middleware.
struct FrontDoor {
    allowed_hosts: Vec<String>,
    allowed_origin: Option<String>,
    permits: Arc<Semaphore>,
    request_timeout: Duration,
    redact_path: Option<PathRedactor>,
}

/// Builds a router with `POST /mcp`, `GET /healthz`, and any configured auth,
/// logo, and caller routes behind the shared front door.
///
/// The factory supplies an rmcp handler for each stateless request. rmcp
/// prefers JSON for ordinary request-response calls and checks the same `Host`
/// allowlist as the front door.
pub fn router<S: ServerHandler>(
    config: HttpConfig,
    make_handler: impl Fn() -> io::Result<S> + Send + Sync + 'static,
) -> Router {
    let transport = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts(config.allowed_hosts())
        .with_max_request_body_bytes(config.body_limit);
    let mcp = StreamableHttpService::new(
        make_handler,
        Arc::<NeverSessionManager>::default(),
        transport,
    );

    assemble(config, post_service(mcp))
}

/// Builds the same router as [`router`] around a caller-supplied `/mcp` route,
/// for servers that need their own rmcp transport settings, such as sessions.
///
/// Auth, Events, and the front door wrap every method of `mcp`. Requests that
/// reach it have passed the `Host` allowlist and the bearer check, and their
/// bodies are buffered up to [`HttpConfig::with_body_limit`]. The caller ties
/// session IDs to principals, in a layer on `mcp` so `GET` and `DELETE` are
/// covered.
///
/// [`HttpConfig::with_request_timeout`] also ends event streams, and each open
/// stream counts toward [`HttpConfig::with_max_concurrent_requests`].
///
/// ```
/// use std::sync::Arc;
///
/// use axum::{Router, routing::any_service};
/// use mcp_kit::http::{self, HttpConfig};
/// use rmcp::{
///     ServerHandler,
///     transport::streamable_http_server::{
///         StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
///     },
/// };
///
/// fn app<S: ServerHandler>(config: HttpConfig, handler: S) -> Router
/// where
///     S: Clone + Sync,
/// {
///     // The front door has already checked `Host` against the config, while
///     // rmcp alone admits only loopback names.
///     let transport = StreamableHttpServerConfig::default().disable_allowed_hosts();
///     let mcp = StreamableHttpService::new(
///         move || Ok(handler.clone()),
///         Arc::<LocalSessionManager>::default(),
///         transport,
///     );
///
///     http::router_with_mcp(config, any_service(mcp))
/// }
/// ```
pub fn router_with_mcp(config: HttpConfig, mcp: MethodRouter) -> Router {
    let mcp = mcp.layer(middleware::from_fn_with_state(
        config.body_limit,
        limit_body,
    ));

    assemble(config, mcp)
}

/// Wraps the `/mcp` route with Events and auth, adds the public routes, and
/// puts everything behind the front door.
fn assemble(config: HttpConfig, mcp: MethodRouter) -> Router {
    let allowed_hosts = config.allowed_hosts();
    let allowed_origin = config
        .public_origin
        .as_ref()
        .filter(|_| config.same_origin)
        .map(|public| public.origin.clone());
    let mut app = Router::new().route("/mcp", mcp);

    // Route layers wrap only the routes present when they are added, so events
    // runs inside auth and neither touches the public routes merged below.
    #[cfg(feature = "events")]
    if let Some(backend) = config.events {
        app = crate::events::intercept(app, backend, config.body_limit);
    }

    #[cfg(feature = "auth")]
    if let (Some(auth), Some(public)) = (config.auth, &config.public_origin) {
        app = auth.protect(app, &public.origin);
    }

    let health = config.health.unwrap_or_else(|| {
        let health = Arc::new(Health {
            ok: true,
            service: config.service,
            version: config.version,
        });
        get(move || async move { Json(health) })
    });
    app = app.route("/healthz", health);

    if let Some(logo) = config.logo {
        app = app.route("/logo.png", get(move || async move { logo_response(logo) }));
    }

    let front = Arc::new(FrontDoor {
        allowed_hosts,
        allowed_origin,
        permits: Arc::new(Semaphore::new(config.max_concurrent_requests)),
        request_timeout: config.request_timeout,
        redact_path: config.redact_path,
    });

    app.merge(config.routes)
        .layer(middleware::from_fn_with_state(front.clone(), limit))
        .layer(middleware::from_fn_with_state(front.clone(), check_origin))
        .layer(middleware::from_fn_with_state(front.clone(), check_host))
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn_with_state(front, log_request))
}

fn logo_response(logo: Bytes) -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        logo,
    )
        .into_response()
}

/// Logs each request's method, redacted path, status, latency, and `cf-ray`.
async fn log_request(
    State(front): State<Arc<FrontDoor>>,
    request: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = request.method().clone();
    let raw_path = request.uri().path();
    let path = front
        .redact_path
        .as_ref()
        .map_or_else(|| raw_path.to_owned(), |redact| redact(raw_path));
    let cf_ray = request
        .headers()
        .get("cf-ray")
        .and_then(|value| value.to_str().ok())
        .filter(|ray| {
            ray.len() <= 64 && ray.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .map(str::to_owned);

    let response = next.run(request).await;

    tracing::info!(
        method = %method,
        path = %path,
        status = response.status().as_u16(),
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        cf_ray = cf_ray.as_deref(),
        "http request"
    );
    response
}

/// Adds `nosniff` and `no-referrer`, and `no-store` unless the route chose its
/// own cache policy.
async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

/// Rejects requests whose `Host` is not the public host, a loopback name, or
/// an extra allowed host, guarding against DNS rebinding.
async fn check_host(State(front): State<Arc<FrontDoor>>, request: Request, next: Next) -> Response {
    let host = match request.headers().get(header::HOST) {
        Some(value) => value
            .to_str()
            .ok()
            .and_then(|value| value.parse::<Authority>().ok())
            .map(|authority| normalize_host(authority.host())),
        None => request
            .uri()
            .authority()
            .map(|authority| normalize_host(authority.host())),
    };

    let Some(host) = host else {
        return (StatusCode::BAD_REQUEST, "Bad Request: invalid Host header").into_response();
    };
    if !front.allowed_hosts.contains(&host) {
        tracing::warn!(%host, "rejected request with disallowed Host header");
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: Host header is not allowed",
        )
            .into_response();
    }

    next.run(request).await
}

/// Rejects requests with an `Origin` other than the public origin when
/// [`HttpConfig::with_same_origin`] is on.
async fn check_origin(
    State(front): State<Arc<FrontDoor>>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(allowed) = &front.allowed_origin
        && request
            .headers()
            .get_all(header::ORIGIN)
            .iter()
            .any(|origin| origin != allowed.as_str())
    {
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: Origin header is not allowed",
        )
            .into_response();
    }

    next.run(request).await
}

/// Caps in-flight requests and ends each response at the request deadline,
/// streamed body included.
async fn limit(State(front): State<Arc<FrontDoor>>, request: Request, next: Next) -> Response {
    let Ok(permit) = front.permits.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "1")],
            Json(json!({"error": "server_busy"})),
        )
            .into_response();
    };

    let deadline = Instant::now() + front.request_timeout;

    let Ok(response) = tokio::time::timeout_at(deadline, next.run(request)).await else {
        return (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({"error": "request_timeout"})),
        )
            .into_response();
    };

    response.map(|body| {
        Body::new(BudgetedBody {
            inner: body,
            deadline: Box::pin(tokio::time::sleep_until(deadline)),
            _permit: permit,
        })
    })
}

/// Buffers a request body for a caller-supplied `/mcp` route and answers `413`
/// when it exceeds the limit. [`router`] leaves this to rmcp.
async fn limit_body(State(limit): State<usize>, request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, limit).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };

    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

/// A response body that holds its concurrency permit until it finishes and
/// ends at the request deadline.
struct BudgetedBody {
    inner: Body,
    deadline: Pin<Box<Sleep>>,
    _permit: OwnedSemaphorePermit,
}

impl HttpBody for BudgetedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }

        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Names the MCP client behind a request for a log line: `"openai"`, `"grok"`,
/// or `"other"`.
///
/// It looks for `openai`, then `grok`, anywhere in the `User-Agent`, ignoring
/// case, so it covers `openai-mcp/` and `grok-connectors-manager/`. Clients
/// choose their own `User-Agent`, so never use the label for access control.
#[must_use]
pub fn client_label(headers: &HeaderMap) -> &'static str {
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();

    ["openai", "grok"]
        .into_iter()
        .find(|name| agent.contains(name))
        .unwrap_or("other")
}

fn normalize_host(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

/// Serves a bound TCP listener until `shutdown` is cancelled, then stops
/// accepting connections and lets in-flight requests finish for at most
/// `drain_timeout`.
///
/// Accepted sockets use `TCP_NODELAY` so streamed events are not held back by
/// Nagle's algorithm.
///
/// # Errors
///
/// Returns any I/O error reported by the HTTP server.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    shutdown: CancellationToken,
    drain_timeout: Duration,
) -> io::Result<()> {
    let listener = listener.tap_io(|tcp| {
        if let Err(error) = tcp.set_nodelay(true) {
            tracing::warn!(%error, "could not set TCP_NODELAY");
        }
    });
    let server = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown.clone().cancelled_owned())
        .into_future();

    tokio::select! {
        result = server => result,
        () = async {
            shutdown.cancelled().await;
            tokio::time::sleep(drain_timeout).await;
        } => {
            tracing::warn!("open connections outlived the shutdown drain");
            Ok(())
        }
    }
}

/// Serves until `SIGINT` or `SIGTERM` (Ctrl-C off Unix), then drains like
/// [`serve`].
///
/// # Errors
///
/// Returns an error if the signal handlers cannot be installed or the HTTP
/// server fails.
pub async fn serve_until_signal(
    listener: TcpListener,
    router: Router,
    drain_timeout: Duration,
) -> io::Result<()> {
    let signal = shutdown_signal()?;
    let shutdown = CancellationToken::new();
    let server = serve(listener, router, shutdown.clone(), drain_timeout);
    tokio::pin!(server);

    tokio::select! {
        result = &mut server => return result,
        () = signal => tracing::info!("shutdown signal received"),
    }

    shutdown.cancel();
    server.await
}

#[cfg(unix)]
fn shutdown_signal() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;

    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
}

#[cfg(not(unix))]
fn shutdown_signal() -> io::Result<impl Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}
