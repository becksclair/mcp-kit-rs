//! The `io.modelcontextprotocol/events` extension ([SEP-3415]) for `2026-07-28`
//! servers, with webhook delivery.
//!
//! [`HttpConfig::with_events`](crate::http::HttpConfig::with_events) answers
//! `events/list`, `events/subscribe`, and `events/unsubscribe` on `/mcp` from a
//! caller-owned [`EventsBackend`], after the bearer check. rmcp keeps answering
//! `server/discover`; declare the extension there with [`advertise`].
//!
//! Webhook bodies are signed with the Standard Webhooks scheme ([`sign`],
//! [`verify`]). Call [`send_verification_echo`] from
//! [`EventsBackend::subscribe`] before activating delivery to a new URL.
//!
//! [SEP-3415]: https://github.com/modelcontextprotocol/ext-events/blob/main/specification/beta/events/events.mdx

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, Uri, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use base64::prelude::{BASE64_STANDARD, Engine};
use hmac::{Hmac, KeyInit, Mac};
use rmcp::model::ServerCapabilities;
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::BoxFuture;

/// The protocol version that carries MCP Events.
pub const PROTOCOL_VERSION: &str = "2026-07-28";

/// The extension's key in `capabilities.extensions`.
pub const EXTENSION_ID: &str = "io.modelcontextprotocol/events";

/// Header naming the subscription on every webhook POST.
pub const SUBSCRIPTION_ID_HEADER: &str = "x-mcp-subscription-id";

const INVALID_PARAMS: i64 = -32602;
const HEADER_MISMATCH: i64 = -32020;
const NOT_FOUND: i64 = -32023;
const FORBIDDEN: i64 = -32024;
const CALLBACK_ENDPOINT_ERROR: i64 = -32027;

const EVENTS_METHODS: [&str; 3] = ["events/list", "events/subscribe", "events/unsubscribe"];
const ECHO_TIMEOUT: Duration = Duration::from_secs(5);
const ECHO_BODY_LIMIT: usize = 4 * 1024;

/// An event a client may subscribe to, as listed by `events/list`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventDescriptor {
    pub name: String,
    pub description: String,
    /// Supported delivery modes, such as `["webhook"]`.
    pub delivery: Vec<String>,
    /// JSON Schema for the subscription arguments.
    pub input_schema: Value,
    /// JSON Schema for each delivered payload.
    pub payload_schema: Value,
}

/// A Standard Webhooks signing secret, held as its decoded key bytes.
#[derive(Clone)]
pub struct WebhookSecret(Zeroizing<Vec<u8>>);

impl WebhookSecret {
    /// Parses `whsec_` followed by base64 of 24 to 64 bytes.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let key = Zeroizing::new(BASE64_STANDARD.decode(value.strip_prefix("whsec_")?).ok()?);

        (24..=64).contains(&key.len()).then(|| Self(key))
    }

    /// The `whsec_` form that [`WebhookSecret::parse`] accepts, for a backend
    /// that persists subscriptions.
    #[must_use]
    pub fn expose(&self) -> Zeroizing<String> {
        // Sized up front so no reallocation leaves an unwiped copy behind.
        let mut exported = Zeroizing::new(String::with_capacity(6 + self.0.len().div_ceil(3) * 4));
        exported.push_str("whsec_");
        BASE64_STANDARD.encode_string(&*self.0, &mut exported);

        exported
    }
}

impl std::fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WebhookSecret(..)")
    }
}

/// The subscription lifetime the client suggested with `ttlMs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TtlRequest {
    /// `ttlMs` was omitted: use the server default.
    Default,
    /// `ttlMs: null`: the client asks for no expiry.
    NoExpiry,
    /// A suggested lifetime in milliseconds.
    Millis(u64),
}

/// A validated `events/subscribe` request.
#[derive(Debug)]
pub struct SubscribeParams {
    pub name: String,
    pub arguments: Map<String, Value>,
    /// The subscriber's `https` webhook URL.
    pub url: String,
    /// The key for signing deliveries to `url`.
    pub secret: WebhookSecret,
    /// Where delivery should start; `None` means from now.
    pub cursor: Option<String>,
    pub ttl: TtlRequest,
}

/// A validated `events/unsubscribe` request.
#[derive(Clone, Debug)]
pub struct UnsubscribeParams {
    pub name: String,
    pub arguments: Map<String, Value>,
    pub url: String,
}

/// An active subscription returned by `events/subscribe`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Subscription {
    /// A handle derived from `(principal, url, name, arguments)`.
    pub id: String,
    /// ISO 8601 time by which the client must subscribe again, or `None` for
    /// no expiry.
    pub refresh_before: Option<String>,
    pub cursor: Option<String>,
    pub truncated: bool,
}

/// A JSON-RPC error returned to the client.
#[derive(Clone, Debug, Error, PartialEq)]
#[error("{message} ({code})")]
pub struct EventsError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl EventsError {
    /// An error with a JSON-RPC `code`.
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// `InvalidParams` (`-32602`).
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(INVALID_PARAMS, message)
    }

    /// `NotFound` (`-32023`), such as an unknown event or subscription.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(NOT_FOUND, message)
    }

    /// `Forbidden` (`-32024`).
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(FORBIDDEN, message)
    }
}

/// Stores subscriptions. Each call receives the HTTP request parts, whose
/// extensions always hold the caller's
/// [`AuthContext`](crate::auth::AuthContext): the subscription principal.
pub trait EventsBackend: Send + Sync + 'static {
    /// Lists the events available to this caller.
    fn list<'a>(
        &'a self,
        request: &'a Parts,
    ) -> BoxFuture<'a, Result<Vec<EventDescriptor>, EventsError>>;

    /// Creates or refreshes a webhook subscription.
    fn subscribe<'a>(
        &'a self,
        request: &'a Parts,
        params: SubscribeParams,
    ) -> BoxFuture<'a, Result<Subscription, EventsError>>;

    /// Removes a webhook subscription.
    fn unsubscribe<'a>(
        &'a self,
        request: &'a Parts,
        params: UnsubscribeParams,
    ) -> BoxFuture<'a, Result<(), EventsError>>;
}

/// Declares the extension in the capabilities rmcp reports from
/// `server/discover`.
#[must_use]
pub fn advertise(mut capabilities: ServerCapabilities) -> ServerCapabilities {
    capabilities
        .extensions
        .get_or_insert_default()
        .insert(EXTENSION_ID.into(), Map::new());
    capabilities
}

struct Interceptor {
    backend: Arc<dyn EventsBackend>,
    body_limit: usize,
}

pub(crate) fn intercept(
    router: Router,
    backend: Arc<dyn EventsBackend>,
    body_limit: usize,
) -> Router {
    let interceptor = Arc::new(Interceptor {
        backend,
        body_limit,
    });

    router.route_layer(middleware::from_fn_with_state(interceptor, answer_events))
}

/// Answers `2026-07-28` Events requests, routed by `Mcp-Method`, and passes
/// everything else to rmcp without reading the body.
async fn answer_events(
    State(interceptor): State<Arc<Interceptor>>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let events_version = headers
        .get("mcp-protocol-version")
        .is_some_and(|version| version.as_bytes() == PROTOCOL_VERSION.as_bytes());
    let routed = header_text(headers, "mcp-method")
        .filter(|method| EVENTS_METHODS.contains(method))
        .map(str::to_owned);

    let (Some(routed), true) = (routed, events_version && request.method() == Method::POST) else {
        return next.run(request).await;
    };

    let (parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, interceptor.body_limit).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };

    let rpc = serde_json::from_slice::<Value>(&bytes).unwrap_or_default();
    let id = rpc.get("id").cloned().unwrap_or(Value::Null);
    let params = &rpc["params"];

    if rpc["method"] != routed.as_str() {
        return header_mismatch(&id, "Mcp-Method header must match the body method");
    }
    if routed != "events/list" && mcp_name(&parts.headers).as_deref() != params["name"].as_str() {
        return header_mismatch(&id, "Mcp-Name header must match params.name");
    }

    let answer = match dispatch(&*interceptor.backend, &parts, &routed, params).await {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(error) => {
            let mut body = json!({"code": error.code, "message": error.message});

            if let Some(data) = error.data {
                body["data"] = data;
            }

            json!({"jsonrpc": "2.0", "id": id, "error": body})
        }
    };

    Json(answer).into_response()
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// Reads `Mcp-Name`, decoding the `=?base64?...?=` sentinel form.
fn mcp_name(headers: &HeaderMap) -> Option<String> {
    let value = header_text(headers, "mcp-name")?;

    match value
        .strip_prefix("=?base64?")
        .and_then(|inner| inner.strip_suffix("?="))
    {
        Some(encoded) => String::from_utf8(BASE64_STANDARD.decode(encoded).ok()?).ok(),
        None => Some(value.to_owned()),
    }
}

fn header_mismatch(id: &Value, message: &str) -> Response {
    let answer = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": HEADER_MISMATCH, "message": message},
    });

    (StatusCode::BAD_REQUEST, Json(answer)).into_response()
}

async fn dispatch(
    backend: &dyn EventsBackend,
    parts: &Parts,
    method: &str,
    params: &Value,
) -> Result<Value, EventsError> {
    if method == "events/list" {
        let events = backend.list(parts).await?;
        return Ok(json!({"resultType": "complete", "events": events}));
    }

    let name = params["name"].as_str().unwrap_or_default().to_owned();
    let delivery = &params["delivery"];
    let url = delivery["url"].as_str().unwrap_or_default().to_owned();

    if name.is_empty() {
        return Err(EventsError::invalid_params("params.name is required"));
    }
    if !is_https_url(&url) {
        return Err(EventsError::invalid_params(
            "delivery.url must be an https URL",
        ));
    }

    let arguments = params["arguments"].as_object().cloned().unwrap_or_default();

    if method == "events/unsubscribe" {
        backend
            .unsubscribe(
                parts,
                UnsubscribeParams {
                    name,
                    arguments,
                    url,
                },
            )
            .await?;
        return Ok(json!({"resultType": "complete"}));
    }

    if delivery["mode"] != "webhook" {
        return Err(EventsError::invalid_params(
            "delivery.mode must be \"webhook\"",
        ));
    }

    let secret = delivery["secret"]
        .as_str()
        .and_then(WebhookSecret::parse)
        .ok_or_else(|| {
            EventsError::invalid_params(
                "delivery.secret must be whsec_ followed by base64 of 24 to 64 bytes",
            )
        })?;
    let ttl = match params.get("ttlMs") {
        None => TtlRequest::Default,
        Some(Value::Null) => TtlRequest::NoExpiry,
        Some(ttl) => TtlRequest::Millis(
            ttl.as_u64()
                .ok_or_else(|| EventsError::invalid_params("ttlMs must be a whole number"))?,
        ),
    };

    let subscription = backend
        .subscribe(
            parts,
            SubscribeParams {
                name,
                arguments,
                url,
                secret,
                cursor: params["cursor"].as_str().map(str::to_owned),
                ttl,
            },
        )
        .await?;

    Ok(json!({
        "resultType": "complete",
        "id": subscription.id,
        "refreshBefore": subscription.refresh_before,
        "cursor": subscription.cursor,
        "truncated": subscription.truncated,
    }))
}

fn is_https_url(url: &str) -> bool {
    url.parse::<Uri>()
        .is_ok_and(|uri| uri.scheme_str() == Some("https") && uri.authority().is_some())
}

/// Signs a webhook as Standard Webhooks `v1,<base64 HMAC-SHA256>` over
/// `<webhook_id>.<timestamp>.<body>`.
#[must_use]
pub fn sign(secret: &WebhookSecret, webhook_id: &str, timestamp: u64, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&secret.0)
        .expect("HMAC accepts keys of any length");
    mac.update(format!("{webhook_id}.{timestamp}.").as_bytes());
    mac.update(body);

    format!("v1,{}", BASE64_STANDARD.encode(mac.finalize().into_bytes()))
}

/// Checks a `webhook-signature` header, which may list several
/// space-separated signatures, in constant time. Callers should also reject
/// timestamps more than five minutes old.
#[must_use]
pub fn verify(
    secret: &WebhookSecret,
    webhook_id: &str,
    timestamp: u64,
    body: &[u8],
    signatures: &str,
) -> bool {
    let expected = sign(secret, webhook_id, timestamp, body);

    signatures
        .split_ascii_whitespace()
        .any(|signature| bool::from(expected.as_bytes().ct_eq(signature.as_bytes())))
}

/// Which addresses a webhook URL may resolve to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WebhookEgress {
    /// Only globally routable addresses. Use this in production.
    #[default]
    PublicOnly,
    /// Also loopback and private addresses, for local development.
    AllowPrivate,
}

/// Why a webhook endpoint did not pass verification.
#[derive(Debug, Error)]
pub enum EchoError {
    #[error("webhook URL is not a valid https URL")]
    InvalidUrl,
    #[error("webhook host resolves to a non-public address")]
    BlockedAddress,
    #[error("webhook host did not resolve")]
    Unresolved,
    #[error("webhook endpoint did not answer in time")]
    Timeout,
    #[error("webhook request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("webhook answered {0}")]
    Status(StatusCode),
    #[error("webhook did not echo the challenge")]
    ChallengeFailed,
    #[error("no randomness for the challenge")]
    Random,
}

impl EchoError {
    /// The spec's `lastError` category, safe to return to the client.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Status(status) if status.is_server_error() => "http_5xx",
            Self::Status(status) if status.is_client_error() => "http_4xx",
            Self::Request(_)
            | Self::InvalidUrl
            | Self::BlockedAddress
            | Self::Unresolved
            | Self::Random => "connection_refused",
            Self::Status(_) | Self::ChallengeFailed => "challenge_failed",
        }
    }
}

/// Maps an echo failure to `InvalidParams` for a disallowed URL, or else
/// `CallbackEndpointError` (`-32027`) carrying only the failure category.
impl From<EchoError> for EventsError {
    fn from(error: EchoError) -> Self {
        match error {
            EchoError::InvalidUrl | EchoError::BlockedAddress => {
                Self::invalid_params(error.to_string())
            }
            error => Self {
                code: CALLBACK_ENDPOINT_ERROR,
                message: "webhook endpoint verification failed".into(),
                data: Some(json!({"reason": error.reason()})),
            },
        }
    }
}

/// POSTs a signed `verification` envelope to `url` and requires a `2xx`
/// answer whose JSON body echoes the challenge.
///
/// The request resolves the host once, refuses non-public addresses under
/// [`WebhookEgress::PublicOnly`], connects only to the vetted addresses
/// without a proxy, never follows redirects, and reads at most 4 KiB of the
/// answer. Resolution, the request, and the answer share one 5-second
/// deadline. Plain `http` is accepted only with [`WebhookEgress::AllowPrivate`].
///
/// # Errors
///
/// Returns an error if the URL is not allowed, the request fails, the status
/// is not `2xx`, or the challenge is not echoed.
pub async fn send_verification_echo(
    url: &str,
    subscription_id: &str,
    secret: &WebhookSecret,
    egress: WebhookEgress,
) -> Result<(), EchoError> {
    tokio::time::timeout(ECHO_TIMEOUT, echo(url, subscription_id, secret, egress))
        .await
        .map_err(|_| EchoError::Timeout)?
}

async fn echo(
    url: &str,
    subscription_id: &str,
    secret: &WebhookSecret,
    egress: WebhookEgress,
) -> Result<(), EchoError> {
    let target = reqwest::Url::parse(url).map_err(|_| EchoError::InvalidUrl)?;
    let (Some(host), Some(port)) = (target.host_str(), target.port_or_known_default()) else {
        return Err(EchoError::InvalidUrl);
    };

    let insecure_allowed = egress == WebhookEgress::AllowPrivate && target.scheme() == "http";

    if target.scheme() != "https" && !insecure_allowed {
        return Err(EchoError::InvalidUrl);
    }

    let addresses = resolve(host, port).await?;

    if egress == WebhookEgress::PublicOnly
        && !addresses.iter().all(|address| is_public(address.ip()))
    {
        return Err(EchoError::BlockedAddress);
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve_to_addrs(host, &addresses)
        .build()?;
    let challenge = random_hex(24)?;
    let webhook_id = format!("msg_verification_{}", random_hex(16)?);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let body = json!({"type": "verification", "challenge": challenge}).to_string();

    let mut response = client
        .post(target)
        .header(header::CONTENT_TYPE, "application/json")
        .header("webhook-id", &webhook_id)
        .header("webhook-timestamp", timestamp.to_string())
        .header(
            "webhook-signature",
            sign(secret, &webhook_id, timestamp, body.as_bytes()),
        )
        .header(SUBSCRIPTION_ID_HEADER, subscription_id)
        .body(body)
        .send()
        .await?;

    if !response.status().is_success() {
        return Err(EchoError::Status(response.status()));
    }

    let mut answer = Vec::new();

    while let Some(chunk) = response.chunk().await? {
        if answer.len() + chunk.len() > ECHO_BODY_LIMIT {
            return Err(EchoError::ChallengeFailed);
        }

        answer.extend_from_slice(&chunk);
    }

    let echoed = serde_json::from_slice::<Value>(&answer).unwrap_or_default();
    let echoed = echoed["challenge"].as_str().unwrap_or_default();

    if !bool::from(echoed.as_bytes().ct_eq(challenge.as_bytes())) {
        return Err(EchoError::ChallengeFailed);
    }

    Ok(())
}

async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, EchoError> {
    let host = host.trim_start_matches('[').trim_end_matches(']');

    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| EchoError::Unresolved)?
        .collect();

    if addresses.is_empty() {
        return Err(EchoError::Unresolved);
    }

    Ok(addresses)
}

/// Whether `ip` is globally routable, per the IANA special-purpose registries.
/// IPv6 is allowlisted to global unicast `2000::/3`, minus the IETF protocol
/// block `2001::/23` (Teredo included), documentation `2001:db8::/32`, and
/// 6to4 `2002::/16`, which could tunnel to a private IPv4 address.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();

            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (b & 0xc0) == 64)
                || (a == 198 && (b & 0xfe) == 18)
                || (a, b, c) == (192, 0, 0)
                || (a, b, c) == (192, 88, 99))
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_public(IpAddr::V4(mapped));
            }

            let [first, second, ..] = ip.segments();

            (first & 0xe000) == 0x2000
                && !(first == 0x2001 && second < 0x0200)
                && !(first == 0x2001 && second == 0x0db8)
                && first != 0x2002
        }
    }
}

fn random_hex(bytes: usize) -> Result<String, EchoError> {
    let mut nonce = vec![0_u8; bytes];
    getrandom::fill(&mut nonce).map_err(|_| EchoError::Random)?;

    Ok(nonce.iter().map(|byte| format!("{byte:02x}")).collect())
}
