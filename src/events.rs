//! `2026-07-28` MCP Events over webhooks.
//!
//! [`HttpConfig::with_events`](crate::http::HttpConfig::with_events) answers
//! `events/list`, `events/subscribe`, and `events/unsubscribe` on `/mcp` from a
//! caller-owned [`EventsBackend`], after any bearer check. rmcp keeps answering
//! `server/discover`; advertise the capability there with [`advertise`].
//!
//! Webhook deliveries carry an HMAC-SHA256 signature in
//! [`SIGNATURE_HEADER`]. Call [`send_verification_echo`] from
//! [`EventsBackend::subscribe`] to prove the subscriber controls its URL
//! before activating the subscription.

use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{Method, StatusCode, Uri, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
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

/// Header carrying `sha256=<hex HMAC>` of a webhook body.
pub const SIGNATURE_HEADER: &str = "x-mcp-signature-256";

const INVALID_PARAMS: i64 = -32602;
const HEADER_MISMATCH: i64 = -32020;
const NAME_MISMATCH: i64 = -32043;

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

/// A validated `events/subscribe` request.
#[derive(Debug)]
pub struct SubscribeParams {
    pub name: String,
    pub arguments: Map<String, Value>,
    /// The subscriber's webhook URL.
    pub url: String,
    /// The HMAC key for signing deliveries to `url`.
    pub secret: Zeroizing<String>,
    /// Requested subscription lifetime in milliseconds.
    pub ttl_ms: Option<u64>,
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
    pub id: String,
    /// RFC 3339 time by which the client must subscribe again.
    pub refresh_before: String,
    pub cursor: Option<String>,
    pub truncated: bool,
}

/// A JSON-RPC error returned to the client.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("{message} ({code})")]
pub struct EventsError {
    pub code: i64,
    pub message: String,
}

impl EventsError {
    /// An error with a JSON-RPC `code`.
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// A `-32602 Invalid params` error.
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(INVALID_PARAMS, message)
    }
}

/// Stores subscriptions. Each call receives the HTTP request parts, which hold
/// the [`AuthContext`](crate::auth::AuthContext) when auth is on.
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

/// Adds the `events` capability that rmcp reports from `server/discover`.
#[must_use]
pub fn advertise(mut capabilities: ServerCapabilities) -> ServerCapabilities {
    capabilities.extra.insert("events".into(), json!({}));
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

/// Answers `2026-07-28` Events requests and passes everything else to rmcp
/// unchanged.
async fn answer_events(
    State(interceptor): State<Arc<Interceptor>>,
    request: Request,
    next: Next,
) -> Response {
    let events_version = request
        .headers()
        .get("mcp-protocol-version")
        .is_some_and(|version| version.as_bytes() == PROTOCOL_VERSION.as_bytes());

    if request.method() != Method::POST || !events_version {
        return next.run(request).await;
    }

    let (parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, interceptor.body_limit).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };

    let rpc = serde_json::from_slice::<Value>(&bytes).unwrap_or_default();
    let method = rpc["method"].as_str().unwrap_or_default();

    if !matches!(
        method,
        "events/list" | "events/subscribe" | "events/unsubscribe"
    ) {
        return next
            .run(Request::from_parts(parts, Body::from(bytes)))
            .await;
    }

    let id = rpc.get("id").cloned().unwrap_or(Value::Null);

    // Match rmcp's SEP-2243 rule: routers may act on Mcp-Method alone.
    if parts
        .headers
        .get("mcp-method")
        .map(|value| value.as_bytes())
        != Some(method.as_bytes())
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": HEADER_MISMATCH,
                    "message": "Mcp-Method header must match the body method",
                },
            })),
        )
            .into_response();
    }

    let answer = match dispatch(&*interceptor.backend, &parts, method, &rpc["params"]).await {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(error) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": error.code, "message": error.message},
        }),
    };

    Json(answer).into_response()
}

async fn dispatch(
    backend: &dyn EventsBackend,
    parts: &Parts,
    method: &str,
    params: &Value,
) -> Result<Value, EventsError> {
    if method == "events/list" {
        let events = backend.list(parts).await?;
        return Ok(json!({"events": events}));
    }

    let name = params["name"].as_str().unwrap_or_default().to_owned();

    if parts
        .headers
        .get("mcp-name")
        .is_some_and(|header| header.as_bytes() != name.as_bytes())
    {
        return Err(EventsError::new(
            NAME_MISMATCH,
            "Mcp-Name header does not match event name",
        ));
    }

    let delivery = &params["delivery"];
    let url = delivery["url"].as_str().unwrap_or_default().to_owned();

    if name.is_empty() || !is_http_url(&url) {
        return Err(EventsError::invalid_params(
            "event name and a valid delivery.url are required",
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
        return Ok(json!({}));
    }

    let secret = delivery["secret"].as_str().unwrap_or_default();

    if delivery["mode"] != "webhook" || secret.is_empty() {
        return Err(EventsError::invalid_params(
            "delivery requires mode \"webhook\", url, and secret",
        ));
    }

    let subscription = backend
        .subscribe(
            parts,
            SubscribeParams {
                name,
                arguments,
                url,
                secret: Zeroizing::new(secret.to_owned()),
                ttl_ms: params["ttlMs"].as_u64(),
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

fn is_http_url(url: &str) -> bool {
    url.parse::<Uri>().is_ok_and(|uri| {
        matches!(uri.scheme_str(), Some("http" | "https")) && uri.authority().is_some()
    })
}

/// Signs a webhook body as `sha256=<hex HMAC-SHA256>`.
#[must_use]
pub fn sign(secret: &[u8], body: &[u8]) -> String {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(body);

    format!("sha256={}", hex(&mac.finalize().into_bytes()))
}

/// Checks a [`SIGNATURE_HEADER`] value in constant time.
#[must_use]
pub fn verify(secret: &[u8], body: &[u8], signature: &str) -> bool {
    sign(secret, body)
        .as_bytes()
        .ct_eq(signature.as_bytes())
        .into()
}

/// Why a webhook did not pass verification.
#[derive(Debug, Error)]
pub enum EchoError {
    #[error("webhook request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("webhook answered {0}")]
    Status(StatusCode),
    #[error("webhook did not echo the challenge")]
    WrongChallenge,
    #[error("no randomness for the challenge: {0}")]
    Random(String),
}

/// Posts a signed `verification` challenge to `url` and requires a `2xx`
/// answer whose JSON body echoes the challenge. The request times out after
/// 5 seconds.
///
/// # Errors
///
/// Returns an error if the request fails, the status is not `2xx`, or the
/// challenge is missing from the answer.
pub async fn send_verification_echo(
    client: &reqwest::Client,
    url: &str,
    subscription_id: &str,
    secret: &[u8],
) -> Result<(), EchoError> {
    let mut nonce = [0_u8; 24];
    getrandom::fill(&mut nonce).map_err(|error| EchoError::Random(error.to_string()))?;
    let challenge = hex(&nonce);
    let body = json!({
        "type": "verification",
        "subscriptionId": subscription_id,
        "challenge": challenge,
    })
    .to_string();

    let response = client
        .post(url)
        .timeout(Duration::from_secs(5))
        .header(header::CONTENT_TYPE, "application/json")
        .header(SIGNATURE_HEADER, sign(secret, body.as_bytes()))
        .body(body)
        .send()
        .await?;

    if !response.status().is_success() {
        return Err(EchoError::Status(response.status()));
    }

    let echoed: Value = response.json().await?;

    if echoed["challenge"] != challenge.as_str() {
        return Err(EchoError::WrongChallenge);
    }

    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
