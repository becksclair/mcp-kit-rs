use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, request::Parts},
    response::{IntoResponse, Response},
    routing::post,
};
use mcp_kit::{
    BoxFuture,
    auth::{AuthContext, ResourceServer, StaticTokenVerifier},
    events::{
        self, EchoError, EventDescriptor, EventsBackend, EventsError, SUBSCRIPTION_ID_HEADER,
        SubscribeParams, Subscription, TtlRequest, UnsubscribeParams, WebhookEgress, WebhookSecret,
    },
    http::{self, ConfigError, HttpConfig},
};
use reqwest::Client;
use rmcp::{
    ServerHandler,
    model::{ServerCapabilities, ServerConfig},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "mcpk_events";
// The Standard Webhooks specification's published test vector.
const VECTOR_SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const VECTOR_ID: &str = "msg_p5jXN8AQM9LWM0D4loKWxJek";
const VECTOR_TIMESTAMP: u64 = 1_614_265_330;
const VECTOR_BODY: &[u8] = br#"{"test": 2432232314}"#;
const VECTOR_SIGNATURE: &str = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";

struct EventsServer;

impl ServerHandler for EventsServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(events::advertise(
            ServerCapabilities::builder().enable_tools().build(),
        ))
    }
}

/// A subscription as the backend saw it.
#[derive(Debug, PartialEq)]
struct Recorded {
    subject: String,
    name: String,
    url: String,
    cursor: Option<String>,
    ttl: TtlRequest,
}

#[derive(Clone, Default)]
struct Backend {
    subscriptions: Arc<Mutex<Vec<Recorded>>>,
}

fn subject(parts: &Parts) -> String {
    parts
        .extensions
        .get::<AuthContext>()
        .expect("events run after the bearer gate")
        .subject
        .clone()
}

impl EventsBackend for Backend {
    fn list<'a>(
        &'a self,
        _request: &'a Parts,
    ) -> BoxFuture<'a, Result<Vec<EventDescriptor>, EventsError>> {
        Box::pin(async {
            Ok(vec![EventDescriptor {
                name: "track.played".into(),
                description: "A track started playing".into(),
                delivery: vec!["webhook".into()],
                input_schema: json!({"type": "object"}),
                payload_schema: json!({"type": "object"}),
            }])
        })
    }

    fn subscribe<'a>(
        &'a self,
        request: &'a Parts,
        params: SubscribeParams,
    ) -> BoxFuture<'a, Result<Subscription, EventsError>> {
        Box::pin(async move {
            self.subscriptions.lock().unwrap().push(Recorded {
                subject: subject(request),
                name: params.name,
                url: params.url,
                cursor: params.cursor,
                ttl: params.ttl,
            });

            Ok(Subscription {
                id: "sub_1".into(),
                refresh_before: Some("2026-12-11T00:00:00Z".into()),
                ..Subscription::default()
            })
        })
    }

    fn unsubscribe<'a>(
        &'a self,
        request: &'a Parts,
        params: UnsubscribeParams,
    ) -> BoxFuture<'a, Result<(), EventsError>> {
        Box::pin(async move {
            let subject = subject(request);
            self.subscriptions.lock().unwrap().retain(|recorded| {
                !(recorded.subject == subject
                    && recorded.name == params.name
                    && recorded.url == params.url)
            });

            Ok(())
        })
    }
}

fn auth() -> ResourceServer {
    let verifier = StaticTokenVerifier::new().with_token(
        TOKEN,
        AuthContext {
            subject: "listener".into(),
            ..AuthContext::default()
        },
    );

    ResourceServer::new("https://auth.example.com", verifier)
}

struct Harness {
    base: String,
    backend: Backend,
    client: Client,
}

async fn start() -> Harness {
    let backend = Backend::default();
    let config = HttpConfig::new("events-mcp", "1.0.0")
        .unwrap()
        .with_public_base_url("https://events.example.com")
        .unwrap()
        .with_auth(auth())
        .unwrap()
        .with_events(backend.clone())
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(http::serve(
        listener,
        http::router(config, || Ok(EventsServer)),
        CancellationToken::new(),
        Duration::from_secs(1),
    ));

    Harness {
        base,
        backend,
        client: Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap(),
    }
}

impl Harness {
    /// Sends a `2026-07-28` request with the routing headers a conforming
    /// client sets, unless `headers` overrides them.
    async fn rpc(
        &self,
        method: &str,
        params: Value,
        headers: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let mut request = self
            .client
            .post(format!("{}/mcp", self.base))
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", events::PROTOCOL_VERSION)
            .bearer_auth(TOKEN)
            .json(&json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}));

        if !headers.iter().any(|(name, _)| *name == "mcp-method") {
            request = request.header("mcp-method", method);
        }

        if let Some(name) = params["name"].as_str()
            && !headers.iter().any(|(header, _)| *header == "mcp-name")
        {
            request = request.header("mcp-name", name);
        }

        for (name, value) in headers {
            if !value.is_empty() {
                request = request.header(*name, *value);
            }
        }

        let response = request.send().await.unwrap();
        (
            response.status(),
            response.json().await.unwrap_or(Value::Null),
        )
    }
}

fn subscribe_params() -> Value {
    json!({
        "name": "track.played",
        "arguments": {"room": "kitchen"},
        "delivery": {
            "mode": "webhook",
            "url": "https://hooks.example.com/mcp",
            "secret": VECTOR_SECRET,
        },
        "cursor": "cursor-9",
        "ttlMs": null,
    })
}

#[tokio::test]
async fn lists_subscribes_and_unsubscribes_per_principal() {
    let harness = start().await;

    let (status, listed) = harness.rpc("events/list", json!({}), &[]).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["id"], 7);
    assert_eq!(listed["result"]["resultType"], "complete");
    assert_eq!(listed["result"]["events"][0]["name"], "track.played");
    assert_eq!(
        listed["result"]["events"][0]["payloadSchema"],
        json!({"type": "object"})
    );

    let (status, subscribed) = harness
        .rpc("events/subscribe", subscribe_params(), &[])
        .await;

    assert_eq!(status, StatusCode::OK, "{subscribed}");
    assert_eq!(
        subscribed["result"],
        json!({
            "resultType": "complete",
            "id": "sub_1",
            "refreshBefore": "2026-12-11T00:00:00Z",
            "cursor": null,
            "truncated": false,
        })
    );
    assert_eq!(
        *harness.backend.subscriptions.lock().unwrap(),
        [Recorded {
            subject: "listener".into(),
            name: "track.played".into(),
            url: "https://hooks.example.com/mcp".into(),
            cursor: Some("cursor-9".into()),
            ttl: TtlRequest::NoExpiry,
        }]
    );

    let (status, unsubscribed) = harness
        .rpc(
            "events/unsubscribe",
            json!({
                "name": "track.played",
                "arguments": {"room": "kitchen"},
                "delivery": {"url": "https://hooks.example.com/mcp"},
            }),
            &[("mcp-name", "=?base64?dHJhY2sucGxheWVk?=")],
        )
        .await;

    assert_eq!(status, StatusCode::OK, "{unsubscribed}");
    assert_eq!(unsubscribed["result"], json!({"resultType": "complete"}));
    assert!(harness.backend.subscriptions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rejects_invalid_subscriptions_with_invalid_params() {
    let harness = start().await;
    let mut cases = Vec::new();

    for (field, value) in [
        ("url", json!("http://hooks.example.com/mcp")),
        ("url", json!("/mcp")),
        ("secret", json!("not-a-secret")),
        ("secret", json!("whsec_c2hvcnQ=")),
        ("mode", json!("poll")),
    ] {
        let mut params = subscribe_params();
        params["delivery"][field] = value;
        cases.push(params);
    }

    for params in cases {
        let (status, answer) = harness.rpc("events/subscribe", params, &[]).await;

        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["error"]["code"], -32602, "{answer}");
    }

    assert!(harness.backend.subscriptions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rejects_missing_or_mismatched_routing_headers_with_400() {
    let harness = start().await;
    let cases = [
        ("events/list", vec![("mcp-method", "events/subscribe")]),
        ("events/subscribe", vec![("mcp-name", "")]),
        ("events/subscribe", vec![("mcp-name", "other.event")]),
    ];

    for (method, headers) in cases {
        let (status, answer) = harness.rpc(method, subscribe_params(), &headers).await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {headers:?}");
        assert_eq!(answer["error"]["code"], -32020, "{answer}");
        assert_eq!(answer["id"], 7);
    }
}

#[tokio::test]
async fn requires_a_bearer_token_before_answering_events() {
    let harness = start().await;

    let response = harness
        .client
        .post(format!("{}/mcp", harness.base))
        .header("mcp-protocol-version", events::PROTOCOL_VERSION)
        .header("mcp-method", "events/list")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "events/list", "params": {}}))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn refuses_events_without_auth() {
    let error = HttpConfig::new("events-mcp", "1.0.0")
        .unwrap()
        .with_events(Backend::default())
        .unwrap_err();

    assert_eq!(error, ConfigError::EventsRequireAuth);
}

#[tokio::test]
async fn leaves_server_discover_to_rmcp_with_the_events_extension() {
    let harness = start().await;
    let params = json!({
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": events::PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    });

    let (status, discovered) = harness.rpc("server/discover", params, &[]).await;

    assert_eq!(status, StatusCode::OK, "{discovered}");
    let capabilities = &discovered["result"]["capabilities"];

    assert_eq!(
        capabilities["extensions"][events::EXTENSION_ID],
        json!({}),
        "{discovered}"
    );
    assert!(capabilities["tools"].is_object());
}

#[test]
fn signs_and_verifies_the_standard_webhooks_test_vector() {
    let secret = WebhookSecret::parse(VECTOR_SECRET).unwrap();

    assert_eq!(
        events::sign(&secret, VECTOR_ID, VECTOR_TIMESTAMP, VECTOR_BODY),
        VECTOR_SIGNATURE
    );
    assert!(events::verify(
        &secret,
        VECTOR_ID,
        VECTOR_TIMESTAMP,
        VECTOR_BODY,
        &format!("v1a,other {VECTOR_SIGNATURE}")
    ));
    assert!(!events::verify(
        &secret,
        VECTOR_ID,
        VECTOR_TIMESTAMP + 1,
        VECTOR_BODY,
        VECTOR_SIGNATURE
    ));
    assert!(!events::verify(
        &secret,
        VECTOR_ID,
        VECTOR_TIMESTAMP,
        b"{}",
        VECTOR_SIGNATURE
    ));
    assert!(WebhookSecret::parse("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").is_none());
}

/// What the receiver saw on its verification POST.
#[derive(Clone, Default)]
struct Receiver {
    seen: Arc<Mutex<Vec<(String, Value)>>>,
}

/// Verifies a Standard Webhooks POST, then echoes the challenge, a wrong
/// challenge, or an oversized body, redirects, or stalls depending on the path.
async fn receive(
    State(receiver): State<Receiver>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let text = |name: &str| headers[name].to_str().unwrap().to_owned();
    let secret = WebhookSecret::parse(VECTOR_SECRET).unwrap();
    let timestamp: u64 = text("webhook-timestamp").parse().unwrap();

    if !events::verify(
        &secret,
        &text("webhook-id"),
        timestamp,
        &body,
        &text("webhook-signature"),
    ) {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let envelope: Value = serde_json::from_slice(&body).unwrap();
    receiver
        .seen
        .lock()
        .unwrap()
        .push((text(SUBSCRIPTION_ID_HEADER), envelope.clone()));

    match uri.path() {
        "/wrong" => Json(json!({"challenge": "not-it"})).into_response(),
        "/huge" => Json(json!({"challenge": envelope["challenge"], "pad": "x".repeat(8192)}))
            .into_response(),
        "/redirect" => (StatusCode::TEMPORARY_REDIRECT, [("location", "/hook")]).into_response(),
        "/stall" => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            StatusCode::NO_CONTENT.into_response()
        }
        _ => Json(json!({"challenge": envelope["challenge"]})).into_response(),
    }
}

async fn start_receiver() -> (String, Receiver) {
    let receiver = Receiver::default();
    let app = Router::new()
        .route("/{*path}", post(receive))
        .with_state(receiver.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });

    (base, receiver)
}

#[tokio::test]
async fn verification_echo_signs_with_standard_webhooks_and_checks_the_echo() {
    let (base, receiver) = start_receiver().await;
    let secret = WebhookSecret::parse(VECTOR_SECRET).unwrap();
    let echo = |path: &str| {
        let url = format!("{base}{path}");
        let secret = secret.clone();
        async move {
            events::send_verification_echo(&url, "sub_1", &secret, WebhookEgress::AllowPrivate)
                .await
        }
    };

    echo("/hook").await.unwrap();
    let seen = receiver.seen.lock().unwrap().clone();

    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "sub_1");
    assert_eq!(seen[0].1["type"], "verification");
    assert_eq!(seen[0].1["challenge"].as_str().unwrap().len(), 48);

    for path in ["/wrong", "/huge", "/redirect"] {
        let error = echo(path).await.unwrap_err();

        assert_eq!(error.reason(), "challenge_failed", "{path}: {error}");
    }

    assert_eq!(
        receiver.seen.lock().unwrap().len(),
        4,
        "the redirect is never followed"
    );
    assert_eq!(echo("/stall").await.unwrap_err().reason(), "timeout");
}

#[tokio::test]
async fn verification_echo_refuses_private_addresses_and_plain_http_by_default() {
    let (base, receiver) = start_receiver().await;
    let secret = WebhookSecret::parse(VECTOR_SECRET).unwrap();

    for url in [
        format!("{base}/hook"),
        "https://127.0.0.1/hook".to_owned(),
        "https://[::1]/hook".to_owned(),
        "https://10.1.2.3/hook".to_owned(),
        "https://[::ffff:192.168.1.1]/hook".to_owned(),
        "https://[fc00::1]/hook".to_owned(),
        "https://[2001::1]/hook".to_owned(),
        "https://[2001:db8::1]/hook".to_owned(),
        "https://[2002:c0a8:101::1]/hook".to_owned(),
        "https://[64:ff9b::a00:1]/hook".to_owned(),
        "https://192.0.0.8/hook".to_owned(),
        "https://192.88.99.1/hook".to_owned(),
    ] {
        let error =
            events::send_verification_echo(&url, "sub_1", &secret, WebhookEgress::PublicOnly)
                .await
                .unwrap_err();
        let rpc = EventsError::from(error);

        assert_eq!(rpc.code, -32602, "{url}");
    }

    assert!(receiver.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn verification_echo_reports_an_unresolvable_host_as_a_callback_error() {
    let secret = WebhookSecret::parse(VECTOR_SECRET).unwrap();
    let error = events::send_verification_echo(
        "https://mcp-kit-echo.invalid/hook",
        "sub_1",
        &secret,
        WebhookEgress::PublicOnly,
    )
    .await
    .unwrap_err();
    let rpc = EventsError::from(error);

    assert_eq!(rpc.code, -32027);
    assert_eq!(rpc.data, Some(json!({"reason": "connection_refused"})));
}

#[test]
fn exports_a_webhook_secret_that_parses_back() {
    let secret = WebhookSecret::parse(VECTOR_SECRET).unwrap();
    let exported = secret.expose();

    assert_eq!(exported.as_str(), VECTOR_SECRET);
    assert_eq!(
        events::sign(
            &WebhookSecret::parse(&exported).unwrap(),
            VECTOR_ID,
            VECTOR_TIMESTAMP,
            VECTOR_BODY
        ),
        VECTOR_SIGNATURE
    );
}

#[test]
fn reports_echo_failures_as_callback_errors_without_details() {
    let error = EventsError::from(EchoError::ChallengeFailed);

    assert_eq!(error.code, -32027);
    assert_eq!(error.data, Some(json!({"reason": "challenge_failed"})));
    assert_eq!(
        EventsError::from(EchoError::Status(StatusCode::BAD_GATEWAY)).data,
        Some(json!({"reason": "http_5xx"}))
    );
    assert_eq!(
        EventsError::from(EchoError::Timeout).data,
        Some(json!({"reason": "timeout"}))
    );
}
