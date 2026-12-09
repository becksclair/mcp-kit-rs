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
        self, EventDescriptor, EventsBackend, EventsError, SIGNATURE_HEADER, SubscribeParams,
        Subscription, UnsubscribeParams,
    },
    http::{self, HttpConfig},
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
const WEBHOOK_SECRET: &str = "whsec_test";

struct EventsServer;

impl ServerHandler for EventsServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(events::advertise(
            ServerCapabilities::builder().enable_tools().build(),
        ))
    }
}

/// Records subscriptions by subject after the webhook passes verification.
#[derive(Clone, Default)]
struct Backend {
    client: Client,
    subscriptions: Arc<Mutex<Vec<(String, String, String)>>>,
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
                payload_schema: json!({"type": "object", "properties": {"title": {"type": "string"}}}),
            }])
        })
    }

    fn subscribe<'a>(
        &'a self,
        request: &'a Parts,
        params: SubscribeParams,
    ) -> BoxFuture<'a, Result<Subscription, EventsError>> {
        Box::pin(async move {
            events::send_verification_echo(
                &self.client,
                &params.url,
                "sub-1",
                params.secret.as_bytes(),
            )
            .await
            .map_err(|error| EventsError::new(-32000, error.to_string()))?;
            self.subscriptions
                .lock()
                .unwrap()
                .push((subject(request), params.name, params.url));

            Ok(Subscription {
                id: "sub-1".into(),
                refresh_before: "2026-12-11T00:00:00Z".into(),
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
            self.subscriptions
                .lock()
                .unwrap()
                .retain(|(owner, name, url)| {
                    !(*owner == subject && *name == params.name && *url == params.url)
                });

            Ok(())
        })
    }
}

/// A subscriber webhook that checks the signature and echoes the challenge,
/// or echoes a wrong one on `/wrong`.
async fn webhook(
    State(verified): State<Arc<Mutex<Vec<Value>>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let signature = headers[SIGNATURE_HEADER].to_str().unwrap();

    if !events::verify(WEBHOOK_SECRET.as_bytes(), &body, signature) {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let challenge: Value = serde_json::from_slice(&body).unwrap();
    verified.lock().unwrap().push(challenge.clone());
    Json(json!({"challenge": challenge["challenge"]})).into_response()
}

async fn wrong_echo() -> Json<Value> {
    Json(json!({"challenge": "not-it"}))
}

struct Harness {
    base: String,
    hooks: String,
    backend: Backend,
    verified: Arc<Mutex<Vec<Value>>>,
    client: Client,
}

async fn start() -> Harness {
    let verified = Arc::new(Mutex::new(Vec::new()));
    let hooks = Router::new()
        .route("/hook", post(webhook))
        .route("/wrong", post(wrong_echo))
        .with_state(verified.clone());
    let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hooks_base = format!("http://{}", hook_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(hook_listener, hooks).await });

    let backend = Backend {
        client: Client::builder().no_proxy().build().unwrap(),
        ..Backend::default()
    };
    let verifier = StaticTokenVerifier::new().with_token(
        TOKEN,
        AuthContext {
            subject: "listener".into(),
            ..AuthContext::default()
        },
    );
    let config = HttpConfig::new("events-mcp", "1.0.0")
        .unwrap()
        .with_public_base_url("https://events.example.com")
        .unwrap()
        .with_auth(ResourceServer::new("https://auth.example.com", verifier))
        .unwrap()
        .with_events(backend.clone());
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
        hooks: hooks_base,
        backend,
        verified,
        client: Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap(),
    }
}

impl Harness {
    async fn rpc(
        &self,
        method: &str,
        params: Value,
        extra: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let mut request = self
            .client
            .post(format!("{}/mcp", self.base))
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", events::PROTOCOL_VERSION)
            .bearer_auth(TOKEN)
            .json(&json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}));

        if !extra.iter().any(|(name, _)| *name == "mcp-method") {
            request = request.header("mcp-method", method);
        }

        for (name, value) in extra {
            request = request.header(*name, *value);
        }

        let response = request.send().await.unwrap();
        (
            response.status(),
            response.json().await.unwrap_or(Value::Null),
        )
    }

    fn subscribe_params(&self, path: &str) -> Value {
        json!({
            "name": "track.played",
            "arguments": {"room": "kitchen"},
            "delivery": {
                "mode": "webhook",
                "url": format!("{}{path}", self.hooks),
                "secret": WEBHOOK_SECRET,
            },
            "ttlMs": 60_000,
        })
    }
}

#[tokio::test]
async fn lists_subscribes_with_a_verified_webhook_and_unsubscribes() {
    let harness = start().await;

    let (status, listed) = harness.rpc("events/list", json!({}), &[]).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["id"], 7);
    assert_eq!(listed["result"]["events"][0]["name"], "track.played");
    assert_eq!(
        listed["result"]["events"][0]["payloadSchema"]["properties"]["title"]["type"],
        "string"
    );

    let (status, subscribed) = harness
        .rpc(
            "events/subscribe",
            harness.subscribe_params("/hook"),
            &[("mcp-name", "track.played")],
        )
        .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        subscribed["result"],
        json!({
            "resultType": "complete",
            "id": "sub-1",
            "refreshBefore": "2026-12-11T00:00:00Z",
            "cursor": null,
            "truncated": false,
        })
    );
    let verified = harness.verified.lock().unwrap().clone();

    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0]["type"], "verification");
    assert_eq!(verified[0]["subscriptionId"], "sub-1");
    assert_eq!(verified[0]["challenge"].as_str().unwrap().len(), 48);
    assert_eq!(
        *harness.backend.subscriptions.lock().unwrap(),
        [(
            "listener".to_owned(),
            "track.played".to_owned(),
            format!("{}/hook", harness.hooks)
        )]
    );

    let (status, unsubscribed) = harness
        .rpc(
            "events/unsubscribe",
            json!({
                "name": "track.played",
                "delivery": {"url": format!("{}/hook", harness.hooks)},
            }),
            &[],
        )
        .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(unsubscribed["result"], json!({}));
    assert!(harness.backend.subscriptions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rejects_invalid_subscriptions_as_json_rpc_errors() {
    let harness = start().await;
    let mut missing_secret = harness.subscribe_params("/hook");
    missing_secret["delivery"]["secret"] = json!("");
    let mut relative_url = harness.subscribe_params("/hook");
    relative_url["delivery"]["url"] = json!("/hook");
    let cases = [
        (
            harness.subscribe_params("/hook"),
            vec![("mcp-name", "other.event")],
            -32043,
        ),
        (missing_secret, vec![], -32602),
        (relative_url, vec![], -32602),
        (harness.subscribe_params("/wrong"), vec![], -32000),
    ];

    for (params, headers, code) in cases {
        let (status, answer) = harness.rpc("events/subscribe", params, &headers).await;

        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["error"]["code"], code, "{answer}");
        assert!(answer.get("result").is_none(), "{answer}");
    }

    assert!(harness.backend.subscriptions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn requires_a_matching_mcp_method_header() {
    let harness = start().await;

    let (status, answer) = harness
        .rpc("events/list", json!({}), &[("mcp-method", "tools/list")])
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(answer["error"]["code"], -32020);
    assert_eq!(answer["id"], 7);
}

#[tokio::test]
async fn requires_a_bearer_token_before_answering_events() {
    let harness = start().await;

    let response = harness
        .client
        .post(format!("{}/mcp", harness.base))
        .header("mcp-protocol-version", events::PROTOCOL_VERSION)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "events/list", "params": {}}))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn leaves_server_discover_to_rmcp_with_the_events_capability() {
    let harness = start().await;

    let params = json!({
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": events::PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    });

    let (status, discovered) = harness.rpc("server/discover", params, &[]).await;

    assert_eq!(status, StatusCode::OK, "{discovered}");
    assert_eq!(
        discovered["result"]["capabilities"]["events"],
        json!({}),
        "{discovered}"
    );
    assert!(discovered["result"]["capabilities"]["tools"].is_object());
}

#[test]
fn signs_and_verifies_webhook_bodies() {
    let signature = events::sign(b"secret", b"{\"a\":1}");

    assert!(signature.starts_with("sha256="));
    assert_eq!(signature.len(), "sha256=".len() + 64);
    assert!(events::verify(b"secret", b"{\"a\":1}", &signature));
    assert!(!events::verify(b"secret", b"{\"a\":2}", &signature));
    assert!(!events::verify(b"other", b"{\"a\":1}", &signature));
    assert!(!events::verify(b"secret", b"{\"a\":1}", "sha256=00"));
}
