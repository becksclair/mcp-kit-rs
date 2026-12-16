//! Runs rmcp's session transport behind the kit's auth, Events, and front door.

use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Bytes,
    http::request::Parts,
    routing::{any_service, get},
};
use mcp_kit::{
    BoxFuture,
    auth::{AuthContext, ResourceServer, StaticTokenVerifier},
    events::{
        self, EventDescriptor, EventsBackend, EventsError, SubscribeParams, Subscription,
        UnsubscribeParams,
    },
    http::{self, HttpConfig},
};
use reqwest::{Body, Client, Method, RequestBuilder, StatusCode, header};
use rmcp::{
    ClientLifecycleMode, ClientServiceExt, RoleClient, ServerHandler,
    handler::server::tool::Extension,
    model::{
        CallToolRequestParams, ClientConfig, ProtocolVersion, ServerCapabilities, ServerConfig,
    },
    service::RunningService,
    tool, tool_handler, tool_router,
    transport::{
        StreamableHttpClientTransport,
        streamable_http_client::StreamableHttpClientTransportConfig,
        streamable_http_server::{
            StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
        },
    },
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "mcpk_sessions";
const PUBLIC_HOST: &str = "mcp.example.com";
const METADATA_URL: &str = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp";
const BODY_LIMIT: usize = 2048;

/// One value per rmcp service instance, so its call count reveals whether
/// requests share a session.
#[derive(Default)]
struct Counter {
    calls: AtomicUsize,
}

#[tool_router]
impl Counter {
    #[tool(description = "Count calls in this session and name the caller")]
    async fn count(&self, Extension(parts): Extension<Parts>) -> String {
        let caller = parts
            .extensions
            .get::<AuthContext>()
            .expect("tools run after the bearer gate");
        let calls = self.calls.fetch_add(1, Ordering::Relaxed) + 1;

        format!("{}:{calls}", caller.subject)
    }
}

#[tool_handler]
impl ServerHandler for Counter {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(events::advertise(
            ServerCapabilities::builder().enable_tools().build(),
        ))
    }
}

struct OneEvent;

impl EventsBackend for OneEvent {
    fn list<'a>(
        &'a self,
        _request: &'a Parts,
    ) -> BoxFuture<'a, Result<Vec<EventDescriptor>, EventsError>> {
        Box::pin(async {
            Ok(vec![EventDescriptor {
                name: "demo.changed".into(),
                description: "Something changed".into(),
                delivery: vec!["webhook".into()],
                input_schema: json!({"type": "object"}),
                payload_schema: json!({"type": "object"}),
            }])
        })
    }

    fn subscribe<'a>(
        &'a self,
        _request: &'a Parts,
        _params: SubscribeParams,
    ) -> BoxFuture<'a, Result<Subscription, EventsError>> {
        Box::pin(async { Ok(Subscription::default()) })
    }

    fn unsubscribe<'a>(
        &'a self,
        _request: &'a Parts,
        _params: UnsubscribeParams,
    ) -> BoxFuture<'a, Result<(), EventsError>> {
        Box::pin(async { Ok(()) })
    }
}

struct Harness {
    base: String,
    client: Client,
}

/// Serves rmcp's default transport, which keeps sessions for older protocols
/// and answers `2026-07-28` without them.
async fn start(adjust: impl FnOnce(HttpConfig) -> HttpConfig) -> Harness {
    let verifier = StaticTokenVerifier::new().with_token(
        TOKEN,
        AuthContext {
            subject: "tester".into(),
            ..AuthContext::default()
        },
    );
    let config = HttpConfig::new("session-mcp", "1.0.0")
        .unwrap()
        .with_public_base_url(format!("https://{PUBLIC_HOST}"))
        .unwrap()
        .with_auth(ResourceServer::new("https://auth.example.com", verifier))
        .unwrap()
        .with_events(OneEvent)
        .unwrap()
        .with_body_limit(BODY_LIMIT)
        .with_logo(&b"\x89PNG fake"[..])
        .merge(Router::new().route("/ui/app.js", get(|| async { "export {};" })));
    let mcp = StreamableHttpService::new(
        || Ok(Counter::default()),
        Arc::<LocalSessionManager>::default(),
        StreamableHttpServerConfig::default().disable_allowed_hosts(),
    );
    let router = http::router_with_mcp(adjust(config), any_service(mcp));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(http::serve(
        listener,
        router,
        CancellationToken::new(),
        Duration::from_secs(1),
    ));

    Harness {
        base,
        client: Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap(),
    }
}

impl Harness {
    fn mcp(&self, method: Method) -> RequestBuilder {
        self.client
            .request(method, format!("{}/mcp", self.base))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(
                "mcp-protocol-version",
                ProtocolVersion::LATEST_WITH_INITIALIZE.as_str(),
            )
    }

    /// Starts a session over plain HTTP and returns its ID.
    async fn open_session(&self) -> String {
        let response = self
            .mcp(Method::POST)
            .bearer_auth(TOKEN)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": ProtocolVersion::LATEST_WITH_INITIALIZE.as_str(),
                    "capabilities": {},
                    "clientInfo": {"name": "raw", "version": "1.0"}
                }
            }))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let session = response.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        response.bytes().await.unwrap();

        let ready = self
            .mcp(Method::POST)
            .bearer_auth(TOKEN)
            .header("mcp-session-id", &session)
            .json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .send()
            .await
            .unwrap();

        assert_eq!(ready.status(), StatusCode::ACCEPTED);

        session
    }

    async fn connect(
        &self,
        lifecycle: ClientLifecycleMode,
    ) -> RunningService<RoleClient, ClientConfig> {
        let config = StreamableHttpClientTransportConfig::with_uri(format!("{}/mcp", self.base))
            .auth_header(TOKEN);
        let transport = StreamableHttpClientTransport::with_client(self.client.clone(), config);

        ClientConfig::default()
            .serve_with_lifecycle(transport, lifecycle)
            .await
            .unwrap()
    }
}

async fn count(client: &RunningService<RoleClient, ClientConfig>) -> String {
    let result = client
        .call_tool(CallToolRequestParams::new("count"))
        .await
        .unwrap();

    result.content[0].as_text().unwrap().text.clone()
}

#[tokio::test]
async fn rmcp_clients_use_sessions_and_stateless_calls_on_one_route() {
    let harness = start(|config| config).await;

    let first = harness.connect(ClientLifecycleMode::Initialize).await;
    let second = harness.connect(ClientLifecycleMode::Initialize).await;

    assert_eq!(first.list_all_tools().await.unwrap()[0].name, "count");
    assert_eq!(count(&first).await, "tester:1");
    assert_eq!(count(&first).await, "tester:2");
    assert_eq!(count(&second).await, "tester:1");

    let stateless = harness
        .connect(ClientLifecycleMode::Discover {
            preferred_versions: vec![ProtocolVersion::V_2026_07_28],
        })
        .await;

    assert_eq!(stateless.list_all_tools().await.unwrap()[0].name, "count");
    assert_eq!(count(&stateless).await, "tester:1");
    assert_eq!(count(&stateless).await, "tester:1");
    assert_eq!(count(&first).await, "tester:3");

    for client in [first, second, stateless] {
        client.cancel().await.unwrap();
    }
}

#[tokio::test]
async fn every_session_method_passes_auth_and_the_front_door() {
    let harness = start(|config| config).await;
    let session = harness.open_session().await;

    for method in [Method::GET, Method::POST, Method::DELETE] {
        let anonymous = harness
            .mcp(method.clone())
            .header("mcp-session-id", &session)
            .send()
            .await
            .unwrap();

        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "{method}");
        assert_eq!(
            anonymous.headers()[header::WWW_AUTHENTICATE],
            format!("Bearer resource_metadata=\"{METADATA_URL}\""),
            "{method}"
        );
        assert_eq!(
            anonymous.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );

        let rebound = harness
            .mcp(method.clone())
            .bearer_auth(TOKEN)
            .header(header::HOST, "evil.example.com")
            .send()
            .await
            .unwrap();

        assert_eq!(rebound.status(), StatusCode::FORBIDDEN, "{method}");
    }

    let listed = harness
        .mcp(Method::POST)
        .bearer_auth(TOKEN)
        .header(header::HOST, PUBLIC_HOST)
        .header("mcp-session-id", &session)
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}))
        .send()
        .await
        .unwrap();

    assert_eq!(listed.status(), StatusCode::OK);
    assert!(listed.text().await.unwrap().contains("\"name\":\"count\""));

    let closed = harness
        .mcp(Method::DELETE)
        .bearer_auth(TOKEN)
        .header("mcp-session-id", &session)
        .send()
        .await
        .unwrap();

    assert!(closed.status().is_success(), "{}", closed.status());

    let gone = harness
        .mcp(Method::POST)
        .bearer_auth(TOKEN)
        .header("mcp-session-id", &session)
        .json(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}))
        .send()
        .await
        .unwrap();

    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn events_discovery_and_public_routes_surround_a_custom_mcp_route() {
    let harness = start(|config| config).await;

    let events: Value = harness
        .client
        .post(format!("{}/mcp", harness.base))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-protocol-version", events::PROTOCOL_VERSION)
        .header("mcp-method", "events/list")
        .bearer_auth(TOKEN)
        .json(&json!({"jsonrpc": "2.0", "id": 7, "method": "events/list", "params": {}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(events["result"]["events"][0]["name"], "demo.changed");

    for (path, expected) in [
        (
            "/healthz",
            r#"{"ok":true,"service":"session-mcp","version":"1.0.0"}"#,
        ),
        ("/ui/app.js", "export {};"),
    ] {
        let response = harness
            .client
            .get(format!("{}{path}", harness.base))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(response.text().await.unwrap(), expected, "{path}");
    }

    let logo = harness
        .client
        .get(format!("{}/logo.png", harness.base))
        .send()
        .await
        .unwrap();

    assert_eq!(logo.status(), StatusCode::OK);

    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let metadata: Value = harness
            .client
            .get(format!("{}{path}", harness.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(metadata["resource"], "https://mcp.example.com/mcp");
    }
}

#[tokio::test]
async fn enforces_the_body_limit_after_auth() {
    let harness = start(|config| config).await;
    let oversized = "x".repeat(BODY_LIMIT + 1);
    let chunks = [oversized.clone()].map(|chunk| Ok::<_, Infallible>(Bytes::from(chunk)));
    let chunked = Body::wrap_stream(futures_util::stream::iter(chunks));

    for body in [Body::from(oversized.clone()), chunked] {
        let response = harness
            .mcp(Method::POST)
            .bearer_auth(TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    let anonymous = harness
        .mcp(Method::POST)
        .header(header::CONTENT_TYPE, "application/json")
        .body(oversized)
        .send()
        .await
        .unwrap();

    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn event_streams_hold_a_request_slot_until_the_deadline_and_sessions_survive() {
    let deadline = Duration::from_millis(500);
    let harness = start(|config| {
        config
            .with_request_timeout(deadline)
            .with_max_concurrent_requests(1)
    })
    .await;
    let session = harness.open_session().await;

    let started = Instant::now();
    let stream = harness
        .mcp(Method::GET)
        .bearer_auth(TOKEN)
        .header("mcp-session-id", &session)
        .send()
        .await
        .unwrap();

    assert_eq!(stream.status(), StatusCode::OK);
    assert_eq!(stream.headers()[header::CONTENT_TYPE], "text/event-stream");

    let busy = harness
        .client
        .get(format!("{}/healthz", harness.base))
        .send()
        .await
        .unwrap();

    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);

    stream.bytes().await.unwrap();

    assert!(started.elapsed() >= deadline);

    let listed = harness
        .mcp(Method::POST)
        .bearer_auth(TOKEN)
        .header("mcp-session-id", &session)
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}))
        .send()
        .await
        .unwrap();

    assert_eq!(listed.status(), StatusCode::OK);
}
