use std::{
    convert::Infallible,
    io::Write,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    routing::get,
};
use mcp_kit::http::{self, ConfigError, HttpConfig};
use reqwest::{
    Client, Method, StatusCode,
    header::{self, HeaderMap, HeaderValue},
};
use rmcp::{
    ServerHandler,
    model::{ProtocolVersion, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::{JoinHandle, yield_now},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Default)]
struct TestTools {
    started: Arc<Notify>,
    finish: Arc<Notify>,
}

#[tool_router]
impl TestTools {
    #[tool(description = "Reply with pong")]
    async fn ping(&self) -> String {
        self.started.notify_one();
        self.finish.notified().await;

        "pong".into()
    }
}

#[tool_handler]
impl ServerHandler for TestTools {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

struct Server {
    address: SocketAddr,
    base: String,
    shutdown: CancellationToken,
    task: JoinHandle<std::io::Result<()>>,
}

async fn start(router: Router) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(http::serve(
        listener,
        router,
        shutdown.clone(),
        Duration::from_secs(5),
    ));

    Server {
        address,
        base: format!("http://{address}"),
        shutdown,
        task,
    }
}

fn client() -> Client {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

fn mcp_request(client: &Client, base: &str) -> reqwest::RequestBuilder {
    client
        .post(format!("{base}/mcp"))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(
            "mcp-protocol-version",
            ProtocolVersion::LATEST_WITH_INITIALIZE.as_str(),
        )
}

fn tool_call(client: &Client, base: &str) -> reqwest::RequestBuilder {
    mcp_request(client, base).json(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "ping", "arguments": {}}
    }))
}

#[tokio::test]
async fn serves_health_and_stateless_mcp_over_tcp() {
    let config = HttpConfig::new("test-mcp", "1.2.3").unwrap();
    let tools = TestTools::default();
    let handler = tools.clone();
    let server = start(http::router(config, move || Ok(handler.clone()))).await;
    let client = client();

    let health = client
        .get(format!("{}/healthz", server.base))
        .send()
        .await
        .unwrap();

    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(health.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(health.headers()[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(health.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        health.json::<Value>().await.unwrap(),
        json!({"ok": true, "service": "test-mcp", "version": "1.2.3"})
    );

    let mcp_url = format!("{}/mcp", server.base);
    let protocol = ProtocolVersion::LATEST_WITH_INITIALIZE.as_str();
    let initialized = client
        .post(&mcp_url)
        .header(header::ACCEPT, "application/json, text/event-stream")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": protocol,
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "1.0"}
            }
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(initialized.status(), StatusCode::OK);
    assert!(initialized.headers().get("mcp-session-id").is_none());
    assert_eq!(initialized.headers()[header::CACHE_CONTROL], "no-store");
    let initialized: Value = initialized.json().await.unwrap();

    assert_eq!(initialized["id"], 1);
    assert_eq!(initialized["result"]["protocolVersion"], protocol);
    assert!(initialized["result"]["capabilities"]["tools"].is_object());

    let ready = mcp_request(&client, &server.base)
        .json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .send()
        .await
        .unwrap();

    assert_eq!(ready.status(), StatusCode::ACCEPTED);
    assert!(ready.bytes().await.unwrap().is_empty());

    let listed: Value = mcp_request(&client, &server.base)
        .json(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let advertised = listed["result"]["tools"].as_array().unwrap();

    assert_eq!(advertised.len(), 1);
    assert_eq!(advertised[0]["name"], "ping");

    for method in [Method::GET, Method::DELETE] {
        let response = client
            .request(method.clone(), &mcp_url)
            .send()
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method}"
        );
        assert_eq!(response.headers()[header::ALLOW], "POST", "{method}");
    }

    let pending = tokio::spawn(tool_call(&client, &server.base).send());
    timeout(Duration::from_secs(5), tools.started.notified())
        .await
        .unwrap();

    server.shutdown.cancel();
    timeout(Duration::from_secs(5), async {
        while TcpStream::connect(server.address).await.is_ok() {
            yield_now().await;
        }
    })
    .await
    .expect("shutdown stopped the listener while the tool was still running");
    tools.finish.notify_one();
    let result = pending.await.unwrap().unwrap();

    assert_eq!(result.status(), StatusCode::OK);
    assert!(result.headers().get("mcp-session-id").is_none());
    let result: Value = result.json().await.unwrap();

    assert_eq!(result["id"], 2);
    assert_eq!(
        result["result"]["content"],
        json!([{"type": "text", "text": "pong"}])
    );

    timeout(Duration::from_secs(5), server.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn custom_health_chooses_its_status_and_body_behind_the_front_door() {
    let storage_up = Arc::new(AtomicBool::new(false));
    let storage = storage_up.clone();
    let config = HttpConfig::new("test-mcp", "1.2.3")
        .unwrap()
        .with_health(move || async move {
            if storage.load(Ordering::Relaxed) {
                (StatusCode::OK, Json(json!({"ok": true, "role": "demo"})))
            } else {
                (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"ok": false})))
            }
        });
    let server = start(http::router(config, || Ok(TestTools::default()))).await;
    let client = client();
    let url = format!("{}/healthz", server.base);

    let unhealthy = client.get(&url).send().await.unwrap();

    assert_eq!(unhealthy.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unhealthy.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        unhealthy.headers()[header::X_CONTENT_TYPE_OPTIONS],
        "nosniff"
    );
    assert_eq!(
        unhealthy.json::<Value>().await.unwrap(),
        json!({"ok": false})
    );

    storage_up.store(true, Ordering::Relaxed);
    let healthy = client.get(&url).send().await.unwrap();

    assert_eq!(healthy.status(), StatusCode::OK);
    assert_eq!(
        healthy.json::<Value>().await.unwrap(),
        json!({"ok": true, "role": "demo"})
    );

    let denied = client
        .get(&url)
        .header(header::HOST, "other.example")
        .send()
        .await
        .unwrap();

    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn merged_routes_share_host_checks_and_response_headers() {
    let routes = Router::new().route("/custom", get(|| async { "custom" }));
    let config = HttpConfig::new("test-mcp", "1.2.3").unwrap().merge(routes);
    let server = start(http::router(config, || Ok(TestTools::default()))).await;
    let client = client();
    let url = format!("{}/custom", server.base);

    let response = client.get(&url).send().await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[header::X_CONTENT_TYPE_OPTIONS],
        "nosniff"
    );
    assert_eq!(response.text().await.unwrap(), "custom");

    let denied = client
        .get(&url)
        .header(header::HOST, "other.example")
        .send()
        .await
        .unwrap();

    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    server.shutdown.cancel();
    server.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn admits_only_public_loopback_and_extra_hosts() {
    let config = HttpConfig::new("test-mcp", "1.2.3")
        .unwrap()
        .with_public_base_url("https://MCP.example.com")
        .unwrap()
        .with_allowed_hosts(["mcp.internal"]);
    let server = start(http::router(config, || Ok(TestTools::default()))).await;
    let client = client();
    let url = format!("{}/healthz", server.base);

    for host in [
        "mcp.example.com",
        "MCP.EXAMPLE.COM:443",
        "localhost:3000",
        "[::1]:3000",
        "mcp.internal",
    ] {
        let response = client
            .get(&url)
            .header(header::HOST, host)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK, "{host}");
    }

    for host in ["evil.example.com", "mcp.example.com.evil.test"] {
        let response = client
            .get(&url)
            .header(header::HOST, host)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{host}");
        assert_eq!(
            response.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );
    }

    let rebound_mcp = tool_call(&client, &server.base)
        .header(header::HOST, "evil.example.com")
        .send()
        .await
        .unwrap();

    assert_eq!(rebound_mcp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn same_origin_check_covers_every_route() {
    const PUBLIC: &str = "https://mcp.example.com";
    let routes = Router::new().route("/custom", get(|| async { "custom" }));
    let config = HttpConfig::new("test-mcp", "1.2.3")
        .unwrap()
        .with_public_base_url("https://MCP.example.com/")
        .unwrap()
        .with_logo(&b"png"[..])
        .merge(routes);
    #[cfg(feature = "auth")]
    let config = {
        use mcp_kit::auth::{ResourceServer, StaticTokenVerifier};

        let auth = ResourceServer::new("https://auth.example.com", StaticTokenVerifier::new());
        config.with_auth(auth).unwrap()
    };

    let open = start(http::router(config.clone(), || Ok(TestTools::default()))).await;
    let config = config.with_same_origin().unwrap();
    let strict = start(http::router(config, || Ok(TestTools::default()))).await;
    let client = client();

    for path in [
        "/mcp",
        "/healthz",
        "/logo.png",
        "/custom",
        "/missing",
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let status = async |server: &Server, origins: &[&str]| {
            let mut request = client.get(format!("{}{path}", server.base));
            for origin in origins {
                request = request.header(header::ORIGIN, *origin);
            }

            request.send().await.unwrap().status()
        };
        let usual = status(&open, &[]).await;

        assert_ne!(usual, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(status(&open, &["https://evil.test"]).await, usual, "{path}");

        for origins in [&[][..], &[PUBLIC], &[PUBLIC, PUBLIC]] {
            assert_eq!(status(&strict, origins).await, usual, "{path} {origins:?}");
        }

        for origins in [
            &["https://evil.test"][..],
            &["null"],
            &[""],
            &["http://mcp.example.com"],
            &["https://mcp.example.com:8443"],
            &["https://mcp.example.com.evil.test"],
            &[PUBLIC, "https://evil.test"],
            &["https://evil.test", PUBLIC],
        ] {
            assert_eq!(
                status(&strict, origins).await,
                StatusCode::FORBIDDEN,
                "{path} {origins:?}"
            );
        }
    }
}

#[test]
fn same_origin_check_requires_a_public_base_url() {
    let error = HttpConfig::new("test-mcp", "1.2.3")
        .unwrap()
        .with_same_origin()
        .unwrap_err();

    assert_eq!(error, ConfigError::SameOriginRequiresPublicBaseUrl);
}

#[test]
fn client_label_recognizes_known_user_agents() {
    for (agent, label) in [
        ("openai-mcp/1.0.0", "openai"),
        ("Mozilla/5.0 (compatible; OpenAI-Connector)", "openai"),
        ("grok-connectors-manager/2.1", "grok"),
        ("Mozilla/5.0 Grok", "grok"),
        ("curl/8.9.1", "other"),
        ("", "other"),
    ] {
        let headers = HeaderMap::from_iter([(header::USER_AGENT, HeaderValue::from_static(agent))]);

        assert_eq!(http::client_label(&headers), label, "{agent}");
    }

    assert_eq!(http::client_label(&HeaderMap::new()), "other");
}

#[test]
fn rejects_invalid_identity_and_public_base_url() {
    let blank_service = HttpConfig::new(" \t", "1.2.3").unwrap_err();
    let empty_version = HttpConfig::new("test-mcp", "").unwrap_err();

    assert_eq!(blank_service, ConfigError::EmptyService);
    assert_eq!(empty_version, ConfigError::EmptyVersion);

    for url in [
        "mcp.example.com",
        "ftp://mcp.example.com",
        "https://mcp.example.com/mcp",
        "https://mcp.example.com/?a=b",
        "https://user@mcp.example.com",
    ] {
        let error = HttpConfig::new("test-mcp", "1.2.3")
            .unwrap()
            .with_public_base_url(url)
            .unwrap_err();

        assert_eq!(error, ConfigError::InvalidPublicBaseUrl, "{url}");
    }
}

#[tokio::test]
async fn rejects_requests_over_the_concurrency_cap() {
    let config = HttpConfig::new("test-mcp", "1.2.3")
        .unwrap()
        .with_max_concurrent_requests(1);
    let tools = TestTools::default();
    let handler = tools.clone();
    let server = start(http::router(config, move || Ok(handler.clone()))).await;
    let client = client();

    let pending = tokio::spawn(tool_call(&client, &server.base).send());
    timeout(Duration::from_secs(5), tools.started.notified())
        .await
        .unwrap();
    let busy = client
        .get(format!("{}/healthz", server.base))
        .send()
        .await
        .unwrap();

    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(busy.headers()[header::RETRY_AFTER], "1");
    assert_eq!(
        busy.json::<Value>().await.unwrap(),
        json!({"error": "server_busy"})
    );

    tools.finish.notify_one();
    let finished = pending.await.unwrap().unwrap();
    finished.bytes().await.unwrap();
    let health = client
        .get(format!("{}/healthz", server.base))
        .send()
        .await
        .unwrap();

    assert_eq!(health.status(), StatusCode::OK);
}

#[tokio::test]
async fn times_out_slow_request_bodies_and_endless_responses() {
    let endless = Router::new().route(
        "/stream",
        get(|| async {
            Body::from_stream(futures_util::stream::unfold((), |()| async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Some((Ok::<_, Infallible>(Bytes::from_static(b"tick\n")), ()))
            }))
        }),
    );
    let config = HttpConfig::new("test-mcp", "1.2.3")
        .unwrap()
        .with_request_timeout(Duration::from_millis(300))
        .merge(endless);
    let server = start(http::router(config, || Ok(TestTools::default()))).await;

    let started = Instant::now();
    let mut stream = TcpStream::connect(server.address).await.unwrap();
    stream
        .write_all(
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
              Accept: application/json, text/event-stream\r\nContent-Length: 100\r\n\r\n{\"jsonrpc\"",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let response = String::from_utf8_lossy(&response);

    assert!(
        response.starts_with("HTTP/1.1 504"),
        "unexpected response: {response}"
    );
    assert!(started.elapsed() >= Duration::from_millis(300));

    let started = Instant::now();
    let body = client()
        .get(format!("{}/stream", server.base))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert!(body.starts_with(b"tick\n"));
    assert!(
        elapsed >= Duration::from_millis(250) && elapsed < Duration::from_secs(2),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn rejects_oversized_mcp_bodies() {
    let config = HttpConfig::new("test-mcp", "1.2.3")
        .unwrap()
        .with_body_limit(64);
    let server = start(http::router(config, || Ok(TestTools::default()))).await;

    let response = client()
        .post(format!("{}/mcp", server.base))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_TYPE, "application/json")
        .body(format!(r#"{{"padding":"{}"}}"#, "x".repeat(1024)))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn serves_a_configured_logo_with_its_own_cache_policy() {
    let config = HttpConfig::new("test-mcp", "1.2.3")
        .unwrap()
        .with_logo(&b"\x89PNG fake"[..]);
    let server = start(http::router(config, || Ok(TestTools::default()))).await;

    let logo = client()
        .get(format!("{}/logo.png", server.base))
        .send()
        .await
        .unwrap();

    assert_eq!(logo.status(), StatusCode::OK);
    assert_eq!(logo.headers()[header::CONTENT_TYPE], "image/png");
    assert_eq!(
        logo.headers()[header::CACHE_CONTROL],
        "public, max-age=86400"
    );
    assert_eq!(logo.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(&logo.bytes().await.unwrap()[..], b"\x89PNG fake");
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn logs_each_request_with_a_redacted_path_and_cf_ray() {
    let logs = LogBuffer::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let config = HttpConfig::new("test-mcp", "1.2.3")
        .unwrap()
        .with_path_redactor(|path| path.replace("s3cret", "[redacted]"));
    let server = start(http::router(config, || Ok(TestTools::default()))).await;

    let response = client()
        .get(format!("{}/links/s3cret?token=also-secret", server.base))
        .header("cf-ray", "8f1e2d3c4b5a6978-SJC")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();

    assert!(logs.contains("http request"), "{logs}");
    assert!(logs.contains("method=GET"), "{logs}");
    assert!(logs.contains("path=/links/[redacted]"), "{logs}");
    assert!(logs.contains("status=404"), "{logs}");
    assert!(logs.contains("elapsed_ms="), "{logs}");
    assert!(logs.contains("cf_ray=\"8f1e2d3c4b5a6978-SJC\""), "{logs}");
    assert!(!logs.contains("secret"), "{logs}");
}

#[cfg(unix)]
#[tokio::test]
async fn serve_until_signal_drains_on_sigterm() {
    let config = HttpConfig::new("test-mcp", "1.2.3").unwrap();
    let tools = TestTools::default();
    let handler = tools.clone();
    let router = http::router(config, move || Ok(handler.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let base = format!("http://{address}");
    let server = tokio::spawn(http::serve_until_signal(
        listener,
        router,
        Duration::from_secs(5),
    ));
    let client = client();

    let health = client.get(format!("{base}/healthz")).send().await.unwrap();

    assert_eq!(health.status(), StatusCode::OK);

    let pending = tokio::spawn(tool_call(&client, &base).send());
    timeout(Duration::from_secs(5), tools.started.notified())
        .await
        .unwrap();
    let status = std::process::Command::new("kill")
        .args(["-TERM", &std::process::id().to_string()])
        .status()
        .unwrap();

    assert!(status.success());

    timeout(Duration::from_secs(5), async {
        while TcpStream::connect(address).await.is_ok() {
            yield_now().await;
        }
    })
    .await
    .expect("SIGTERM stopped the listener while the tool was still running");
    tools.finish.notify_one();
    let result = pending.await.unwrap().unwrap();

    assert_eq!(result.status(), StatusCode::OK);
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
