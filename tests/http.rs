use std::{sync::Arc, time::Duration};

use mcp_kit::http::{self, ConfigError, HttpConfig};
use reqwest::{Client, Method, StatusCode, header};
use rmcp::{
    ServerHandler,
    model::{ProtocolVersion, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use serde_json::{Value, json};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::yield_now,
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

#[tokio::test]
async fn serves_health_and_stateless_mcp_over_tcp() {
    let shutdown = CancellationToken::new();
    let config = HttpConfig::new("test-mcp", "1.2.3").unwrap();
    let tools = TestTools::default();
    let handler = tools.clone();
    let router = http::router(config, move || Ok(handler.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let base = format!("http://{address}");
    let server = tokio::spawn(http::serve(listener, router, shutdown.clone()));
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let health = client.get(format!("{base}/healthz")).send().await.unwrap();

    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(
        health.json::<Value>().await.unwrap(),
        json!({"ok": true, "service": "test-mcp", "version": "1.2.3"})
    );

    let mcp_url = format!("{base}/mcp");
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
    let initialized: Value = initialized.json().await.unwrap();

    assert_eq!(initialized["id"], 1);
    assert_eq!(initialized["result"]["protocolVersion"], protocol);
    assert!(initialized["result"]["capabilities"]["tools"].is_object());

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

    let request = client
        .post(&mcp_url)
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-protocol-version", protocol)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": {}}
        }));
    let pending = tokio::spawn(request.send());
    timeout(Duration::from_secs(5), tools.started.notified())
        .await
        .unwrap();

    shutdown.cancel();
    timeout(Duration::from_secs(5), async {
        while TcpStream::connect(address).await.is_ok() {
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

    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[test]
fn rejects_empty_or_whitespace_only_identity() {
    let blank_service = HttpConfig::new(" \t", "1.2.3").unwrap_err();
    let empty_version = HttpConfig::new("test-mcp", "").unwrap_err();

    assert_eq!(blank_service, ConfigError::EmptyService);
    assert_eq!(empty_version, ConfigError::EmptyVersion);
}
