use mcp_kit::http::{self, HttpConfig};
use rmcp::{
    ServerHandler,
    model::{ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use tokio::net::TcpListener;

struct Ping;

#[tool_router]
impl Ping {
    #[tool(description = "Reply with pong")]
    fn ping(&self) -> String {
        "pong".into()
    }
}

#[tool_handler]
impl ServerHandler for Ping {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = HttpConfig::new("ping", env!("CARGO_PKG_VERSION"))?;
    let listener = TcpListener::bind("127.0.0.1:3000").await?;
    let router = http::router(config, || Ok(Ping));
    println!("Listening on http://{}", listener.local_addr()?);

    http::serve_until_signal(listener, router, http::DEFAULT_DRAIN_TIMEOUT).await?;
    Ok(())
}
