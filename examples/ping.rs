use mcp_kit::http::{self, HttpConfig};
use rmcp::{
    ServerHandler,
    model::{ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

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
    let shutdown = CancellationToken::new();
    let router = http::router(config, || Ok(Ping));
    println!("Listening on http://{}", listener.local_addr()?);

    let server = http::serve(listener, router, shutdown.clone());
    tokio::pin!(server);

    tokio::select! {
        result = &mut server => result?,
        result = tokio::signal::ctrl_c() => {
            result?;
            shutdown.cancel();
            server.await?;
        }
    }

    Ok(())
}
