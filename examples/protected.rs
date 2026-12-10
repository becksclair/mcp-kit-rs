//! A bearer-protected MCP server that trusts access tokens from sky-auth.
//!
//! Set `PUBLIC_BASE_URL` to the origin clients use, such as
//! `https://whoami.example.com`. sky-auth must mint tokens with
//! `aud = <PUBLIC_BASE_URL>/mcp`.

use axum::http::request::Parts;
use mcp_kit::{
    auth::{AuthContext, JwtConfig, JwtVerifier, ResourceServer},
    http::{self, HttpConfig},
};
use rmcp::{
    ServerHandler,
    handler::server::tool::Extension,
    model::{ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use tokio::net::TcpListener;

const ISSUER: &str = "https://auth.heliasar.com";

#[derive(Clone)]
struct Whoami;

#[tool_router]
impl Whoami {
    #[tool(description = "Name the authenticated caller")]
    fn whoami(&self, Extension(parts): Extension<Parts>) -> String {
        parts
            .extensions
            .get::<AuthContext>()
            .map_or_else(String::new, |caller| caller.subject.clone())
    }
}

#[tool_handler]
impl ServerHandler for Whoami {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let public =
        std::env::var("PUBLIC_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:3000".into());
    let config =
        HttpConfig::new("whoami", env!("CARGO_PKG_VERSION"))?.with_public_base_url(&public)?;
    let resource = config.resource_url().expect("the public base URL is set");
    let verifier = JwtVerifier::new(JwtConfig::new(ISSUER, resource))?;
    let config = config.with_auth(ResourceServer::new(ISSUER, verifier))?;
    let listener = TcpListener::bind("127.0.0.1:3000").await?;
    println!("Listening on http://{}", listener.local_addr()?);

    let router = http::router(config, || Ok(Whoami));
    http::serve_until_signal(listener, router, http::DEFAULT_DRAIN_TIMEOUT).await?;
    Ok(())
}
