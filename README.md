# mcp-kit-rs

Composable Rust components for stateless MCP resource servers. Callers keep
their tools in rmcp's `#[tool_router]`; `mcp-kit` supplies the HTTP front door,
bearer-token verification, widget hosting, and MCP Events plumbing around them.
OAuth issuance belongs to [sky-auth](https://auth.heliasar.com). This crate only
verifies its tokens.

| Feature | Default | Module | Provides |
| --- | --- | --- | --- |
| `http` | yes | `mcp_kit::http` | `POST /mcp`, `GET /healthz`, `Host` allowlist, concurrency cap, body-inclusive timeout, security headers, request logs, `TCP_NODELAY`, bounded shutdown drain |
| `auth` | yes | `mcp_kit::auth` | RFC 9728 metadata, RFC 6750 challenges, JWKS JWT (`EdDSA`, `RS256`), RFC 7662 introspection, static tokens, `CompositeVerifier` |
| `widget` | no | `mcp_kit::widget` | `ui://` resource metadata, dual MCP Apps and ChatGPT CSP, hashed asset serving with stale-entry remapping |
| `events` | no (implies `auth`) | `mcp_kit::events` | `io.modelcontextprotocol/events` (`2026-07-28`) webhook subscriptions, Standard Webhooks signing, SSRF-hardened verification echo |

`--no-default-features` builds an empty crate. The `http` feature exact-pins
both `rmcp` and `rmcp-macros` together so callers enabling `rmcp`'s `macros`
feature do not need a separate `rmcp-macros` pin in their own `Cargo.toml`.
TLS uses rustls; nothing links OpenSSL.

## Protect a server with sky-auth

sky-auth signs `EdDSA` access tokens whose `aud` is the protected resource,
`<public base URL>/mcp`. Point a `JwtVerifier` at the issuer and hand it to the
HTTP config. The full program is [the protected example](examples/protected.rs).

```rust,ignore
const ISSUER: &str = "https://auth.heliasar.com";
let public = "https://tidal.heliasar.com";

let config = HttpConfig::new("tidal", env!("CARGO_PKG_VERSION"))?.with_public_base_url(public)?;
let verifier = JwtVerifier::new(JwtConfig::new(ISSUER, config.resource_url().unwrap()))?;
let auth = ResourceServer::new(ISSUER, verifier).with_required_scopes(["tidal"]);
let config = config.with_auth(auth)?;
let router = http::router(config, || Ok(Tidal::new()));
http::serve_until_signal(TcpListener::bind("127.0.0.1:3000").await?, router, http::DEFAULT_DRAIN_TIMEOUT).await?;
```

That serves:

- `POST /mcp`, which requires a bearer token. Tools read the verified
  `AuthContext` from `Extension<http::request::Parts>`.
- `GET /.well-known/oauth-protected-resource` and
  `GET /.well-known/oauth-protected-resource/mcp`, which serve RFC 9728 metadata.
- `GET /healthz`.

Missing or invalid tokens receive `401` with
`WWW-Authenticate: Bearer resource_metadata="<public>/.well-known/oauth-protected-resource/mcp"`.
Tokens without a required scope receive `403 insufficient_scope`. When the JWKS
cannot be fetched and no key is cached, requests receive `503`, never `401`.

Wrap verifiers in `CompositeVerifier` to accept script keys alongside JWTs.
The chain moves on only when a verifier answers `InvalidToken`, so an issuer
outage is never retried against static keys. Use `IntrospectionVerifier`
instead of `JwtVerifier` when revocation must take effect immediately.

## Setup

Install [rustup](https://rustup.rs/), Python 3.10 or newer,
[just](https://github.com/casey/just), and
[cargo-nextest](https://nexte.st/docs/installation/). The repository pins Rust
1.99.1 with rustfmt and Clippy.

```sh
rustup show
just verify
cargo run --locked --example ping
```

The example listens on `127.0.0.1:3000`. Run these commands in another terminal.

```sh
curl -fsS http://127.0.0.1:3000/healthz
```

```json
{"ok":true,"service":"ping","version":"0.1.0"}
```

Initialize an MCP client using the `2025-11-25` protocol so the startup
exchange is visible in curl.

```sh
curl -fsS http://127.0.0.1:3000/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}'
```

The response has `id: 1` and a `result` with
`"protocolVersion":"2025-11-25"` and `"capabilities":{"tools":{}}`
among its fields. A stateless response carries no session ID.

Complete the handshake. The notification returns HTTP `202` with an empty body.

```sh
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3000/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  --data '{"jsonrpc":"2.0","method":"notifications/initialized"}'
```

```sh
curl -fsS http://127.0.0.1:3000/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  --data '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ping","arguments":{}}}'
```

The result contains `"content":[{"type":"text","text":"pong"}]`. A
`GET` or `DELETE` to `/mcp` returns `405 Method Not Allowed` with
`Allow: POST`.

A request whose `Host` is neither a loopback name nor the public host receives
`403`. Press Ctrl-C or send `SIGTERM` to stop the server; in-flight requests get
750 ms to finish.

See [the ping example](examples/ping.rs) for router and listener setup, and
[CONTRIBUTING.md](CONTRIBUTING.md) to extend it.
