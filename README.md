# mcp-kit-rs

Composable Rust components for MCP resource servers, stateless by default. Callers keep
their tools in rmcp's `#[tool_router]`; `mcp-kit` supplies the HTTP front door,
bearer-token verification, widget hosting, and MCP Events plumbing around them.
OAuth issuance belongs to [sky-auth](https://auth.heliasar.com). This crate only
verifies its tokens.

| Feature | Default | Module | Provides |
| --- | --- | --- | --- |
| `http` | yes | `mcp_kit::http` | `POST /mcp` or a caller-supplied `/mcp` route, `GET /healthz`, `Host` allowlist, opt-in same-origin check, client label, concurrency cap, body-inclusive timeout, security headers, request logs, `TCP_NODELAY`, bounded shutdown drain |
| `auth` | yes | `mcp_kit::auth` | RFC 9728 metadata, RFC 6750 challenges, JWKS JWT (`EdDSA`, `RS256`), RFC 7662 introspection, static tokens, `CompositeVerifier`, expected subject |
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

### Admit one owner from one origin

A personal connector can accept a single account and refuse browser requests
from other sites.

```rust,ignore
let auth = ResourceServer::new(ISSUER, verifier)
    .with_subject("owner")
    .with_required_scopes(["tidal"]);
let config = HttpConfig::new("tidal", env!("CARGO_PKG_VERSION"))?
    .with_public_base_url(public)?
    .with_same_origin()?
    .with_auth(auth)?;
```

- `with_subject` compares the verified `AuthContext.subject` after any verifier,
  static tokens and `CompositeVerifier` included. A mismatch receives the same
  `401` as an invalid token, and the subject is never logged or returned.
- `with_same_origin` answers `403` when any `Origin` header differs from the
  public base URL. It covers every route, including `/healthz` and the metadata
  routes. Requests without an `Origin` header pass. Hosts load `WidgetAssets`
  files from their own origin, so the check blocks them. Inline the widget with
  `widget_file!` instead.

`http::client_label(request.headers())` returns `"openai"`, `"grok"` or
`"other"` from the `User-Agent`, for a connector's own log line. It is not
proof of identity.

### Check a grant before background delivery

JWT verification and introspection expose the issuer's optional
`AuthContext.grant_id`. It survives token rotation and distinguishes separate
authorizations for the same client. Static credentials and tokens without a
usable grant ID yield `None`. When constructing an `AuthContext` directly,
use `grant_id: None` or `..Default::default()`.

For issuers supporting `POST <issuer>/grants/status`, keep the verified grant
ID with its issuer and resource. Keep it out of logs. Use the exact resource
URI and its dedicated status secret to create a reusable client.

```rust,ignore
use mcp_kit::auth::{GrantStatus, GrantStatusClient, GrantStatusConfig};

let client = GrantStatusClient::new(GrantStatusConfig::new(issuer, resource, secret))?;
match client.check(&grant_id).await? {
    GrantStatus::Active => deliver().await?,
    GrantStatus::Inactive => stop_delivery(),
}
```

The check sends only `grant_id` and `resource` as form fields, with the
resource secret as a bearer credential. It needs no user token. Only HTTP
200 with a boolean `active` gives a decision. Errors leave status unknown.
Defer delivery and preserve the grant while retrying a transient failure or
correcting configuration. The client never follows redirects.

## Keep sessions or report your own health

`http::router` serves `/mcp` without sessions. To configure rmcp's transport
yourself, for example to keep sessions for `2025-11-25` clients, build the
service and pass it to `http::router_with_mcp`. Auth, Events, the front door,
and the other routes stay the same.

```rust,ignore
let transport = StreamableHttpServerConfig::default().disable_allowed_hosts();
let mcp = StreamableHttpService::new(
    || Ok(Demo::new()),
    Arc::<LocalSessionManager>::default(),
    transport,
);
let config = config.with_health(move || async move {
    match storage.ping().await {
        Ok(()) => (StatusCode::OK, Json(json!({"ok": true}))),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"ok": false}))),
    }
});
let router = http::router_with_mcp(config, any_service(mcp));
```

- Call `disable_allowed_hosts()` because rmcp admits only loopback names by
  default. The front door has already checked `Host` against your config.
- `with_body_limit` applies to your route. rmcp also has its own 4 MiB limit, so
  raise `with_max_request_body_bytes` as well if you need larger bodies.
- `with_request_timeout` ends event streams too. A client can reconnect to its
  session afterward. Each open stream counts toward
  `with_max_concurrent_requests`.
- The bearer check runs on every request but does not tie a session to the
  principal that opened it. Check that in a layer on the route you pass in. It
  sees `AuthContext` on every method, while rmcp never calls your handler for
  `GET` or `DELETE`.

`with_health` replaces the default `GET /healthz` response. The route needs no
token, so leave private details out of the body.

## Embed a widget in a connector

Enable the `widget` feature on `mcp-kit`. Build the
[`@heliasar/mcp-ui-kit` button demo](https://github.com/becksclair/mcp-ui-kit/tree/6bf7a5158dfc7c82de482947ce9038ba9b7b40e6/tests)
in its own checkout with Bun 1.4.5 and Node 24 or 26. From that checkout, run
these commands before compiling your connector in the same shell.

```sh
git switch --detach 6bf7a5158dfc7c82de482947ce9038ba9b7b40e6
bun install --frozen-lockfile --ignore-scripts
bun run build
export WIDGET_DIST="$PWD/tests/dist-ui"
export WIDGET_JS="$(cd "$WIDGET_DIST" && echo assets/index-*.js)"
export WIDGET_CSS="$(cd "$WIDGET_DIST" && echo assets/index-*.css)"
```

The demo has one script and one stylesheet. Repeat the exports after each
build to pick up their new hashes. A host renders `ui://` HTML on its own
origin, so point both `/assets/` URLs at the connector's public origin and
use that same origin for the MCP Apps and ChatGPT CSP.

```rust,ignore
use std::collections::HashMap;

use mcp_kit::{
    http::HttpConfig,
    widget::{WidgetAssets, WidgetCsp, WidgetError, ui_resource},
};
use rmcp::model::ResourceContents;

fn button(config: HttpConfig, origin: &str) -> Result<(HttpConfig, ResourceContents), WidgetError> {
    let js: &[u8] = include_bytes!(concat!(env!("WIDGET_DIST"), "/", env!("WIDGET_JS")));
    let css: &[u8] = include_bytes!(concat!(env!("WIDGET_DIST"), "/", env!("WIDGET_CSS")));
    let entries = [(env!("WIDGET_JS"), js), (env!("WIDGET_CSS"), css)];
    let assets = WidgetAssets::new(HashMap::from(entries), entries.map(|(path, _)| path));

    let html = include_str!(concat!(env!("WIDGET_DIST"), "/index.html"))
        .replace("\"/assets/", &format!("\"{origin}/ui/assets/"));
    let resource = ui_resource("ui://widget/button.html", html, &WidgetCsp::new(origin)?)?;

    Ok((config.merge(assets.router("/ui")), resource))
}
```

Call `button(config, "http://127.0.0.1:3000")?` at startup for a local
server. Use a trusted public origin without a trailing slash in production.
Pass the returned config to `http::router` and keep the resource on your
rmcp handler. Enable resources with `enable_resources()` and return
`Ok(ReadResourceResult::new(vec![self.resource.clone()]).into())` from
`read_resource` for `ui://widget/button.html`. The binary needs neither the
build directory nor Node at runtime.

## Develop a connector locally

To inline a widget, name each fixed file relative to your crate's
`Cargo.toml` with `widget_file!` and read every file on each `resources/read`.
Debug builds read the current file from disk, so edits show up without a
rebuild, wherever the binary runs from. Release builds embed the files and
never read the disk. The caller still escapes the JS and owns the HTML and
the CSP.

```rust,ignore
use mcp_kit::widget_file;

async fn widget_html() -> std::io::Result<String> {
    let css = widget_file!("dist/app.css").read().await?;
    let js = widget_file!("dist/app.js").read().await?.replace("</script", "<\\/script");

    Ok(format!("<style>{css}</style><script>{js}</script>"))
}
```

For local auth, bind a loopback listener first, then build the verifier
from the address it actually bound, so port 0 works:

```rust,ignore
let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
let bound = listener.local_addr()?;
let origin = format!("http://{bound}");
let verifier = JwtVerifier::for_dev("https://issuer.example.com", bound, &origin)?;
let config = HttpConfig::new("demo", "1")?
    .with_public_base_url(&origin)?
    .with_auth(ResourceServer::new("https://issuer.example.com", verifier))?;
```

`for_dev` reads `MCP_DEV_JWKS_URL`, such as `http://127.0.0.1:8000/keys`, and
expects tokens for `{origin}/mcp`. It keeps the issuer, expiry and scope
checks, and fetches keys without proxies or redirects. It returns an error
for a non-loopback listener, an origin other than `http://{bound}`, or a
missing or non-loopback JWKS URL. It also returns an error whenever `mcp-kit`
is built without debug assertions, even when the variable is set. No other
constructor reads the variable.

If `for_dev` fails in a debug build with `the development profile requires
mcp-kit built with debug assertions`, a Cargo profile override (such as
`[profile.dev.package."*"]` with `debug-assertions = false` in
`~/.cargo/config.toml` or your workspace) has stripped debug assertions from
dependencies. Add this to the root `Cargo.toml` (the workspace root, or your
crate's if it isn't in a workspace) so `mcp-kit` keeps debug assertions in dev
builds while release builds still fail closed:

```toml
[profile.dev.package.mcp-kit]
debug-assertions = true
```

`widget_file!` expands in your crate and follows your crate's build instead;
`for_dev` is a security boundary and stays gated on `mcp-kit`'s own build.

## Check semantic spacing in another repository

[`tools/semantic-spacing`](tools/semantic-spacing) packages the checker that
inserts blank lines between responsibilities in Rust code. Other repositories
run it from a pinned commit instead of keeping a copy. Install
[uv](https://docs.astral.sh/uv/getting-started/installation/), replace `SHA`
with a full commit hash from this repository, and add this line to the
`justfile`:

```just
spacing := 'uvx --from "git+https://github.com/becksclair/mcp-kit-rs@SHA#subdirectory=tools/semantic-spacing" semantic-spacing'
```

Recipes then run `{{spacing}} --write src tests` to fix files and
`{{spacing}} --check src tests` to fail on missing gaps. `--check` prints each
gap to stderr and exits with `1`.

In CI, install uv with the action that already installs `just`:

```yaml
- uses: taiki-e/install-action@v2
  with:
    tool: just,nextest,uv
```

The first run downloads the commit and needs network access. Later runs use
uv's cache.

## Setup

Install [rustup](https://rustup.rs/),
[uv](https://docs.astral.sh/uv/getting-started/installation/),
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
