# mcp-kit-rs

Composable Rust components for stateless MCP resource servers. The HTTP module
provides an Axum router with `POST /mcp` and `GET /healthz`. MCP handlers use
rmcp's `#[tool_router]`. OAuth issuance belongs to
[sky-auth](https://auth.heliasar.com), and this foundation serves unauthenticated
requests for local development.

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
`Allow: POST`. Press Ctrl-C to stop the server.

See [the ping example](examples/ping.rs) for router and listener setup, and
[CONTRIBUTING.md](CONTRIBUTING.md) to extend it.
