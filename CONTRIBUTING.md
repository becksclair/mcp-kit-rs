# Contributing

Follow the setup in [README.md](README.md). Run `just fmt` after editing and
`just verify` before sending a change. Verification checks Rust formatting,
semantic spacing, the spacing script tests, Clippy, nextest, and doc tests.
Validate workflow edits with `actionlint`.

## Where to add a behavior

The [HTTP module](src/http.rs) owns service identity, the Axum routes, the rmcp
transport, and listener shutdown. The caller owns its MCP handler and tool
definitions. Follow the [ping example](examples/ping.rs) to add a tool through
rmcp or merge a caller-owned Axum router with `http::router` before calling
`http::serve`. For example, a caller can add its own `GET /version` route
without putting application-specific behavior in `mcp-kit`.

For an HTTP behavior, start with the [socket integration test](tests/http.rs).
Bind `127.0.0.1:0`, exercise the public route through an HTTP client, and check
the response. Pass a cancellation token to `http::serve` to drain requests
on shutdown.

## Semantic spacing

Group lines that serve the same purpose. Leave a blank line when the reader
moves to a different responsibility. In [`HttpConfig::new`](src/http.rs), the
two validation guards stay together and the successful construction starts a
new group. In the [HTTP test](tests/http.rs), the request and its assertions
are separate groups.

`just fmt` inserts missing gaps after early-return guards, multiline control
flow, and before assertion groups in Rust tests. `just verify` rejects missing
gaps at those boundaries. Other boundaries require judgment. For example, the
gap between creating the HTTP client and making the first request helps the
reader find the start of the test action.
