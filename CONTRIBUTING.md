# Contributing

Follow the setup in [README.md](README.md). Run `just fmt` after editing and
`just verify` before sending a change. Verification checks Rust formatting,
semantic spacing, the spacing tool's tests, Clippy, nextest, and doc tests.
Validate workflow edits with `actionlint`.

## Where to add a behavior

Each module sits behind a Cargo feature and owns one concern.

- [`http`](src/http.rs) owns service identity, the Axum routes, the rmcp
  transport, the front-door middleware (`Host` allowlist, same-origin check,
  concurrency cap, deadline, security headers, request log), and listener shutdown.
- [`auth`](src/auth/mod.rs) owns bearer verification for `/mcp` and RFC 9728
  metadata. Verifiers live in their own files under `src/auth/`. Token issuance
  stays in sky-auth.
- [`widget`](src/widget.rs) owns widget resource metadata and asset serving.
- [`events`](src/events.rs) owns the `io.modelcontextprotocol/events` methods,
  Standard Webhooks signing, and the verification echo. rmcp still answers
  `server/discover`. Check changes against the
  [extension spec](https://github.com/modelcontextprotocol/ext-events/blob/main/specification/beta/events/events.mdx).

The caller owns its MCP handler and tool definitions. Follow the
[ping example](examples/ping.rs) to add a tool through rmcp. Pass caller-owned
Axum routes to `HttpConfig::merge` so they run behind the same front door. For
example, a caller can add its own `GET /version` route without putting
application-specific behavior in `mcp-kit`. Routes merged into the finished
router afterward skip the front door. `http::router` and
`http::router_with_mcp` share one assembly function, so add a new route or layer
there to cover both. [tests/custom_mcp.rs](tests/custom_mcp.rs) runs rmcp's
client against a session transport behind auth and Events.

New behavior goes behind the narrowest feature that needs it. Gate each test
and example with `required-features` in [Cargo.toml](Cargo.toml). `just lint`
runs Clippy with no features, the default features, and all features, so all
three must stay warning-free.

When bumping `rmcp`, update all three exact `=X.Y.Z` pins in lockstep
(`[dependencies].rmcp`, `[dependencies].rmcp-macros`, and
`[dev-dependencies].rmcp`) and refresh `Cargo.lock`;
[the lockstep test](tests/rmcp_lockstep.rs) rejects version drift or a missing
`rmcp-macros` pin under `http`.

For an HTTP behavior, start with the [socket integration test](tests/http.rs).
Bind `127.0.0.1:0`, exercise the public route through an HTTP client, and check
the response. Pass a cancellation token and an explicit drain timeout to
`http::serve` so shutdown tests stay deterministic. Auth tests in
[tests/auth.rs](tests/auth.rs) run a local mock issuer that serves a JWKS built
from the throwaway keys in `tests/fixtures`. Flip its `down` flag to simulate
an outage, and set `JwtConfig::with_min_refresh_interval` instead of sleeping.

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

The checker lives in [tools/semantic-spacing](tools/semantic-spacing) and uses
only the Python standard library. Other repositories run it from a pinned
commit of this one, so keep its flags, output and exit codes stable. `just`
builds it from your checkout, and `just lint` runs its tests.
