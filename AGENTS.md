# mcp-kit-rs

See [README.md](README.md) for the runnable example and
[CONTRIBUTING.md](CONTRIBUTING.md) for module ownership, test patterns, and
semantic spacing.

- Run `just fmt` after Rust edits and `just verify` before handoff.
- Run `actionlint` after changing GitHub Actions workflows.
- Keep MCP tool definitions in the caller's rmcp handler. Keep OAuth issuance
  in sky-auth.
