# The packaged spacing tool, built from this checkout.
spacing := "./tools/semantic-spacing"

# Format Rust and apply semantic spacing.
fmt:
    cargo fmt --all
    uvx --from {{ spacing }} semantic-spacing --write src examples tests
    cargo fmt --all

# Run the local checks.
verify: lint test

# Lint every feature combination so opt-in modules cannot rot.
lint:
    cargo fmt --all -- --check
    uvx --from {{ spacing }} semantic-spacing --check src examples tests
    uv run --no-project --with {{ spacing }} python -B -m unittest discover -s {{ spacing }}/tests
    cargo clippy --locked --all-targets --no-default-features -- -D warnings
    for features in http widget events; do \
        cargo clippy --locked --all-targets --no-default-features --features "$features" -- -D warnings || exit 1; \
    done
    cargo clippy --locked --all-targets -- -D warnings
    cargo clippy --locked --all-targets --features widget -- -D warnings
    cargo clippy --locked --all-targets --all-features -- -D warnings

# Test with every feature on.
test:
    cargo nextest run --locked --all-targets --all-features
    cargo test --locked --doc --all-features
