# Format Rust and apply semantic spacing.
fmt:
    cargo fmt --all
    python3 -B scripts/semantic_spacing.py --write src examples tests
    cargo fmt --all

# Run the same checks as CI.
verify: lint test

lint:
    cargo fmt --all -- --check
    python3 -B scripts/semantic_spacing.py --check src examples tests
    python3 -B -m unittest discover -s scripts -p 'test_*.py'
    cargo clippy --locked --all-targets -- -D warnings

test:
    cargo nextest run --locked --all-targets
    cargo test --locked --doc
