# Format Rust and apply semantic spacing.
fmt:
    cargo fmt --all
    python3 -B scripts/semantic_spacing.py --write src examples tests
    cargo fmt --all

# Run the local checks.
verify: lint test

# Lint every feature combination so opt-in modules cannot rot.
lint:
    cargo fmt --all -- --check
    python3 -B scripts/semantic_spacing.py --check src examples tests
    python3 -B -m unittest discover -s scripts -p 'test_*.py'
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
