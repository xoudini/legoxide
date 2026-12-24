# legoxide development commands

set dotenv-load := true

# Default: show available commands
default:
    @just --list

# Launch the Let's Encrypt Pebble test server
pebble:
    docker compose down --volumes
    docker compose up -d --wait

# Run tests (restarts Pebble with a clean state first)
test: pebble
    cargo test --all-features

# Checks
check:
    cargo check --all-targets
    cargo deny check

# Run clippy
clippy:
    cargo clippy --all-targets --all-features -- -D warnings

# Format all code
fmt:
    cargo fmt
