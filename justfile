set shell := ["bash", "-euo", "pipefail", "-c"]

# List available tasks
default:
    @just --list

# Format all Rust code
fmt:
    cargo fmt --all

# Check Rust formatting without modifying files
fmt-check:
    cargo fmt --all -- --check

# Run Clippy across all crates and targets
clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# Build documentation with warnings denied
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

# Run unit and integration tests via cargo-nextest
test:
    cargo nextest run --workspace --all-features
    cargo test --workspace --doc --all-features

# Run the full local Rust CI gate
ci: fmt-check clippy doc test

# Run the Web API locally
run-api:
    cargo run -p eep-api

# Run the local endpoint service daemon
run-service:
    cargo run -p eep-service

# Run the CLI (pass args after --)
run-cli *ARGS:
    cargo run -p eep-cli -- {{ARGS}}

# Run the desktop GUI
run-gui:
    cargo run -p eep-gui

# Install Nuxt web UI dependencies and generate the static site
web-generate:
    cd web && npm install && npm run generate

# Start Nuxt dev server
web-dev:
    cd web && npm run dev

# Lint and render the Kubernetes Helm chart
helm-check:
    helm lint deploy/helm/eep-api
    helm template eep-api deploy/helm/eep-api > /dev/null

# Run isolated Fedora 45 QEMU/KVM functional tests (never touches dev workstation)
vm-test:
    bash tests/vm/run-fedora-vm-tests.sh
