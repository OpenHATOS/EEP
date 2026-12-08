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
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Build documentation with warnings denied
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked

# Run unit and integration tests via cargo-nextest
test:
    cargo nextest run --workspace --locked
    cargo nextest run --workspace --all-features --locked
    cargo test --workspace --doc --all-features --locked

# Check licenses, advisories, bans, and sources
deny:
    cargo deny check

# Check Cargo.lock against RustSec advisories
audit:
    cargo audit

# Verify supply-chain audit records
vet:
    cargo vet --locked

# Lint GitHub Actions workflows for security issues
zizmor:
    zizmor .github/workflows

# Scan repository for vulnerabilities and leaked secrets
trivy:
    trivy fs --scanners vuln,secret --exit-code 1 --skip-dirs target .

# Check rusty-dev maturity level with bessemer
maturity:
    bessemer

# Run the full local Rust CI gate
ci: fmt-check clippy doc test deny audit vet zizmor maturity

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
