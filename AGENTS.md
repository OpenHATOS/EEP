# OpenHATOS EEP — Coding Agent Instructions

Follow these project standards on every task:

## Quality & Verification Gates
* Run `just ci` (`fmt-check`, `clippy -D warnings`, `doc -D warnings`, `test`, `deny`, `audit`, `vet`, `zizmor`, `maturity`) before reporting a task complete.
* Run **all functional and end-to-end tests** strictly inside isolated VMs (e.g., the Fedora 45 QEMU/KVM VM via `just vm-test`), **never** directly on the dev workstation. Never mutate the dev workstation's firewall, DNS, systemd, or user-session state. Only unit tests and static/build checks (`just ci`) run on the host.

## Rust Standards (`kerryhatcher/rusty-dev`)
* **Edition & MSRV**: Rust Edition 2024, Cargo Resolver v3, MSRV `1.96`. Bump MSRV in its own dedicated PR (`chore: bump MSRV to X.Y`), updating `Cargo.toml`, `.github/workflows/ci.yml`, `AGENTS.md`, `README.md`, and `Cargo.lock` together.
* **Safety**: `unsafe_code = "forbid"` workspace-wide. Never call `unwrap()`, `expect()`, or unchecked indexing on external/untrusted input (network packets, HTTP payloads, file contents, CLI arguments).
* **Lint Exceptions**: Never use bare `#[allow(...)]`. Always use `#[expect(clippy::..., reason = "...")]`.
* **Testing**: Follow regression-test-first for bug fixes (write failing test, verify failure, implement fix, verify pass in the same PR).
* **Supply Chain**: Keep `Cargo.lock` committed, use `--locked` in CI/builds, prefer pure-Rust backends (`rustls`), and keep `deny.toml` and `supply-chain/` passing (`cargo deny check`, `cargo vet --locked`).

## Licensing Policy
* Client, local service, CLI, GUI, and shared crates (`eep-core`, `eep-client`, `eep-service`, `eep-cli`, `eep-gui`): dual-licensed **`MIT OR Apache-2.0`**.
* Web API and Web UI (`crates/eep-api`, `web/`, `deploy/docker/`, `deploy/helm/`): **`AGPL-3.0-only`**.

## Commits & Releases
* Use **Conventional Commits** (`feat:`, `fix:`, `docs:`, `chore:`, `ci:`, `refactor:`, `test:`, and `!` for breaking changes).
* Never manually edit `version` in `Cargo.toml` or `CHANGELOG.md`; releases are managed by `release-plz`.
