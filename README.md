# EEP — Enterprise Endpoint Protection

> [!IMPORTANT]
> OpenHATOS EEP is now part of [Zorva](https://github.com/OpenHATOS/zorva).
> For current installation and usage instructions, see the
> [Zorva documentation](https://openhatos.github.io/zorva/).

Multi-crate Rust workspace, static Nuxt web console, and Kubernetes Helm deployment for **OpenHATOS Enterprise Endpoint Protection (EEP)**.

## Architecture

```text
eep-cli / eep-gui ──► eep-service (local daemon) ──► eep-api (K8s / Helm) ◄── web/ (Nuxt static UI)
```

* **`crates/eep-core`**: Shared domain models, protocol contracts, defaults, and RFC 9457 error types.
* **`crates/eep-client`**: Shared `reqwest` (`rustls`) HTTP clients (`LocalServiceClient` and `ApiClient`).
* **`crates/eep-service`**: Local endpoint daemon exposing a local control API (`127.0.0.1:9443`) and optionally syncing heartbeats to `eep-api` when `EEP_API_URL` is configured.
* **`crates/eep-api`**: Containerized Axum Web API (`0.0.0.0:8080`) with `/healthz`, `/readyz`, CORS, and fleet/endpoint endpoints.
* **`crates/eep-cli`**: Command-line interface (`clap`) targeting `eep-service` with `--json` output support.
* **`crates/eep-gui`**: Cross-platform desktop GUI (`iced`) targeting `eep-service` asynchronously.
* **`web/`**: Static Nuxt 3 web UI (`ssr: false`) consuming `eep-api`.
* **`deploy/docker/Dockerfile.api`**: Multi-stage `cargo-chef` container build running as non-root on distroless.
* **`deploy/helm/eep-api/`**: Kubernetes Helm chart for deploying `eep-api`.

## Quickstart

### Run Rust checks

```bash
just ci
```

### Run the local stack

Start the Web API:

```bash
just run-api
```

Start the local endpoint service connected to the API (omit `EEP_API_URL` to run standalone):

```bash
EEP_API_URL=http://127.0.0.1:8080 just run-service
```

Query or control the local service from the CLI or GUI:

```bash
just run-cli status
just run-cli sync
just run-gui
```

### Build the Nuxt static UI

```bash
NUXT_PUBLIC_API_BASE=http://localhost:8080 just web-generate
```

### Validate the Kubernetes Helm chart

```bash
just helm-check
```

## MSRV Policy

The Minimum Supported Rust Version (MSRV) is **1.96** (Edition 2024, N-4 policy) and is enforced in CI. MSRV bumps are made in dedicated `chore: bump MSRV` pull requests.

## Licensing

* **Client, local service, CLI, GUI, and shared library crates** (`eep-core`, `eep-client`, `eep-service`, `eep-cli`, `eep-gui`): Dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
* **Web API and Web UI** (`crates/eep-api`, `web/`, `deploy/docker/`, `deploy/helm/`): Licensed under [AGPL-3.0-only](LICENSE-AGPL-3.0).
