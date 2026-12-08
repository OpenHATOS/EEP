# Contributing to OpenHATOS EEP

## Development Workflow

1. Format, lint, document, and test locally before opening a pull request:
   ```bash
   just ci
   ```
2. For changes touching `eep-service` networking, DNS, `nftables`, or download scanning, run the isolated Fedora 45 QEMU/KVM functional suite (never run firewall/DNS mutations directly on your dev workstation):
   ```bash
   just vm-test
   ```
3. Write a failing regression test before fixing any bug and include both in the same PR.

## Commit & PR Conventions

* All pull request titles must follow **Conventional Commits**:
  `feat:`, `fix:`, `docs:`, `chore:`, `ci:`, `refactor:`, `test:` (with optional `(scope)` and `!` for breaking changes).
* Never manually edit `version` in `Cargo.toml` or `CHANGELOG.md`; releases are managed by `release-plz`.

## Contribution Licensing

Unless you explicitly state otherwise:
* Any contribution intentionally submitted for inclusion in the client/local/shared crates (`eep-core`, `eep-client`, `eep-service`, `eep-cli`, `eep-gui`) is dual-licensed under **MIT OR Apache-2.0** (as defined in Apache-2.0 Section 5), without any additional terms or conditions.
* Any contribution intentionally submitted for inclusion in the web server/UI components (`crates/eep-api`, `web/`, `deploy/docker/`, `deploy/helm/`) is licensed under **AGPL-3.0-only**.
