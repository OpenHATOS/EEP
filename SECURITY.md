# Security Policy

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report vulnerabilities privately through **GitHub Private Vulnerability Reporting**:

* Navigate to **Security → Advisories → Report a vulnerability** in [OpenHATOS/EEP](https://github.com/OpenHATOS/EEP/security/advisories/new).

Include as much of the following as possible:
* Affected crate(s), component (`eep-service`, `eep-api`, `eep-cli`, `eep-gui`, `web/`), and version/commit.
* Step-by-step reproduction instructions or a minimal proof of concept.
* Impact assessment and any suggested mitigation.

## Response Targets

| Milestone | Target SLA |
| :--- | :--- |
| Initial acknowledgment | Within **3 business days** |
| Triage & severity confirmation | Within **7 business days** |
| Fix or documented mitigation | Within **30 calendar days** (accelerated for critical/actively exploited issues) |

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` / `main` | Yes |

## Coordinated Disclosure Process

1. Maintainers reproduce and fix the issue in a private GitHub Security Advisory fork.
2. A patched release is published and tagged.
3. A GitHub Security Advisory and CVE are published once the fix is available.
4. For published Rust crates, an advisory is submitted to `rustsec/advisory-db` and severely affected crates.io versions are yanked.
