# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/OpenHATOS/EEP/releases/tag/eep-service-v0.1.0) - 2026-12-09

### Added

- *(scanner)* add fanotify synchronous on-access execution blocking ([#58](https://github.com/OpenHATOS/EEP/pull/58))
- *(detection)* add persistent foothold auditing for Linux persistence vectors ([#57](https://github.com/OpenHATOS/EEP/pull/57))
- *(recovery)* add Btrfs snapshot-backed autonomous ransomware rollback ([#56](https://github.com/OpenHATOS/EEP/pull/56))
- *(detection)* implement ransomware canaries and entropy-burst detection ([#55](https://github.com/OpenHATOS/EEP/pull/55))
- *(detection)* add eBPF process execution and parent-child lineage telemetry ([#54](https://github.com/OpenHATOS/EEP/pull/54))
- *(gui)* add GNOME desktop notifications and system tray status indicator ([#53](https://github.com/OpenHATOS/EEP/pull/53))
- *(scanner)* add YARA rule engine and bounded archive unpacking ([#52](https://github.com/OpenHATOS/EEP/pull/52))
- *(feeds)* add Ed25519 signature verification and atomic rollback for threat feeds ([#51](https://github.com/OpenHATOS/EEP/pull/51))
- *(security)* enforce Polkit authorization and agent tamper protection ([#50](https://github.com/OpenHATOS/EEP/pull/50))
- *(network)* prevent DNS bypass by blocking rogue DNS, DoH, and DoT egress ([#49](https://github.com/OpenHATOS/EEP/pull/49))
- implement local-only Fedora 45 EEP MVP and QEMU/KVM test harness
- scaffold multi-crate workspace, Nuxt static UI, and Helm deployment

### Fixed

- *(deps)* update rust crate nix to 0.32 ([#64](https://github.com/OpenHATOS/EEP/pull/64))

### Other

- achieve rusty-dev L3 enterprise compliance and split licensing
