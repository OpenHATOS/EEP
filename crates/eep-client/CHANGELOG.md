# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/OpenHATOS/EEP/releases/tag/eep-client-v0.1.0) - 2026-12-09

### Added

- *(detection)* add persistent foothold auditing for Linux persistence vectors ([#57](https://github.com/OpenHATOS/EEP/pull/57))
- *(recovery)* add Btrfs snapshot-backed autonomous ransomware rollback ([#56](https://github.com/OpenHATOS/EEP/pull/56))
- *(detection)* add eBPF process execution and parent-child lineage telemetry ([#54](https://github.com/OpenHATOS/EEP/pull/54))
- *(gui)* add GNOME desktop notifications and system tray status indicator ([#53](https://github.com/OpenHATOS/EEP/pull/53))
- *(security)* enforce Polkit authorization and agent tamper protection ([#50](https://github.com/OpenHATOS/EEP/pull/50))
- *(network)* prevent DNS bypass by blocking rogue DNS, DoH, and DoT egress ([#49](https://github.com/OpenHATOS/EEP/pull/49))
- implement local-only Fedora 45 EEP MVP and QEMU/KVM test harness
- scaffold multi-crate workspace, Nuxt static UI, and Helm deployment
