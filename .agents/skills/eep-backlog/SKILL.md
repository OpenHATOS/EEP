---
name: eep-backlog
description: Work the OpenHATOS EEP GitHub backlog one issue at a time, from milestone-ordered selection through verified closure. Use when asked to pick the next EEP issue, run a backlog campaign, or resume an EEP backlog checkpoint.
---

# EEP backlog workflow

Use the current [project instructions](../../../AGENTS.md). The backlog is in
[`OpenHATOS/EEP`](https://github.com/OpenHATOS/EEP/issues) and its
[milestones](https://github.com/OpenHATOS/EEP/milestones) (`v0.2` through
`v0.9`). Work on one issue at a time, honoring the user's current completion
target and scope.

## Select or resume

1. Reconcile any active issue with GitHub, its branch, and its PR. Check the
   issue and PR for a hold before resuming. Verify reports of a merge or a
   blocker against live GitHub state (`gh issue view`, `gh pr list`). Follow
   [Handle a hold](#handle-a-hold) if a hold still applies.
2. When ready to select, inspect open issues, milestones, dependencies, and
   open PRs. Prefer the earliest open milestone (`v0.2` → `v0.3` → …) and read
   a candidate's acceptance criteria and blockers before claiming it. Prefer
   clearly scoped work that can be verified with host checks (`just ci`) and
   the isolated Fedora 45 QEMU/KVM VM (`just vm-test`). Skip issues on hold
   and work already owned by another PR.
3. Base the issue's topic branch (or a dedicated worktree when directed) on
   current `origin/main` using a descriptive branch name (e.g.,
   `feat/issue-9-dns-bypass`). Record the issue, milestone, branch/worktree,
   and next verification step so a later turn can resume cleanly.

Use native GitHub dependency links when an issue must land before another can
proceed. Use ordinary cross-references for related work. Check for duplicates
before filing a follow-up, describe the actual gap and acceptance criteria,
and assign it to the appropriate milestone.

## Implement and verify

- When the user requests Sheepdog, use it to coordinate implementation and
  independent review according to the user's current role preferences. Treat
  routine agent permission prompts as requests to inspect the exact command
  and approve only the authorized scope.
- Keep the patch tied to the issue's acceptance criteria and `AGENTS.md`:
  - Edition 2024, MSRV `1.96`, `unsafe_code = "forbid"`, and
    `#[expect(clippy::..., reason = "...")]` (never bare `#[allow]`).
  - Split licensing: `MIT OR Apache-2.0` for client/local/shared crates
    (`eep-core`, `eep-client`, `eep-service`, `eep-cli`, `eep-gui`) and
    `AGPL-3.0-only` for `crates/eep-api`, `web/`, `deploy/docker/`, and
    `deploy/helm/`.
  - Regression-test-first for bug fixes; no panics on untrusted input.
- Run `just ci` (`fmt-check`, `clippy -D warnings`, `doc -D warnings`, `test`,
  `deny`, `audit`, `vet`, `zizmor`, `maturity`) and relevant focused checks.
- For changes touching `eep-service` networking (`nftables`, DNS filter,
  `systemd-resolved`), file watching/scanning, quarantine, Polkit, or Fedora
  systemd units, run functional tests **strictly inside the isolated Fedora 45
  QEMU/KVM VM** via `just vm-test` — never mutate the dev workstation's
  firewall, DNS, or systemd state.
- For changes touching `web/` or `deploy/helm/`, also verify `just
  web-generate` (and `npm audit`) or `just helm-check`.
- Freeze the candidate for independent review when using the Sheepdog
  workflow, address concrete findings, and re-verify. Record exact commands,
  results, and any remaining verification gaps.

## Land and reassess

- Fetch `origin/main` before committing and again before pushing. Incorporate
  new `main` changes and rerun relevant checks if integration changes the
  candidate.
- Use **Conventional Commits** for commits and PR titles so
  `.github/workflows/pr-title.yml` and `release-plz` pass. Never manually edit
  `version` in `Cargo.toml` or `CHANGELOG.md`.
- Push the topic branch and open a PR that links the issue (e.g., `Fixes #9`)
  and records exact verification commands, results, and material limits.
- Check live branch rules, required checks (`CI`, `PR Title`, `Maturity`), and
  review findings for the exact PR head; address actionable findings and
  re-verify. Merge only with the user's authorization, matching the verified
  head.
- Verify the PR merged and the issue closed. Count each finished issue once
  (drafts, held issues, and new follow-ups do not count). Report the count and
  links, then reread the backlog and reassess the best next issue. Stop when
  the requested target is reached.

## Handle a hold

When the user requests a pause or an approval hold, stop work on that issue.
If authorized, preserve eligible in-progress work on a linked branch and in a
draft PR. Record the exact hold reason, what was verified, and what remains on
the issue and in the draft PR. Keep the issue open and clearly marked blocked.
Reassess and pick a different eligible issue only when the user authorizes
continuing past the hold.
