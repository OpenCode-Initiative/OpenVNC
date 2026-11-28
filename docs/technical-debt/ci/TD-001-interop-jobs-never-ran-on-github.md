---
id: TD-001
title: Interop jobs never ran on GitHub Actions
component: ci
type: test-gap
priority: P0
status: resolved
target-phase: v0.3
created-on: 2026-11-26
updated-on: 2026-11-26
---

# TD-001: Interop jobs never ran on GitHub Actions

## Context
The three jobs only passed in a local container reproducing the same steps. The `fase-1` and `fase-2` branches were not merged into `main`.

## Impact
The v0.2 acceptance (TigerVNC at 29.9 FPS) and the v0.3 acceptance (VeNCrypt against Xvnc) have no reproducible proof in CI. Runner differences (packages, permissions, containers) can break the jobs.

## Where
- `.github/workflows/ci.yml` (jobs `interop-reference`, `wayland`, `interop-tls`)
- `ci/interop/run.sh`, `ci/wayland/run.sh`, `ci/tls/run.sh`

## Proposed solution
1. Merge the phase work into the main branch.
2. Run the workflow on GitHub and fix environment differences.
3. Make the three jobs required in branch protection.

## Completion criteria
- [x] `interop-reference` green on GitHub
- [x] `wayland` green on GitHub
- [x] `interop-tls` green on GitHub

## References
- Source: `PLAN.md` (branch `fase-2`, commit 9a0df7e), section "Consolidated progress (after v0.3)".

## History
- 2026-11-26: recorded from the analysis of phases 0 to 3.
- 2026-11-26: reassessed. **Impossible in this session:** running on GitHub Actions requires a push and execution on the remote repository, which depend on explicit authorization from the maintainer (no commit or push was authorized). As a mitigation, the `ci/x11` and `ci/netem` scripts were run locally in a Linux container (podman) with the same base image as the jobs.
- 2026-11-26: run 45768367111 (commit 74796aa) failed on fmt, clippy (`map_or` in x11.rs), deny (rust-toolchain.toml asked for the musl toolchain in the container), audit (RUSTSEC-2025-0008 in openh264-sys2 0.6) and x11-shm (the two X11 tests ran in parallel and the Damage one drew on the screen during the comparison). Fixed in commit 4a5faf7 (openh264 0.9, `rust-version: stable` in deny, `--test-threads=1`). Run 45769347328: all jobs green, including interop-reference, interop-tigervnc, interop-tightvnc, interop-tls, wayland and x11-shm.
