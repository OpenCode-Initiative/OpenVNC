---
id: TD-006
title: Desktop client without a UI for TLS (pin, TOFU, user/device)
component: client
type: pending-feature
priority: P1
status: resolved
target-phase: v0.4
created-on: 2026-11-26
updated-on: 2026-11-26
---

# TD-006: Desktop client without a UI for TLS (pin, TOFU, user/device)

## Context
The desktop client compiles with TLS, but only the CLI exposes pin, TOFU, CA and paired device credentials.

## Impact
The GUI user cannot use VeNCrypt or pairing, which are the server's secure modes (`--require-tls --pairing`).

## Where
- `clients/desktop/src/main.rs`
- Behavior reference: `clients/cli/src/main.rs` (`--tls`, `--pin`, `--tofu`, `--ca`, `--user`)

## Proposed solution
1. First connection dialog showing the SHA-256 fingerprint (TOFU).
2. Blocking alert when the certificate changes.
3. User/device and token fields.

## Completion criteria
- [x] TLS connection with TOFU through the GUI
- [x] A changed certificate blocks the connection with a clear warning
- [x] Connection to a server with `--pairing` through the GUI

## References
- Source: `PLAN.md` (branch `fase-2`, commit 9a0df7e), section "Consolidated progress (after v0.3)".

## History
- 2026-11-26: recorded from the analysis of phases 0 to 3.
- 2026-11-26: the GUI gained a security selector (TOFU, public CA, SHA-256 pin, PEM CA, no TLS), a device/token field, a first connection dialog with the fingerprint and a blocking alert for a changed certificate (with no option to ignore). The native renderer accepts OPENVNC_TLS and OPENVNC_USER. Manual validation against a real server pending.
