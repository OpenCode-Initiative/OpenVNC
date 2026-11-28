---
id: TD-009
title: TightVNC 2.x on Windows delivers a black image
component: interop
type: known-bug
priority: P3
status: open
target-phase: v1.0
created-on: 2026-11-26
updated-on: 2026-11-26
---

# TD-009: TightVNC 2.x on Windows delivers a black image

## Context
Against TightVNC 2.x (Windows, RFB 3.8, auth None) the 4480x1440 screenshot came out entirely black. An independent Raw client received the same, so suspicion falls on the server (session or capture), not on the decoder.

## Impact
Inconclusive result in the interoperability matrix for a v1.0 target server.

## Where
- `docs/compatibility.md` (TightVNC 2.x section)

## Proposed solution
1. Repeat with an active interactive session and a single monitor.
2. Document the TightVNC configuration that fixes it, or confirm it as a server limitation.

## Completion criteria
- [ ] Cause identified and recorded in `docs/compatibility.md`

## References
- Source: `PLAN.md` (branch `fase-2`, commit 9a0df7e), section "Consolidated progress (after v0.3)".

## History
- 2026-11-26: recorded from the analysis of phases 0 to 3.
- 2026-11-26: reassessed. **Impossible in this session:** TightVNC 2.x is not installed on this machine, and installing it creates a Windows service that would expose the real screen. That requires user authorization, which was not given. Reproduction is still pending (P3, v1.0).
- 2026-11-26: reproduction attempt with openvnc-server on this machine (a single monitor, 2560x1440, interactive session). DXGI and GDI (`OPENVNC_CAPTURE=gdi`) deliver the correct screen, both through the CLI and through a minimal RFB client requesting only Raw or only Hextile (3649 of 3697 samples not black). Does not reproduce. The original report (4480x1440, loopback refused) points to two monitors and to a server that refuses loopback, which openvnc-server does not do; TightVNC does by default. Reproducing it requires the two-monitor setup.
