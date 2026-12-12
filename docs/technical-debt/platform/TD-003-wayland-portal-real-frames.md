---
id: TD-003
title: "Wayland: portal with real frames and RemoteDesktop input not tested"
component: platform
type: test-gap
priority: P1
status: open
target-phase: v0.4
created-on: 2026-11-26
updated-on: 2026-12-12
---

# TD-003: Wayland: portal with real frames and RemoteDesktop input not tested

## Context
The PipeWire, server, vncviewer path was verified with a `videotestsrc` node (`OPENVNC_PIPEWIRE_NODE`, which skips the portal). xdg-desktop-portal-wlr 0.7 requires a GPU, does not deliver frames in the container and does not implement RemoteDesktop.

## Impact
Real usage (GNOME/KDE with the portal) has no evidence of working, neither for capture nor for input.

## Where
- `core/crates/openvnc-platform/src/wayland.rs`
- `ci/wayland/run.sh`

## Proposed solution
1. Test on GNOME and KDE with a GPU (physical machine or VM with virgl).
2. Validate the portal consent flow and session restore.
3. Validate keyboard and mouse input via RemoteDesktop.

## Completion criteria
- [x] Real frames via the portal on GNOME
- [ ] Real frames via the portal on KDE
- [ ] RemoteDesktop input verified end to end

## References
- Source: `PLAN.md` (branch `fase-2`, commit 9a0df7e), section "Consolidated progress (after v0.3)".

## History
- 2026-11-26: recorded from the analysis of phases 0 to 3.
- 2026-11-26: reassessed. **Impossible in this environment:** the portal-wlr path (headless sway) is already covered by the `wayland` CI job, but the criteria ask for GNOME and KDE. xdg-desktop-portal-gnome and -kde require gnome-shell/kwin with a systemd user session and show a screen picker that asks for interactive consent on the first session (with no prior restore token). This does not run in an automated way on this session's Windows nor in the podman VM (2 GB of RAM, no systemd). It needs a Linux machine with GNOME and another with KDE, with someone to accept the dialog once.
- 2026-11-26: new attempt on podman: the GNOME stack (mutter 48.7, gnome-shell, xdg-desktop-portal-gnome, Debian trixie) requires 564 packages in a shared 2 GB VM, and the portal still requires a click on the consent dialog on the first session, with no input device in headless mode. Impossibility maintained.
- 2026-12-12: the Linux packages were built without the `wayland` feature and GNOME sessions were taken for X11 (XWayland sets `DISPLAY`). Both fixed, and the portal permission is now remembered. Verified on Ubuntu with GNOME: real 1920x1080 frames reached the client over TLS, and a restart did not ask for permission again. Input is still to be verified.
