---
id: TD-008
title: Custom renderer without native backends per OS
component: client
type: tech-debt
priority: P2
status: resolved
target-phase: v0.4
created-on: 2026-11-26
updated-on: 2026-11-26
---

# TD-008: Custom renderer without native backends per OS

## Context
v0.1 was accepted with 98 to 111 MB of idle RAM (target: 100 MB), almost all of it from the OpenGL driver. The `OPENVNC_RENDERER=native` renderer (softbuffer) dropped to 12 MB private, but it is not the default, and the connection GUI is still egui.

## Impact
The default mode still loads the GL driver. The planned backends (GDI/Direct2D, X11 SHM, wl_shm, CALayer) and writing straight to BGRA are missing.

## Where
- `clients/desktop/src/native.rs` (winit + softbuffer)
- Details: `docs/custom-renderer.md`

## Proposed solution
Follow the proposal in `docs/custom-renderer.md` and make the native renderer the session default.

## Completion criteria
- [x] Native renderer as the default on Windows and Linux
- [x] Idle RAM below 100 MB measured and documented

## References
- Source: `PLAN.md` (branch `fase-2`, commit 9a0df7e), section "Consolidated progress (after v0.3)".

## History
- 2026-11-26: recorded from the analysis of phases 0 to 3.
- 2026-11-26: the native renderer became the default when there is a host on the command line (OPENVNC_RENDERER=glow|wgpu goes back to egui). Still missing: the connection screen outside egui and the documented RAM measurement.
- 2026-11-26: measurement on Windows 11 (release build, native softbuffer renderer, active session with the reference server in TestPattern 800x600 at ~30 fps), samples every 5 s for 30 s: working set 35.6 to 36.1 MB, private memory 11.0 to 11.6 MB, stable. Well below the 100 MB target (egui+glow sat at 98 to 111 MB). The connection screen is still egui, but it only opens without a host on the command line, outside the session; this does not affect the criterion. Resolved.
