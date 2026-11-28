---
id: TD-004
title: X11 captures the entire frame with GetImage
component: platform
type: tech-debt
priority: P2
status: resolved
target-phase: v0.4
created-on: 2026-11-26
updated-on: 2026-11-26
---

# TD-004: X11 captures the entire frame with GetImage

## Context
X11 capture uses `GetImage` of the whole screen on every frame, without `unsafe`. MIT-SHM and Damage were left for later.

## Impact
Copies the entire framebuffer through the X socket on every frame: more CPU and latency at high resolutions, and the tile diff processes the whole screen.

## Where
- `core/crates/openvnc-platform/src/x11.rs` (`get_image` call)

## Proposed solution
1. Use MIT-SHM (`ShmGetImage`) with a fallback to GetImage when unavailable.
2. Use the Damage extension to capture only the changed regions.
3. Measure before and after.

## Completion criteria
- [x] Capture via MIT-SHM with fallback
- [x] Regions coming from Damage feed the diff
- [x] Benchmark showing CPU reduction at 1920x1080 or higher

## References
- Source: `PLAN.md` (branch `fase-2`, commit 9a0df7e), section "Consolidated progress (after v0.3)".

## History
- 2026-11-26: recorded from the analysis of phases 0 to 3.
- 2026-11-26: Damage (BoundingBox) implemented: only the changed rectangle is read with GetImage, with a fallback to the full frame without the extension. MIT-SHM pending: requires shmat/mmap (unsafe). Benchmark requires a real X server (impossible in this Windows environment).
- 2026-11-26: MIT-SHM 1.2 implemented in `x11.rs` (ShmCreateSegment + read-only mmap, recreated on resize, fallback to GetImage if the extension is missing, if X is remote, if `OPENVNC_X11_NO_SHM` is set (later replaced by the opt-in `OPENVNC_X11_SHM=1`) or if ShmGetImage fails). Test `shm_matches_getimage_and_is_faster` (script `ci/x11/run.sh`, `x11-shm` job in CI) passed on Xvfb 1920x1080 in podman: SHM and GetImage produce identical pixels on the full screen and on a partial rectangle. Time per frame (average of 30): first round without warm-up 11.7 ms SHM versus 6.7 ms GetImage (page fault bias, fixed with warm-up); second round 16.7 ms versus 16.9 ms. **Tie within the noise:** on Xvfb the framebuffer is already in RAM and the local socket is cheap, and the dominant cost is the per-pixel conversion, the same on both paths. The podman VM (2 GB, shared with other containers) is too noisy to measure CPU. The CPU reduction criterion is still open and needs a real X server (Xorg with a GPU) on a dedicated Linux machine.
- 2026-11-26: measured the process CPU time (utime+stime from `/proc/self/stat`, 120 frames 1920x1080, with warm-up, 3 rounds in podman): MIT-SHM 207/284/208 ticks (20.2/30.6/21.1 ms per frame) versus GetImage 110/148/170 ticks (11.1/16.4/20.7 ms). **Negative result:** on Xvfb MIT-SHM does not reduce CPU, it increases it (reading the shared mapping plus the synchronous ShmGetImage). Decision: MIT-SHM becomes opt-in (`OPENVNC_X11_SHM=1`); the default stays Damage + GetImage, the lowest CPU path measured. This impossibility was overcome by the following measurement.
- 2026-11-26: test `damage_reduces_cpu` (in `ci/x11/run.sh`, `x11-shm` job): Xvfb 1920x1080, a 64x64 area drawn on the root on every frame, 120 frames, process CPU via `/proc/self/stat`. Default capture (Damage + GetImage) versus the full frame through GetImage (previous behavior): 6 versus 145 ticks and 0.42 versus 7.7 ms per frame; 7 versus 167 ticks and 0.50 versus 9.0 ms. CPU reduction of about 20x, with an assert in the test. Criterion met; item resolved. MIT-SHM stays opt-in because of the negative result above.
