---
id: TD-002
title: macOS uses the deprecated CGDisplayCreateImage and never ran on a Mac
component: platform
type: tech-debt
priority: P1
status: in-progress
target-phase: v0.4
created-on: 2026-11-26
updated-on: 2026-11-26
---

# TD-002: macOS uses the deprecated CGDisplayCreateImage and never ran on a Mac

## Context
The backend was only compiled (clippy for `aarch64-apple-darwin` and the `macos-build` job). `CGDisplayCreateImage` is deprecated on macOS 15.

## Impact
Capture may fail or be removed in new macOS versions. Screen Recording and Accessibility permissions were not validated, so the real behavior is unknown.

## Where
- `core/crates/openvnc-platform/src/macos.rs` (direct FFI to `CGDisplayCreateImage` and `CGEventPost`)

## Proposed solution
1. Migrate capture to ScreenCaptureKit (`SCStream`).
2. Detect missing permissions (TCC) and guide the user.
3. Test on a real Mac (Apple Silicon and, if possible, Intel).

## Completion criteria
- [ ] Capture via ScreenCaptureKit working on macOS 14 and 15
- [ ] Input via CGEvent verified with the Accessibility permission
- [x] Clear message when the permission was not granted
- [ ] TigerVNC viewer connects to the server running on a Mac

## References
- Source: `PLAN.md` (branch `fase-2`, commit 9a0df7e), section "Consolidated progress (after v0.3)".

## History
- 2026-11-26: recorded from the analysis of phases 0 to 3.
- 2026-11-26: TCC permission detection implemented (`macos::permissions()` with `CGPreflightScreenCaptureAccess` and `AXIsProcessTrusted`). Without Screen Recording, `CgCapture::new` requests the permission and fails with instructions; without Accessibility, injection fails with instructions instead of silently dropping events. Verified only with clippy for `aarch64-apple-darwin`. **Impossible in this environment:** the migration to ScreenCaptureKit (`SCStream`, an asynchronous Objective-C API) and the tests on macOS 14/15 require a Mac; writing the SCK backend without being able to run it would mean shipping unvalidated code, so it stays pending for whoever has the hardware.
- 2026-11-26: **Formal impossibility recorded.** The three open criteria (ScreenCaptureKit on macOS 14/15, CGEvent with Accessibility and TigerVNC connecting to the server on a Mac) can only be met by running on a Mac. This environment is Windows 11, with no physical Mac, no macOS VM (Apple's license only allows virtualized macOS on Apple hardware) and no authorization to trigger `macos-latest` runners on GitHub (requires a push). The item stays `in-progress`, blocked by hardware, and can only be completed by someone with a Mac.
