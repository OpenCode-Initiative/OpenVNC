---
id: TD-010
title: openvnc-protocol and openvnc-ffi are empty skeletons
component: protocol
type: pending-feature
priority: P1
status: resolved
target-phase: v0.4
created-on: 2026-11-26
updated-on: 2026-11-26
---

# TD-010: openvnc-protocol and openvnc-ffi are empty skeletons

## Context
The crates have existed since Phase 0 with only the version constant. The RFC specification was not written.

## Impact
Blocks Phase 4 (native protocol, QUIC, video, clipboard) and Phase 5 (C ABI and bindings).

## Where
- `core/crates/openvnc-protocol/src/lib.rs`
- `core/crates/openvnc-ffi/src/lib.rs`
- `docs/RFC/` (empty), `docs/protocol-native.md`, `docs/abi/c-api.md`

## Proposed solution
1. Write the RFC in `docs/RFC/` (framing, messages, capabilities, limits).
2. Implement sans-IO framing with fuzzing.
3. Define the C ABI with opaque handles and cbindgen.

## Completion criteria
- [x] RFC v0 published for review
- [x] Framing implemented with tests and a fuzzing target

## References
- Source: `PLAN.md` (branch `fase-2`, commit 9a0df7e), section "Consolidated progress (after v0.3)".

## History
- 2026-11-26: recorded from the analysis of phases 0 to 3.
- 2026-11-26: sans-IO framing and all messages implemented in `openvnc-protocol` (with clipboard, files, limits and tests), RFC in `docs/RFC/0001-native-protocol.md` and initial C ABI in `openvnc-ffi` (`include/openvnc.h`). Still missing: server and client using the protocol (see TD-005) and header generation via cbindgen.
- 2026-11-26: server and client use the protocol (see TD-005). Instead of cbindgen (an external tool in the build), the hand-written header gained the `header_in_sync` test, which fails if an exported function is missing from the header, if the header declares a nonexistent function or if a return code diverges. Resolved.
