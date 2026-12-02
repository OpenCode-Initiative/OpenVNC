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

## Update: robustness of the native codec

- The `native_feed` fuzz target (`fuzz/fuzz_targets/native_feed.rs`) covers `decode_payload`
  (with a canonical re-encode check) and the streaming `Decoder`. It has not been run yet: it
  needs a nightly toolchain and `cargo-fuzz`.
- `openvnc-protocol/tests/stress.rs` is a deterministic stress battery (set the iteration count
  with `OPENVNC_STRESS_ITERS`). It found and fixed: quadratic decoding in `Decoder`, four
  encode/decode asymmetries, incomplete capability deduplication, and the HELLO header version
  rule.
- `native_hostile_peers` (reference host) sends malformed, oversized, out-of-order and truncated
  frames before authentication plus 200 dropped connections, then checks that a real client still
  connects over TCP+TLS and QUIC.
- Host tests also cover ticket reuse under a race (`ticket_single_use_under_race`), idle
  pre-auth sockets from many addresses (`native_preauth_flood_many_addresses`, which found that
  they took every `max_clients` place: the client limit is now taken only after authentication,
  with a separate `MAX_PREAUTH` pool), the limit itself (`native_client_limit_after_auth`) and QUIC
  through a proxy dropping 10% of the datagrams (`native_quic_packet_loss`).
- `native_feed` ran under cargo-fuzz with AddressSanitizer (nightly, Windows MSVC) for 300 s:
  11 million executions, coverage settled at 1467 edges, no crash. On Windows the ASan runtime
  (`clang_rt.asan_dynamic-x86_64.dll`, in the MSVC `bin/Hostx64/x64` folder) must be on `PATH`.
- The RFB listener had the same pre-auth problem as the native one; both now share the host
  `Slot` (per-IP + `MAX_PREAUTH`, client place taken after authentication), covered by
  `rfb_preauth_flood_and_client_limit`.
- Still open: a recurring fuzz run (nightly job or before each protocol change).
