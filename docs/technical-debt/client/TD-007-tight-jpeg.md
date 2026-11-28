---
id: TD-007
title: Tight without JPEG in the client
component: client
type: pending-feature
priority: P3
status: resolved
target-phase: v0.4
created-on: 2026-11-26
updated-on: 2026-11-26
---

# TD-007: Tight without JPEG in the client

## Context
Tight supports fill and basic (copy/palette/gradient). JPEG is not supported, so the quality levels (-32 to -23) are not advertised.

## Impact
On slow networks and with photographic content, servers like TigerVNC would deliver far fewer bytes with JPEG.

## Where
- `core/crates/openvnc-codecs/src/lib.rs` (Tight decoder)

## Proposed solution
1. Add a JPEG decoder from an audited crate (no in-house codec).
2. Advertise the quality pseudo-encodings.
3. Include the JPEG path in the `codecs` fuzzing target.

## Completion criteria
- [ ] Tight JPEG decoded against Xvnc
- [ ] Fuzzing covering the JPEG path

## References
- Source: `PLAN.md` (branch `fase-2`, commit 9a0df7e), section "Consolidated progress (after v0.3)".

## History
- 2026-11-26: recorded from the analysis of phases 0 to 3.
- 2026-11-26: Tight JPEG subtype decoded with jpeg-decoder (16 MiB limit, dimensions checked against the rectangle, RGB and grayscale); the client advertises JPEG quality level 8 (-24). Corrupted JPEG test added.
