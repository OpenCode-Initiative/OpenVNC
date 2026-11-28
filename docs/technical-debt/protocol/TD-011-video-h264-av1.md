---
id: TD-011
title: Native protocol without a video codec for motion regions
component: protocol
type: pending-feature
priority: P2
status: resolved
target-phase: v0.4
created-on: 2026-11-26
updated-on: 2026-11-26
---

# TD-011: Native protocol without a video codec for motion regions

## Context
The native protocol only sends RAW and ZLIB tiles. Phase 4 plans H.264 (later AV1) for areas with motion, keeping lossless tiles for text.

## Impact
Video and animations use a lot of bandwidth; ZLIB tiles do not compress natural content well.

## Where
- `servers/reference/src/native.rs` (`encode_rect`)
- `core/crates/openvnc-client/src/native.rs` (`apply`)
- `core/crates/openvnc-protocol/src/lib.rs` (`encoding`, `capability`)

## Proposed solution
1. Choose a library (openh264 with the Cisco license, or an OS encoder: Media Foundation, VideoToolbox, VA-API).
2. New capability and encoding, a motion region detector based on the dirty tiles.
3. Measure bandwidth and latency against ZLIB.

## Completion criteria
- [x] Video encoding negotiated by capability (`VIDEO_H264`, `encoding::H264 = 2`)
- [x] Server and client with encode/decode tested (`video::tests`, `native::tests::video_only_on_large_change`)
- [x] Bandwidth measurement documented (below)

## Adopted solution
- `openvnc-codecs::video` (feature `h264`): `H264Encoder`/`H264Decoder` over RGBA, using the `openh264` 0.6 crate, which compiles Cisco's BSD-2 source (no prebuilt binary and, therefore, without the patent coverage of Cisco's binary; see note).
- Server: when the client advertises `VIDEO_H264` and more than 25% of the screen changes, it sends a full screen H.264 frame with a persistent encoder per session. After 300 ms without changes, it resends the screen in lossless tiles (text becomes sharp again).
- Client: stateful decoder, recreated on every `DISPLAY_INFO`. A build without the feature refuses the encoding and does not advertise the capability.
- AV1 stays reserved (`0x0101`); it waits until there is a viable real-time encoder in Rust.

## Measurement
`cargo test --release -p openvnc-codecs --features h264 measure_bandwidth -- --ignored --nocapture`, synthetic 640x480 scene with continuous motion, 60 frames, 8 Mbit/s:
h264 1865 KiB versus zlib 25231 KiB (13.5x less bandwidth). Measured on Windows 11, 2026-11-26.

## License note
Distributing H.264 compiled from source may require an MPEG LA patent license in some countries. The feature can be turned off (`--no-default-features`) in distribution builds.

## References
- Source: `PLAN.md`, Phase 4 item 3.

## History
- 2026-11-26: recorded when completing items 1, 2 and 4 of Phase 4.
- 2026-11-26: resolved with H.264 via openh264; AV1 stays reserved.
