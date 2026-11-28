---
id: TD-005
title: QUIC is not wired to the server or the client and was not measured on a real network
component: transport
type: pending-feature
priority: P2
status: resolved
target-phase: v0.4
created-on: 2026-11-26
updated-on: 2026-11-26
---

# TD-005: QUIC is not wired to the server or the client and was not measured on a real network

## Context
The QUIC transport (quinn) has a handshake and 4 streams with tests, but only as a transport. On loopback it lost to TCP (about 2.3 Gbit/s versus 26 Gbit/s on Windows). It depends on the native protocol (Phase 4).

## Impact
There is no evidence that QUIC brings any gain. Unused code tends to go stale.

## Where
- `core/crates/openvnc-transport/src/quic.rs`
- `core/crates/openvnc-transport/examples/bench_transport.rs`
- `servers/reference/src/native.rs` (server: QUIC and TCP+TLS on the same port)
- `core/crates/openvnc-client/src/native.rs` (client with fallback)
- `clients/cli/src/main.rs` (`openvnc native` subcommand)

## Proposed solution
1. Measure on a network with loss and latency (netem) against TCP+TLS.
2. Integrate together with `openvnc-protocol`.
3. Create the equivalent input-under-load test on TCP for comparison.

## Completion criteria
- [x] Measurement with netem (loss and latency) documented
- [x] Server and client using QUIC with TCP+TLS fallback
- [x] Decision recorded on whether to keep QUIC as the default

## References
- Source: `PLAN.md` (branch `fase-2`, commit 9a0df7e), section "Consolidated progress (after v0.3)".

## History
- 2026-11-26: recorded from the analysis of phases 0 to 3.
- 2026-11-26: native protocol wired to the server (`--native <addr>` or `native_listen`, UDP and TCP on the same port, the same session for both transports, a window of 2 frames without ACK, RAW/ZLIB tiles) and to the client (`NativeClient`, Auto mode tries QUIC and falls back to TCP+TLS with the same certificate verification). The loopback tests `native_quic` and `native_tcp_tls` pass, including refusal of a wrong password. Decision: Auto (QUIC first) stays as the client default, since the fallback does not reduce security and QUIC avoids head-of-line blocking between input and graphics; revisit after the measurement. **Impossible in this environment:** the netem measurement requires Linux with `tc`/network privileges, unavailable on this session's Windows. Only this item remains.
- 2026-11-26: netem measurement on the loopback of a Linux container (podman, `--cap-add NET_ADMIN`, script `ci/netem/run.sh`, `bench_transport 32 MiB, 200 pings`). Delay per direction (RTT = 2x):

| netem | TCP | TLS 1.3 | QUIC | RTT p99 TCP / TLS / QUIC | QUIC input RTT with saturated graphics (p50 / p99) |
|---|---|---|---|---|---|
| none | 14.65 Gbit/s | 17.40 Gbit/s | 3.08 Gbit/s | 0.17 / 0.24 / 0.25 ms | 0.37 / 2.05 ms |
| 25 ms | 0.21 Gbit/s | 0.01 Gbit/s | 0.15 Gbit/s | 50.6 / 51.1 / 51.3 ms | 50.5 / 51.3 ms |
| 25 ms, 1% loss | 0.09 Gbit/s | 0.03 Gbit/s | 0.01 Gbit/s | 302.6 / 307.2 / 178.5 ms | 60.0 / 126.0 ms |
| 50 ms, 3% loss | 0.04 Gbit/s | 0.01 Gbit/s | 0.00 Gbit/s | 409.5 / 464.0 / 428.8 ms | 140.7 / 429.4 ms |

Reading: in bulk throughput QUIC (quinn, default congestion control) loses to TCP under loss. With 1% loss, however, the ping p99 drops from ~305 ms (TCP/TLS) to 178 ms, and the input channel keeps a p99 of 126 ms even with the graphics channel saturated, the case that motivates QUIC (no head-of-line blocking between input and graphics). With 3% loss there is no advantage. Decision maintained: Auto mode (QUIC first, TCP+TLS fallback) stays the default because of input latency; QUIC throughput under loss becomes future tuning work (BBR and quinn windows), outside this item.
