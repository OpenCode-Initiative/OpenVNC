# OpenVNC: Implementation Action Plan

> Derived from `CONTEXT.md`. Where the document evolved (VNC2 lightweight client → community OpenVNC with client, reference server and C ABI), this plan adopts the **most recent decision**.

## Consolidated decisions

| Topic | Decision |
|---|---|
| Name | OpenVNC (VNC2 dropped pending a trademark check) |
| License | Apache-2.0, contributions via DCO |
| Language | Rust (reference implementation) |
| Interoperability | Independent protocol specification + C ABI (`openvnc-ffi`) |
| Legacy | RFB 3.3 / 3.7 / 3.8 (RFC 6143), without inventing a "3.9" |
| Transport | TCP (legacy) → TCP+TLS 1.3 (rustls) → QUIC (quinn); P2P/WebRTC optional and late |
| Desktop UI | egui + wgpu + winit |
| Async / logs / config | tokio, tracing, TOML |
| Principles | Do not reinvent RFB, do not create our own codec or cryptography, no cloud dependency |

## Target layout (monorepo)

```
docs/ (architecture, protocol-rfb, protocol-native, security, compatibility, abi/c-api, RFC/)
core/crates/
  openvnc-core         types: PixelFormat, Rect, events, errors
  openvnc-framebuffer  framebuffer, dirty regions, pixel conversion
  openvnc-rfb          handshake, security, messages, encodings (client and server)
  openvnc-codecs       Raw, CopyRect, Hextile, ZRLE, Tight (decoder + encoder)
  openvnc-transport    TCP, TLS, QUIC, reconnect/backoff
  openvnc-security     VNC auth (legacy DES), VeNCrypt/TLS, certificate validation
  openvnc-protocol     native protocol (framing, capabilities)
  openvnc-ffi          C ABI (opaque handles, cbindgen)
clients/desktop, clients/cli   servers/reference   bindings/*   conformance/{protocol-tests,interoperability,fuzzing}
```

## Phase 0: Repository foundation (1 to 2 weeks)

1. Root documents: `README.md`, `LICENSE` (Apache-2.0), `ARCHITECTURE.md`, `PROTOCOL.md`, `SECURITY.md`, `GOVERNANCE.md`, `CONTRIBUTING.md` (DCO), `CODE_OF_CONDUCT.md`.
2. Cargo workspace in `core/` with the empty crates compiling.
3. CI (GitHub Actions): `fmt`, `clippy -D warnings`, `cargo test` on Windows/Linux/macOS, `cargo audit`, `cargo deny` (licenses/advisories).
4. Error (`thiserror`) and logging (`tracing`) conventions, with no logging of passwords/screen content.

**Done when:** CI green on all 3 OSes with an empty workspace.

## Phase 1: v0.1 RFB core + legacy client (MVP)

Execution order (each item with byte-fixture tests):

1. `openvnc-core`: `PixelFormat`, `Rect`, keyboard (X11 keysyms) and mouse events.
2. `openvnc-rfb`: **sans-IO state machine** (pure parser over `&[u8]`, no tokio): version banner, 3.3/3.7/3.8 differences, SecurityTypes, SecurityResult (with reason in 3.8), ClientInit/ServerInit.
3. Authentication: None and VNC Auth (DES), the latter flagged as insecure in the UI.
4. Client messages: SetPixelFormat, SetEncodings, FramebufferUpdateRequest, KeyEvent, PointerEvent, ClientCutText. Server messages: FramebufferUpdate, SetColourMapEntries, Bell, ServerCutText.
5. `openvnc-codecs` (P0): Raw, CopyRect, Hextile, ZRLE (flate2 with an anti-bomb output limit).
6. Rule: only advertise in SetEncodings what is 100% implemented.
7. `openvnc-transport`: TCP with tokio, timeouts, retry limit and backoff.
8. `openvnc-framebuffer`: reusable buffer, dirty tracking, conversion to RGBA.
9. `clients/cli`: connect and save a PNG screenshot (validates the protocol before the GUI).
10. `clients/desktop`: connection screen (host:port), rendering via a wgpu texture with partial updates, mouse/keyboard input, scaling/resizing, network in a separate task (the UI never freezes).
11. Explicit warning for unencrypted connections; SSH tunnel support documented.

**Hardening from the start:** size limits on every length field, checked arithmetic, `cargo-fuzz` on the handshake and encoding parsers, tests with truncated/corrupted messages.

**v0.1 acceptance criteria:** connects to and operates TigerVNC and TightVNC (3.3/3.7/3.8); startup ≤ 2 s; idle RAM ≤ 100 MB; CPU ~0% with a static screen; reconnect/disconnect handled without crashing.

**v0.1 status:** done. All criteria passed except idle RAM: 98 to 111 MB private on Windows with an AMD GPU, almost all of it from the OpenGL driver. The user accepted the value; the fix was left for v0.2 ([docs/custom-renderer.md](docs/custom-renderer.md)).

## Phase 2: v0.2 Reference server + graphics optimization

1. `ScreenCapture` and `InputInjector` traits with implementations: Windows (DXGI Desktop Duplication / SendInput), Linux X11 (XCB+SHM/Damage, XTest), Wayland (PipeWire/portal), macOS (ScreenCaptureKit/CGEvent, permissions).
2. `servers/reference`: RFB 3.8 server (Raw → Hextile/ZRLE), dirty rect detection, CopyRect, multiple clients sharing the stream, TOML config with secure defaults.
3. P1 encodings in the client: Tight, Cursor pseudo-encoding, DesktopSize; P2: ExtendedDesktopSize (multi-monitor).
4. Adaptive FPS (do not render with a static screen; batch under heavy motion).
5. Reproducible benchmarks (`criterion` + fixed scenarios) for CPU, RAM, latency.
6. Custom renderer in the desktop client (GDI/Direct2D, X11 SHM, wl_shm, CALayer) instead of egui+OpenGL during the session, to take the GL driver out of idle RAM. v0.1 closed at 98 to 111 MB private, against a 100 MB target. Details in [docs/custom-renderer.md](docs/custom-renderer.md).

**Acceptance:** the TigerVNC viewer connects to the reference server; a simple animation at 30 FPS with low CPU.

**v0.2 status:** done, with testing caveats on the backends (below). Acceptance verified locally on Xvfb, in a container with the same steps as the `interop-reference` job (which has not run on GitHub yet): the TigerVNC vncviewer receives the test pattern at 29.9 FPS with ~3.5% CPU on the server.

- Backends: test-pattern (all platforms), X11 (GetImage + XTest, no `unsafe`), Windows, Wayland and macOS:
  - **Windows**: DXGI Desktop Duplication (default) with GDI BitBlt as a fallback (`OPENVNC_CAPTURE=gdi`) + SendInput. DXGI tested on this machine (`#[ignore]` test `captures_primary_output`: 10 frames in ~0.31 s, without inspecting content).
  - **Wayland** (feature `wayland`, requires `libpipewire-0.3-dev` and clang): RemoteDesktop+ScreenCast portal (falls back to plain ScreenCast if RemoteDesktop is unavailable) + PipeWire; input through the RemoteDesktop portal. Tested in a container (`ci/wayland/run.sh`, `wayland` job): the PipeWire → server → vncviewer path was verified end to end with a `videotestsrc` node (`OPENVNC_PIPEWIRE_NODE`, which skips the portal). The portal session was exercised up to the backend, but xdg-desktop-portal-wlr 0.7 requires a GPU (`/dev/dri`/gbm) and delivers no frames in the container; **the portal with real frames and RemoteDesktop input were not tested** (portal-wlr has no RemoteDesktop; it needs GNOME/KDE).
  - **macOS**: CoreGraphics `CGDisplayCreateImage` + `CGEventPost`, direct FFI. **Compiled only** (clippy for `aarch64-apple-darwin` and the `macos-build` job); it has never run on a Mac. Pending: migrate to ScreenCaptureKit (`CGDisplayCreateImage` is deprecated on macOS 15) and test the Screen Recording/Accessibility permissions.
  - Left for later: MIT-SHM/Damage on X11 (today it is GetImage of the full frame).
- Client: Tight (no JPEG), Cursor, DesktopSize and ExtendedDesktopSize; tested against Xvnc, including `xrandr`.
- Benchmarks (`cargo bench -p openvnc-codecs`, 1280x720): encode raw 2.4 ms / hextile 2.5 ms / zrle 3.2 ms; decode 0.94 / 0.15 / 1.37 ms.
- Native renderer (`OPENVNC_RENDERER=native openvnc-desktop host`): winit + softbuffer, no GL. It measured a 24 MB working set and 12 MB private on Windows with animation, against 98 to 111 MB for glow. The connection GUI stays on egui.

## Phase 3: v0.3 Security and modern transport

1. TLS 1.3 (rustls) and VeNCrypt for servers that support it; strict certificate validation; pinning/TOFU for self-signed certificates; **no silent downgrade**.
2. QUIC (quinn): handshake and separate streams (control, input, graphics, metadata), still without application logic.
3. Device pairing, revocation, audit logs on the server.
4. Measure QUIC vs TCP before claiming a gain.

**v0.3 status:** done, with caveats. Verified on Windows and in a Linux container (fmt, clippy `-D warnings`, tests, `cargo deny`):

- VeNCrypt (type 19) with X509None/X509Vnc/X509Plain over TLS 1.3 (rustls). Client: `--tls`, `--pin SHA256`, `--tofu`/`--tofu-accept` (known_hosts), `--ca`. When TLS is requested, a server without VeNCrypt is refused (no downgrade). A changed certificate raises a "CERTIFICATE CHANGED" error.
- Interop: `openvnc` client x TigerVNC Xvnc with `-SecurityTypes X509Vnc` (TLS 1.3, right/wrong password, wrong pin, no TLS refused). Script `ci/tls/run.sh` and job `interop-tls`, which ran in a local container but not yet on GitHub.
- Reference server: `--tls`, `--require-tls`, self-signed certificate generated on first use, `fingerprint`; `--pairing` with `pair add/list/revoke` (256-bit token, stores only the SHA-256); JSON lines audit log (connection, TLS, auth ok/failure with reason, revoked, disconnect).
- QUIC (quinn): handshake and 4 streams (control, input, graphics, metadata) as transport only, with tests. It is **not** wired into the server or the client.
- Measurement (`cargo run --release -p openvnc-transport --example bench_transport`), loopback:

| | Windows: throughput | RTT p50 / p99 | Linux (container): throughput | RTT p50 |
|---|---|---|---|---|
| TCP | 26 to 29 Gbit/s | ~30 µs / ~77 µs | 21.8 Gbit/s | 64 µs |
| TLS 1.3 | 15.5 to 16.3 Gbit/s | 32 to 42 µs / ~95 µs | 18.7 Gbit/s | 71 µs |
| QUIC | 2.3 to 2.4 Gbit/s | 44 to 48 µs / 99 to 128 µs | 3.3 Gbit/s | 132 µs |
| QUIC: input with graphics saturating | n/a | ~42 µs / 10 to 11 ms | n/a | 172 µs (p99 2.3 ms) |

  Conclusion: **on loopback QUIC brings no gain**; it costs CPU and throughput. It was not measured on a real network with loss and latency, where the expected benefit (no head-of-line blocking between streams) would show up. There is also no equivalent "input under load" test on TCP, because our own framing is missing, which is left for Phase 4.
- Pending: the desktop client compiles with TLS but has no UI for pin/TOFU yet; the QUIC listener waits until there is a native protocol.

## Consolidated progress (after v0.3)

Phases 0 to 3 delivered (details in the statuses above). Pending items are now recorded in [docs/technical-debt/](docs/technical-debt/README.md), one per file, with a status and a completion criterion.

**Status on 2026-11-26:** resolved TD-006 (TLS UI on desktop), TD-007 (JPEG in Tight) and TD-010 (native protocol and C ABI). In progress: TD-002 (macOS: TCC permissions done, ScreenCaptureKit requires a Mac), TD-004 (X11), TD-005 (QUIC integrated; still needs measuring with netem) and TD-008 (renderer). Depending on infrastructure this environment does not have: TD-001 (GitHub Actions), TD-003 (Wayland with a GPU) and TD-009 (TightVNC).

## Phase 4: v0.4 OpenVNC native protocol

1. Specification in `docs/RFC/` (normative, versioned language): header `Version(2) Type(2) Flags(2) Length(4)` big-endian; messages CLIENT_HELLO…CLOSE; explicit capability negotiation; size limits. Public review before freezing codes.
2. `openvnc-protocol` client/server over QUIC with TCP+TLS fallback; discovery through its own endpoint (never interpret the RFB banner).
3. Video through an established codec (H.264, then AV1) for motion regions; lossless tiles for text.
4. Clipboard and basic file transfer.

**Status:** items 1 to 4 delivered (RFC in `docs/RFC/0001-native-protocol.md`, server with `--native`, `NativeClient` client and `openvnc native` in the CLI, QUIC and TCP+TLS tests on loopback). Item 3 delivered with H.264 (openh264, feature `h264`, 13.5x less bandwidth than zlib in a scene with motion; see TD-011). AV1 remains reserved.

## Phase 5: v1.0 Stable and ecosystem

1. Stable `openvnc-ffi` (opaque handles, no Rust types exposed, header via cbindgen, ABI versioning).
2. Prioritized bindings: C/C++ → Python → Go → C#/Java/Node; examples in `examples/`.
3. Implementation-independent conformance suite + public interoperability matrix (TigerVNC, TightVNC, RealVNC, x11vnc, macOS Screen Sharing).
4. Cross-platform packaging, complete documentation, public release.
5. Post-1.0: Web client (WASM), Android, optional relay/P2P.

## Out of scope until v0.4
Remote audio, relay/central infrastructure, enterprise management, our own codec, our own cryptography.

## Risks and mitigations

| Risk | Mitigation |
|---|---|
| Quirks of real servers | Interoperability matrix with containers (TigerVNC/TightVNC) in CI |
| Parser as an attack surface | sans-IO + continuous fuzzing + mandatory limits |
| OS-dependent capture/injection (Wayland, macOS) | Isolated traits; deliver Windows/X11 first |
| Growing scope (client + server + FFI) | Phases with acceptance criteria; legacy client before everything |
| Trademark/name | Check the availability of "OpenVNC" before the public announcement |

## Immediate next actions
1. Create the root documents and `LICENSE`.
2. Create the `core/` workspace with the 8 crates and CI.
3. Implement the RFB banner/version parser with fixture tests, as the first code PR.
