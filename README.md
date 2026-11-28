# OpenVNC

Open-source, modern, community-driven remote access, compatible with the VNC ecosystem (RFB 3.3/3.7/3.8, RFC 6143) and with an evolving secure native protocol (TLS 1.3 / QUIC).

> **Status:** Phase 1 (v0.1): legacy RFB client (CLI + desktop) implemented; interoperability with real servers still being validated. See [PLAN.md](PLAN.md).

## Principles
- Compatibility before innovation: implement RFB correctly, without inventing versions.
- No homegrown cryptography or codecs: rustls, quinn, H.264/AV1.
- No cloud dependency: direct connection by IP.
- Language-independent protocol + C ABI for any language.

## Layout
| Path | Contents |
|---|---|
| `core/crates/` | Rust libraries (reference implementation) |
| `clients/cli`, `clients/desktop` | Command-line and graphical client (egui; OpenGL/glow by default, `OPENVNC_RENDERER=wgpu` optional) |
| `fuzz/` | cargo-fuzz targets (outside the workspace) |
| `docs/` | Architecture, protocols, security, compatibility |
| `PLAN.md` | Phased implementation plan |

## Building
```sh
cargo test --workspace
cargo run -p openvnc-desktop                      # graphical client
cargo run -p openvnc-cli -- info host:1           # server info
cargo run -p openvnc-cli -- screenshot host:1 -o screen.png
```
Requires stable Rust (MSRV 1.80). Addresses: `host:N` = display (port 5900+N), `host::port` = explicit port.
The password comes from `OPENVNC_PASSWORD` or `--password-stdin` (never from an argument).

## Security: use an SSH tunnel
Legacy VNC is **not encrypted** and VNC Auth (DES) is weak; the clients warn about this. On untrusted networks:
```sh
ssh -L 5901:localhost:5901 user@server
openvnc screenshot localhost:1 -o screen.png
openvnc type localhost:1 --at 100,100 "text"   # clicks and types (input test)
```

## Supported in v0.1
RFB 3.3/3.7/3.8 · None and VNC Auth security · Raw, CopyRect, Hextile, ZRLE encodings · keyboard/mouse/clipboard (Latin-1) · reconnect with backoff.
Fuzzing: `cd fuzz && cargo +nightly fuzz run rfb_feed` (targets `rfb_feed`, `codecs`).

## Contributing
Read [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License
[Apache-2.0](LICENSE).
