# Architecture

```
 Applications (clients/desktop, clients/cli, servers/reference, bindings/*)
        │
 openvnc-ffi ── stable C ABI (opaque handles)
        │
 ┌───────────── Rust core ──────────────┐
 │ openvnc-client                       │  async session (tokio), reconnect
 │ openvnc-rfb        openvnc-protocol  │  protocols (sans-IO)
 │ openvnc-codecs     openvnc-security  │  encodings / authentication
 │ openvnc-framebuffer                  │  framebuffer, dirty regions
 │ openvnc-transport                    │  TCP, TLS 1.3, QUIC
 │ openvnc-core                         │  types, errors, limits
 └──────────────────────────────────────┘
```

## Rules
- **Protocols are sans-IO:** parsers and state machines operate on bytes; the transport is injected. This enables fixture-based tests and fuzzing.
- **Dependencies point down:** every crate may depend on `openvnc-core`; no base crate depends on UI or OS code.
- **Mandatory limits:** every size field coming from the network goes through `openvnc_core::check_limit`.
- **Errors:** `openvnc_core::Error` (`thiserror`); no `panic!`/`unwrap` on network-fed paths.
- **Logs:** `tracing`; never passwords, keys or pixels.
- **`unsafe`:** denied in the workspace; allowed only in `openvnc-ffi` and in OS modules, with a `// SAFETY:` comment.

- **Session:** `openvnc-client` runs the network in a tokio task; the UI sends `Command` over a channel, receives `SessionEvent` and reads the frame from `Arc<Mutex<SharedFrame>>` (with damage for partial texture upload). The UI never blocks on I/O.

Details: [docs/architecture.md](docs/architecture.md).
