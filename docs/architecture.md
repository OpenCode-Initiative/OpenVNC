# Detailed architecture

Layers: Presentation (desktop/egui+wgpu) → Protocol (rfb, protocol) → Transport (tcp/tls/quic) → Network.

| Crate | Responsibility | Phase |
|---|---|---|
| openvnc-core | Types, errors, limits | 0-1 |
| openvnc-framebuffer | Framebuffer, dirty regions, RGBA conversion | 1 |
| openvnc-rfb | 3.3/3.7/3.8 handshake, messages, state | 1 |
| openvnc-codecs | Raw, CopyRect, Hextile, ZRLE; later Tight | 1-2 |
| openvnc-transport | TCP (tokio), TLS (rustls), QUIC (quinn) | 1-3 |
| openvnc-security | VNC Auth, VeNCrypt, certificates, pairing | 1-3 |
| openvnc-protocol | Native protocol | 4 |
| openvnc-ffi | C ABI | 5 |

Client graphics pipeline: packets → decoder → rectangles → framebuffer → dirty regions → partial texture upload → render only when needed.
