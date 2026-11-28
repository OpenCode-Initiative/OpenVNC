# Protocols

## Legacy RFB
Faithful implementation of [RFC 6143](https://www.rfc-editor.org/rfc/rfc6143): versions 3.3, 3.7 and 3.8. Unknown versions are treated as 3.3, as the RFC says. Extensions only through IANA-registered encodings/pseudo-encodings. See [docs/protocol-rfb.md](docs/protocol-rfb.md).

## OpenVNC native protocol (draft, not frozen)
- Transport: QUIC; fallback TCP + TLS 1.3. Its own endpoint, never derived from the RFB banner.
- Header (big-endian): `Version u16 | Type u16 | Flags u16 | Length u32 | Payload`.
- Explicit capability negotiation; mandatory maximum sizes.

| Code | Message | Direction |
|---|---|---|
| 0x0001 | CLIENT_HELLO | C→S |
| 0x0002 | SERVER_HELLO | S→C |
| 0x0003 | AUTH_REQUEST | C→S |
| 0x0004 | AUTH_RESULT | S→C |
| 0x0010 | DISPLAY_INFO | S→C |
| 0x0011 | FRAME_UPDATE | S→C |
| 0x0012 | FRAME_ACK | C→S |
| 0x0020 | INPUT_EVENT | C→S |
| 0x0021 | CURSOR_UPDATE | S→C |
| 0x00FF | CLOSE | both |

Changes go through an RFC in `docs/RFC/`. See [docs/protocol-native.md](docs/protocol-native.md).
