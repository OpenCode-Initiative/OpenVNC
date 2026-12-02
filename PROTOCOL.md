# Protocols

## Legacy RFB
Faithful implementation of [RFC 6143](https://www.rfc-editor.org/rfc/rfc6143): versions 3.3, 3.7 and 3.8. Unknown versions are treated as 3.3, as the RFC says. Extensions only through IANA-registered encodings/pseudo-encodings. See [docs/protocol-rfb.md](docs/protocol-rfb.md).

## OpenVNC native protocol 1.0 (frozen, wire version 0)
- Transport: QUIC; fallback TCP + TLS 1.3. Its own endpoint, never derived from the RFB banner.
- Header (big-endian): `Version u16 | Type u16 | Flags u16 | Length u32 | Payload`.
- Explicit capability negotiation; mandatory maximum sizes.

| Code | Message | Direction |
|---|---|---|
| 0x0001 | CLIENT_HELLO | C→S |
| 0x0002 | SERVER_HELLO | S→C |
| 0x0003 | AUTH_REQUEST | C→S |
| 0x0004 | AUTH_RESULT | S→C |
| 0x0005 | OIDC_CONFIG | S→C |
| 0x0010 | DISPLAY_INFO | S→C |
| 0x0011 | FRAME_UPDATE | S→C |
| 0x0012 | FRAME_ACK | C→S |
| 0x0020 | INPUT_EVENT | C→S |
| 0x0021 | CURSOR_UPDATE | S→C |
| 0x0030 | CLIPBOARD | both |
| 0x0040 to 0x0043 | FILE_OFFER, FILE_ACCEPT, FILE_CHUNK, FILE_END | both |
| 0x0050, 0x0051 | FS_REQUEST, FS_RESPONSE | C→S, S→C |
| 0x0060, 0x0061 | INPUT_LOCK, INPUT_LOCK_STATE | C→S, S→C |
| 0x0070, 0x0071 | SCREEN_SELECT, SCREEN_INFO | C→S, S→C |
| 0x0080 | NOTICE | S→C |
| 0x00F0, 0x00F1 | PING, PONG | both |
| 0x00FF | CLOSE | both |

HELLO messages always carry header version 0 (see the version rule in RFC 0001).

Changes go through an RFC in `docs/RFC/`. See [docs/protocol-native.md](docs/protocol-native.md).
