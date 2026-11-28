# RFC 0001: OpenVNC native protocol (draft 0)

Status: draft, unstable. Reference implementation: `core/crates/openvnc-protocol`.

## Transport

Runs over TCP+TLS 1.3 or QUIC (ALPN `openvnc-quic/0`). Without TLS only in explicit test mode.
On QUIC, each logical channel (control, input, graphics, metadata) is its own stream; on TCP,
all messages share the same stream.

## Frame

All integers are big-endian.

| Field   | Type | Description                                |
|---------|------|--------------------------------------------|
| Version | u16  | `0` in this draft                          |
| Type    | u16  | message code                               |
| Flags   | u16  | reserved, must be `0`                      |
| Length  | u32  | payload size, default limit 16 MiB         |

Strings: `u16` length + UTF-8, at most 4096 bytes. Blobs: `u32` length + bytes.
Booleans: `u8` 0 or 1, any other value is an error. Leftover bytes in the payload are an error.

## Messages

| Code   | Name          | Payload |
|--------|---------------|---------|
| 0x0001 | CLIENT_HELLO  | min_ver u16, max_ver u16, n u16, caps u32[n], name str |
| 0x0002 | SERVER_HELLO  | ver u16, n u16, caps u32[n], na u8, methods u8[na], name str |
| 0x0003 | AUTH_REQUEST  | method u8, user str, secret (u16 + bytes) |
| 0x0004 | AUTH_RESULT   | ok bool, reason str |
| 0x0010 | DISPLAY_INFO  | width u16, height u16, name str |
| 0x0011 | FRAME_UPDATE  | seq u64, n u16, rects[n] = x,y,w,h u16, encoding u16, data blob |
| 0x0012 | FRAME_ACK     | seq u64 |
| 0x0020 | INPUT_EVENT   | 0: x u16, y u16, buttons u8; 1: keysym u32, down bool |
| 0x0021 | CURSOR_UPDATE | hot_x, hot_y, w, h u16 (max 256), rgba[w*h*4] |
| 0x0030 | CLIPBOARD     | text blob UTF-8 (max 1 MiB) |
| 0x0040 | FILE_OFFER    | id u32, name str (no directories), size u64 |
| 0x0041 | FILE_ACCEPT   | id u32, accepted bool |
| 0x0042 | FILE_CHUNK    | id u32, offset u64, data blob (max 1 MiB) |
| 0x0043 | FILE_END      | id u32, sha256 [32] |
| 0x00F0 | PING          | nonce u64 |
| 0x00F1 | PONG          | nonce u64 |
| 0x00FF | CLOSE         | code u16, reason str |

Rectangle encodings: 0 RAW (RGBA8), 1 ZLIB (RGBA8 compressed with zlib), 2 H264
(Annex B, always the full screen, continuous stream per session; only with VIDEO_H264).
Capabilities: 0x0001 TILE_RAW, 0x0002 TILE_ZLIB, 0x0010 CURSOR, 0x0020 CLIPBOARD_TEXT,
0x0030 FILE_TRANSFER, 0x0100 VIDEO_H264; 0x0101 reserved for AV1.
Authentication methods: 0 none, 1 password, 2 paired device.
CLOSE codes: 0 normal, 1 protocol error, 2 authentication failure, 3 unsupported version,
4 limit exceeded, 5 server shutting down.

## Flow

1. The client sends CLIENT_HELLO. The server picks the common version and the intersection of
   capabilities and replies with SERVER_HELLO (or CLOSE 3).
2. The client sends AUTH_REQUEST with one of the accepted methods. The server replies with
   AUTH_RESULT; on failure, it closes the connection.
3. The server sends DISPLAY_INFO and starts sending FRAME_UPDATE. The client confirms with
   FRAME_ACK; the server keeps at most a small window of unacknowledged frames (flow control).
4. Input, clipboard and files flow in any order after authentication.

## Security

- Limits are validated before any allocation; a decoding error closes the connection.
- File names with `/`, `\`, `:`, `..` or control characters are refused.
- Received files are only written after being accepted by the user and checked against the SHA-256.
- AUTH_REQUEST secrets never go to the log.
